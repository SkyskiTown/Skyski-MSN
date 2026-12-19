"""Read a local, password-free runtime configuration. No network access."""
import json
from dataclasses import dataclass
from pathlib import Path

from connection_manager import AccountConfig
from msn_client import MAX_SESSIONS
from service_profile import ServiceProfile
from outbound_policy import OutboundPolicy, DEFAULT_POLICY

MAX_CONFIG_BYTES = 65536


@dataclass(frozen=True)
class ClientConfig:
    primary: AccountConfig
    backup: AccountConfig | None = None
    outbound_policy: OutboundPolicy = DEFAULT_POLICY


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate configuration key")
        result[key] = value
    return result


def _no_constant(_):
    raise ValueError("Non-finite configuration number")


def _array(obj, key):
    value = obj.get(key, [])
    if (not isinstance(value, list) or len(value) > 10000
            or any(not isinstance(item, str) for item in value)):
        raise ValueError("Invalid configuration array")
    return value


def _account(obj, provider):
    if not isinstance(obj, dict):
        raise ValueError("Account configuration must be an object")
    common = {"account", "confirmed_auth_endpoint", "allowed_peers", "approved_redirect_ips", "max_sessions"}
    backup = {"dispatch_host", "dispatch_port", "notification_port", "switchboard_port",
              "allow_private_network"}
    if set(obj) - (common | (backup if provider == "selfhost" else set())):
        # Never include untrusted keys or values in exceptions; a misplaced
        # password must not end up in logs.
        raise ValueError("Unknown or forbidden account configuration field")
    if not {"account", "confirmed_auth_endpoint"} <= set(obj):
        raise ValueError("Account and confirmed authentication endpoint required")
    options = dict(confirmed_auth_endpoint=obj["confirmed_auth_endpoint"],
                   approved_redirect_ips=_array(obj, "approved_redirect_ips"))
    if provider == "crosstalk":
        profile = ServiceProfile.crosstalk(**options)
    else:
        if "dispatch_host" not in obj:
            raise ValueError("Backup dispatch host required")
        profile = ServiceProfile.selfhost(**options, **{k: obj[k] for k in backup if k in obj})
    return AccountConfig(profile, obj["account"], frozenset(_array(obj, "allowed_peers")),
                         max_sessions=obj.get("max_sessions", MAX_SESSIONS))


def parse_config(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("Configuration is too large or not bytes")
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_pairs, parse_constant=_no_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Invalid configuration JSON") from None
    if not isinstance(value, dict) or set(value) - {"crosstalk", "selfhost", "outbound_policy"} or "crosstalk" not in value:
        raise ValueError("Expected primary CrossTalk and optional self-host configuration")
    policy=value.get("outbound_policy",{})
    if not isinstance(policy,dict) or set(policy)-{"blocked_phrases","blocked_domains"}:
        raise ValueError("Invalid outbound policy configuration")
    outbound=OutboundPolicy(tuple(_array(policy,"blocked_phrases")),tuple(_array(policy,"blocked_domains")))
    return ClientConfig(_account(value["crosstalk"], "crosstalk"),
                        _account(value["selfhost"], "selfhost") if "selfhost" in value else None,outbound)


def load_config(path):
    with Path(path).open("rb") as file:
        return parse_config(file.read(MAX_CONFIG_BYTES + 1))
