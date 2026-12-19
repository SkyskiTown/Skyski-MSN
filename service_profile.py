"""Immutable, explicitly selected MSN service endpoints.

CrossTalk is fixed to its candidate endpoints. The backup is operator-owned,
never inferred from a failed public login. No network I/O occurs here.
"""
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit

from passport_twn import PassportTicketProvider

DISPATCH_HOST = "ms.msgrsvcs.ctsrv.xyz"
# Candidate mirror; verify the production endpoint before using real credentials.
AUTH_ENDPOINT = "https://ctas.login.ugnet.xyz/login2.srf"
AUTH_HOST = "ctas.login.ugnet.xyz"
NEXUS_HOST = "pp.login.ugnet.xyz"

PRIVATE = tuple(ipaddress.IPv4Network(x) for x in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))


def validate_ipv4(value, *, allow_private=False):
    if not isinstance(value, str):
        raise ValueError("Expected an IPv4 address string")
    try:
        ip = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValueError("Expected an IPv4 address") from None
    if ip.is_global and not (ip.is_multicast or ip.is_reserved):
        return str(ip)
    if allow_private and any(ip in network for network in PRIVATE):
        return str(ip)
    raise ValueError("Unapproved IPv4 address")


def validate_host(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        raise ValueError("Invalid service hostname")
    host = host.lower()
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
           for part in host.split(".")):
        raise ValueError("Invalid service hostname")
    return host


@dataclass(frozen=True)
class ServiceProfile:
    provider: str
    dispatch_host: str
    auth_endpoint: str
    dispatch_port: int = 1863
    notification_port: int = 1864
    switchboard_port: int = 1865
    approved_redirect_ips: frozenset = frozenset()
    allow_private_network: bool = False

    def __post_init__(self):
        if self.provider not in ("crosstalk", "selfhost"):
            raise ValueError("Unsupported MSN service")
        if type(self.allow_private_network) is not bool:
            raise ValueError("Explicit boolean private-network setting required")
        host = validate_host(self.dispatch_host)
        object.__setattr__(self, "dispatch_host", host)
        ports = (self.dispatch_port, self.notification_port, self.switchboard_port)
        if any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
            raise ValueError("Three distinct valid service ports required")
        if not isinstance(self.auth_endpoint, str):
            raise ValueError("An exact HTTPS authentication endpoint is required")
        try:
            auth_host = validate_host(urlsplit(self.auth_endpoint).hostname)
        except (ValueError, TypeError):
            raise ValueError("Invalid authentication host") from None
        # Reuse the actual HTTPS provider's exact URL and path validation.
        PassportTicketProvider(self.auth_endpoint, approved_host=auth_host)
        if self.provider == "crosstalk":
            if (host != DISPATCH_HOST or self.auth_endpoint != AUTH_ENDPOINT
                    or ports != (1863, 1864, 1865) or self.allow_private_network):
                raise ValueError("CrossTalk service endpoints cannot be overridden")
        else:
            if host in (DISPATCH_HOST, AUTH_HOST,NEXUS_HOST) or auth_host in (DISPATCH_HOST, AUTH_HOST,NEXUS_HOST):
                raise ValueError("Backup must have its own service endpoints")
            # A literal IPv4 address is checked even before DNS or any I/O.
            for candidate in (host, auth_host):
                try:
                    ipaddress.IPv4Address(candidate)
                except ipaddress.AddressValueError:
                    continue
                validate_ipv4(candidate, allow_private=self.allow_private_network)
        if isinstance(self.approved_redirect_ips, (str, bytes)):
            raise ValueError("Redirect addresses must be a collection")
        ips = frozenset(validate_ipv4(x, allow_private=self.allow_private_network)
                        for x in self.approved_redirect_ips)
        object.__setattr__(self, "approved_redirect_ips", ips)

    @property
    def auth_host(self):
        return urlsplit(self.auth_endpoint).hostname

    def approved_ip(self, value):
        return validate_ipv4(value, allow_private=self.allow_private_network)

    @classmethod
    def crosstalk(cls, *, confirmed_auth_endpoint, approved_redirect_ips=()):
        if confirmed_auth_endpoint != AUTH_ENDPOINT:
            raise PermissionError("Confirm the exact CrossTalk candidate HTTPS endpoint first")
        return cls("crosstalk", DISPATCH_HOST, AUTH_ENDPOINT,
                   approved_redirect_ips=approved_redirect_ips)

    @classmethod
    def selfhost(cls, *, dispatch_host, confirmed_auth_endpoint, dispatch_port=1863,
                 notification_port=1864, switchboard_port=1865, approved_redirect_ips=(),
                 allow_private_network=False):
        return cls("selfhost", dispatch_host, confirmed_auth_endpoint, dispatch_port,
                   notification_port, switchboard_port, approved_redirect_ips,
                   allow_private_network)
