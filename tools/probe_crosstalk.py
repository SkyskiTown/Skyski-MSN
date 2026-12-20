"""Public, credential-free MSNP9 and Passport connectivity probe.

No account names, passwords, tokens, contact data or message contents are
requested or printed. Exit 0 only if at least one complete profile passes.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import sys
from urllib.parse import urlsplit

from skyski_msn.crosstalk import EndpointPolicy
from skyski_msn.msnp import WireError
from skyski_msn.passport import PROFILES, Passport, fields


def probe_dispatch(profile):
    policy = EndpointPolicy(profile)
    try:
        endpoint = policy.initialize()
    except WireError as exc:
        print("  Dispatch DNS: FAIL (" + str(exc) + ")", flush=True)
        return False
    print("  Dispatch DNS: PASS (public IPv4)", flush=True)
    try:
        wire = policy.open(endpoint)
    except WireError as exc:
        print("  Dispatch TCP/1863: FAIL (" + str(exc) + ")", flush=True)
        return False
    print("  Dispatch TCP/1863: PASS", flush=True)
    try:
        wire.send("VER", 1, "MSNP9", "CVR0")
        reply = wire.read(timeout=8)
        if reply.command != "VER" or reply.args[:1] != ("1",) or "MSNP9" not in reply.args[1:]:
            print("  MSNP9 version negotiation: FAIL (unexpected response)", flush=True)
            return False
        print("  MSNP9 version negotiation: PASS", flush=True)
        return True
    except WireError as exc:
        print("  MSNP9 version negotiation: FAIL (" + str(exc) + ")", flush=True)
        return False
    finally:
        wire.close()


def probe_passport(profile):
    hostname = PROFILES[profile][1]
    try:
        rows = socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM)
        ips = {ipaddress.IPv4Address(x[4][0]) for x in rows}
        if not ips or any(not ip.is_global for ip in ips):
            raise ValueError("untrusted DNS")
    except (OSError, ValueError):
        print("  Passport DNS: FAIL (no verified public IPv4)", flush=True)
        return False
    print("  Passport DNS: PASS (public IPv4)", flush=True)
    conn = http.client.HTTPSConnection(hostname, 443, timeout=8, context=ssl.create_default_context())
    try:
        conn.connect()
        print("  Passport TCP/443 + certificate-validated TLS: PASS", flush=True)
        # Same discovery path as the production Passport implementation.
        # This request intentionally has no Authorization header.
        conn.request("GET", "/rdr/pprdr.asp", headers={"Connection": "close", "User-Agent": "Skyski-MSN-connectivity"})
        response = conn.getresponse()
        print("  Passport Nexus HTTP status:", response.status, flush=True)
        values = [val for key, val in response.getheaders() if key.lower() == "passporturls"]
        if response.status != 200 or len(values) != 1:
            print("  Passport Nexus discovery: FAIL (missing successful discovery header)", flush=True)
            return False
        try:
            endpoint = fields(values[0]).get("dalogin")
            if endpoint:
                # Only the public, unauthenticated discovery scheme, hostname,
                # port and simple path; never userinfo, query data or full headers.
                try:
                    u = urlsplit(endpoint if "://" in endpoint else "https://" + endpoint)
                    host = u.hostname or "(missing)"
                    if len(host) > 253 or not all(c.isalnum() or c in ".-" for c in host):
                        host = "(invalid)"
                    path = u.path if len(u.path) <= 100 and all(c.isalnum() or c in "/_.-" for c in u.path) else "(omitted)"
                    print("  Advertised public DALogin:",
                          "scheme="+u.scheme, "host="+host, "port="+str(u.port), "path="+path, flush=True)
                except ValueError:
                    print("  Advertised public DALogin: malformed", flush=True)
            client = Passport(profile)
            validated = client._safe_url(endpoint)
        except WireError as exc:
            print("  Passport Nexus discovery: FAIL (" + str(exc) + ")", flush=True)
            return False
        print("  Passport Nexus discovery: PASS (approved HTTPS login URL)", flush=True)
        try:
            # Request without Authorization to prove the distinct login
            # hostname is reachable using ordinary certificate verification.
            login_status, _ = client._get(validated, {})
            print("  Passport login endpoint unauthenticated HTTPS status:", login_status, flush=True)
            if login_status not in (200, 400, 401, 403):
                print("  Passport login endpoint: FAIL (unexpected HTTP response)", flush=True)
                return False
        except WireError as exc:
            print("  Passport login endpoint: FAIL (" + str(exc) + ")", flush=True)
            return False
        print("  Passport login endpoint: PASS (TLS and HTTP; no credentials)", flush=True)
        return True
    except ssl.SSLError:
        print("  Passport TLS: FAIL (certificate or TLS handshake)", flush=True)
        return False
    except (OSError, http.client.HTTPException):
        print("  Passport connection/request: FAIL", flush=True)
        return False
    finally:
        conn.close()


def main():
    passed = []
    for profile, (dispatch, passport) in PROFILES.items():
        print(f"Profile {profile}: {dispatch} / {passport}", flush=True)
        dispatch_ok = probe_dispatch(profile)
        passport_ok = probe_passport(profile)
        if dispatch_ok and passport_ok:
            passed.append(profile)
    print("Usable credential-free profiles:", ", ".join(passed) if passed else "NONE", flush=True)
    print("No account login, roster synchronization or message exchange tested.", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
