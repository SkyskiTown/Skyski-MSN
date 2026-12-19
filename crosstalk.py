"""Compatibility entry point for the preferred direct CrossTalk service."""
from msn_client import MsnClient, MAX_SESSIONS
from service_profile import AUTH_ENDPOINT, AUTH_HOST, DISPATCH_HOST, ServiceProfile


class CrossTalkClient(MsnClient):
    def __init__(self, account, *, allow_legacy_tcp=False, confirmed_auth_endpoint=None,
                 allowed_peers=(), approved_redirect_ips=(), version="MSNP9",
                 timeout=5, max_sessions=MAX_SESSIONS, _resolve_host=None, _connect=None, _https_request=None):
        profile = ServiceProfile.crosstalk(
            confirmed_auth_endpoint=confirmed_auth_endpoint,
            approved_redirect_ips=approved_redirect_ips)
        super().__init__(profile, account, allow_legacy_tcp=allow_legacy_tcp,
                         allowed_peers=allowed_peers, version=version, timeout=timeout, max_sessions=max_sessions,
                         _resolve_host=_resolve_host, _connect=_connect,
                         _https_request=_https_request)
