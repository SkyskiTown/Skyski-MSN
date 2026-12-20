"""Telegram HTTPS Bot API: fixed host, bounded input, no token in errors."""
import http.client
import json
import re
import ssl


RETRYABLE_HTTP = frozenset({429,500,502,503,504})


class TelegramError(RuntimeError):
    """Safe error metadata; retryable concerns the connection, not a send."""
    def __init__(self, code=0, retry_after=0, *, retryable=None, reason=None, send_rejected=False):
        self.code = code
        self.retry_after = retry_after
        self.send_rejected = send_rejected
        self.retryable = code in RETRYABLE_HTTP if retryable is None else retryable
        self.reason = reason or ({401:"authentication_failed",403:"forbidden",404:"authentication_failed",
                                   409:"polling_conflict",429:"rate_limited"}.get(code) or
                                  ("service_unavailable" if code in RETRYABLE_HTTP else
                                   "network_error" if self.retryable else "response_invalid"))
        super().__init__("Telegram request failed")


def positive_id(value):
    return type(value) is int and 0 < value < 2**53


def valid_message(text):
    if not isinstance(text,str) or not text or len(text)>4096:
        return False
    try:
        return len(text.encode("utf-16-le"))//2<=4096
    except UnicodeError:
        return False


class TelegramBot:
    def __init__(self, token, expected_bot_id, *, _request=None):
        if not isinstance(token, str) or not re.fullmatch(r"[0-9]{1,20}:[A-Za-z0-9_-]{1,200}", token):
            raise ValueError("Invalid Telegram token format")
        if not positive_id(expected_bot_id) or int(token.split(":", 1)[0]) != expected_bot_id:
            raise ValueError("Token does not match configured bot ID")
        self._token = token
        self.expected_bot_id = expected_bot_id
        self._request = _request or self._https
        self._verified = False

    def _https(self, method, params, timeout):
        conn = http.client.HTTPSConnection("api.telegram.org", 443, timeout=timeout,
                                           context=ssl.create_default_context())
        try:
            conn.request("POST", "/bot"+self._token+"/"+method,
                         body=json.dumps(params, ensure_ascii=False).encode("utf-8"),
                         headers={"Content-Type": "application/json", "Connection": "close"})
            response = conn.getresponse()
            return response.status, response.read(4*1024*1024+1)
        finally:
            conn.close()

    def _call(self, method, params, timeout):
        try:
            status, raw = self._request(method, params, timeout)
        except ssl.SSLError:
            raise TelegramError(reason="tls_error") from None
        except PermissionError:
            raise TelegramError(reason="local_permission_error") from None
        except (OSError, http.client.IncompleteRead):
            # A write may already have happened. Only the connection can
            # recover; the caller must never repeat that send.
            raise TelegramError(retryable=True) from None
        except Exception:
            # http.client exceptions can include the URL (which has the token).
            raise TelegramError() from None
        if type(status) is not int or not 100<=status<=599:
            raise TelegramError()
        obj = None
        if isinstance(raw,bytes) and len(raw)<=4*1024*1024:
            try:
                decoded=json.loads(raw)
                if isinstance(decoded,dict):
                    obj=decoded
            except (ValueError,UnicodeError,RecursionError):
                pass
        # A proxy/server can return a temporary 5xx or 429 with an HTML
        # body, so classify the HTTP status before checking the JSON.
        if status in RETRYABLE_HTTP:
            details=obj.get("parameters") if obj is not None else None
            delay=details.get("retry_after",0) if isinstance(details,dict) else 0
            delay=delay if type(delay) is int and 0<=delay<=86400 else 0
            # An HTTP 429 without a valid delay still gets a conservative
            # cooldown instead of a rapid retry.
            raise TelegramError(status,max(delay,5) if status==429 else delay)
        if obj is None:
            raise TelegramError()
        if status!=200:
            # Isolate a definitive rejection of THIS send only. Telegram
            # may reject a private recipient/message with 400 or 403;
            # read/identity failures and malformed/proxy replies must not
            # be mistaken for a local message rejection. Never use the
            # untrusted description to classify or report the error.
            if obj.get("ok") is not False:
                raise TelegramError()
            rejected = (method == "sendMessage" and status in (400,403)
                        and type(obj.get("error_code")) is int and obj["error_code"] == status)
            raise TelegramError(status,send_rejected=rejected)
        if obj.get("ok") is not True or "result" not in obj:
            raise TelegramError()
        return obj["result"]

    def identify(self):
        self._verified = False
        result = self._call("getMe", {}, 15)
        if (not isinstance(result, dict) or result.get("is_bot") is not True
                or type(result.get("id")) is not int or result["id"] != self.expected_bot_id):
            raise TelegramError(reason="identity_mismatch")
        self._verified = True
        return self.expected_bot_id

    def webhook_active(self):
        """Read only. Never expose the webhook URL or change queued updates."""
        if not self._verified:
            raise TelegramError()
        result = self._call("getWebhookInfo", {}, 15)
        if not isinstance(result,dict) or not isinstance(result.get("url"),str):
            raise TelegramError()
        return bool(result["url"])

    def get_updates(self, offset, *, timeout=5):
        if not self._verified:
            raise TelegramError()
        if type(offset) is not int or not 0 <= offset < 2**53 or type(timeout) is not int or not 1 <= timeout <= 30:
            raise ValueError("Invalid polling parameters")
        result = self._call("getUpdates", {"offset":offset,"timeout":timeout,"limit":50,
                                          "allowed_updates":["message"]}, timeout+10)
        if not isinstance(result, list) or len(result) > 50:
            raise TelegramError()
        ids = set()
        for item in result:
            if not isinstance(item, dict):
                raise TelegramError()
            ident = item.get("update_id")
            if type(ident) is not int or not 0 <= ident < 2**53-1 or ident in ids:
                raise TelegramError()
            ids.add(ident)
        return sorted(result, key=lambda x:x["update_id"])

    def send_text(self, user_id, text):
        if not self._verified:
            raise TelegramError()
        if not positive_id(user_id) or not valid_message(text):
            raise ValueError("Invalid Telegram destination or message")
        result = self._call("sendMessage", {"chat_id":user_id,"text":text}, 15)
        if (not isinstance(result, dict) or not positive_id(result.get("message_id"))
                or not isinstance(result.get("chat"), dict)
                or result["chat"].get("type") != "private"
                or type(result["chat"].get("id")) is not int or result["chat"]["id"] != user_id):
            raise TelegramError()
        return result["message_id"]
