"""Bound private HTTP request reads, including trickled headers and bodies."""
from http.server import BaseHTTPRequestHandler
import socket
import re
from threading import Timer


class LocalHTTPHandler(BaseHTTPRequestHandler):
    # A socket timeout is only an inactivity timeout. A client sending one
    # byte at a time can otherwise hold the serialized loopback listener.
    request_deadline = 12

    def setup(self):
        self.request.settimeout(3)
        super().setup()
        self._deadline = Timer(self.request_deadline, self._expire)
        self._deadline.daemon = True
        self._deadline.start()

    def _expire(self):
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        try:
            super().finish()
        finally:
            self._deadline.cancel()

    def drain_rejected_body(self, max_body):
        """Drain only an unambiguous, small POST body before early rejection.

        Closing a TCP socket with unread bytes may reset the connection and
        discard the response, particularly on Windows. Never parse or retain
        rejected data, and do not trust ambiguous framing or chunked bodies.
        The same inactivity and absolute request deadlines apply.
        """
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths)==1 and re.fullmatch(r"[0-9]{1,6}",lengths[0])
                and 0<int(lengths[0])<=max_body
                and not self.headers.get_all("Transfer-Encoding")):
            try:
                self.rfile.read(int(lengths[0]))
            except OSError:
                pass

    def log_message(self, *_):
        # Request lines, headers and payloads may contain private data.
        pass
