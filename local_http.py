"""Bound private HTTP request reads, including trickled headers and bodies."""
from http.server import BaseHTTPRequestHandler
import socket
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

    def log_message(self, *_):
        # Request lines, headers and payloads may contain private data.
        pass
