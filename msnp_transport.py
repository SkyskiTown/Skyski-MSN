"""Bounded socket framing for approved MSNP endpoints.

Legacy MSNP TCP is not encrypted. The owner must explicitly enable legacy
transport; this is not a secure end-to-end channel. Do not send passwords.
"""
import socket
import time
from collections import deque
from msnp_wire import Decoder, ProtocolError

class WireConnection:
    def __init__(self,sock,*,timeout=15):
        if not 0 < timeout <= 60:
            raise ValueError("Invalid timeout")
        self.sock=sock
        self.timeout=timeout
        self.sock.settimeout(timeout)
        self.decoder=Decoder()
        self.frames=deque()
        self.closed=False
        self._partial_deadline=None

    @classmethod
    def connect(cls,profile,address,*,allow_legacy_tcp=False,timeout=15,connector=socket.create_connection):
        if not allow_legacy_tcp:
            raise PermissionError("Legacy unencrypted transport not enabled")
        destination=profile.destination(address)
        if not 0 < timeout <= 60:
            raise ValueError("Invalid timeout")
        sock=connector(destination,timeout)
        try:
            return cls(sock,timeout=timeout)
        except BaseException:
            sock.close()
            raise

    def send(self,packet):
        if self.closed or not isinstance(packet,bytes) or len(packet)>70000:
            raise ProtocolError("Invalid send")
        try:
            self.sock.sendall(packet)
        except OSError:
            self.close()
            raise ProtocolError("Socket send failed") from None

    def _feed(self,chunk,now):
        if not chunk:
            self.decoder.finish()
            raise ProtocolError("Connection ended")
        frames=self.decoder.feed(chunk)
        self.frames.extend(frames)
        if self.decoder.header is not None or self.decoder.buffer:
            # The first incomplete frame gets a fixed deadline. A completed
            # frame followed by a new fragment starts a new deadline, but
            # trickling bytes within the same frame does not extend it.
            if self._partial_deadline is None or frames:
                self._partial_deadline=now+self.timeout
        else:
            self._partial_deadline=None

    @property
    def has_buffered_input(self):
        return bool(self.frames) or self._partial_deadline is not None

    @property
    def has_complete_frames(self):
        return bool(self.frames)

    def check_read_deadline(self,now=None,*,drain_buffered=False):
        if self.closed:
            raise ProtocolError("Connection closed")
        # During online polling, completed frames precede this fragment.
        # Expose the bounded, already-decoded prefix before closing on the
        # trailing timeout. Never read any further bytes during this grace.
        if drain_buffered and self.has_complete_frames:
            return
        if self._partial_deadline is not None:
            now=time.monotonic() if now is None else now
            if now>=self._partial_deadline:
                self.close()
                raise ProtocolError("Incomplete frame timed out")

    def receive_ready(self):
        """Read at most one available chunk; never wait for another fragment.

        Used only by the single owner after select, or for buffered frames.
        None means the frame is still incomplete/there is no readable data.
        EOF, malformed data and expired fragments are distinct errors.
        """
        try:
            self.check_read_deadline(drain_buffered=True)
            if self.frames:
                return self.frames.popleft()
            self.sock.settimeout(0)
            try:
                chunk=self.sock.recv(8192)
            except BlockingIOError:
                return None
            finally:
                self.sock.settimeout(self.timeout)
            now=time.monotonic()
            self.check_read_deadline(now)
            self._feed(chunk,now)
            return self.frames.popleft() if self.frames else None
        except (OSError,ProtocolError):
            self.close()
            raise ProtocolError("Socket receive failed") from None

    def receive(self):
        if self.closed:
            raise ProtocolError("Connection closed")
        try:
            deadline=time.monotonic()+self.timeout
            while not self.frames:
                now=time.monotonic()
                self.check_read_deadline(now)
                limit=min(deadline,self._partial_deadline) if self._partial_deadline is not None else deadline
                remaining=limit-now
                if remaining<=0:
                    raise ProtocolError("Frame deadline exceeded")
                self.sock.settimeout(remaining)
                chunk=self.sock.recv(8192)
                now=time.monotonic()
                if now>=limit:
                    raise ProtocolError("Frame deadline exceeded")
                self._feed(chunk,now)
            self.check_read_deadline()
            self.sock.settimeout(self.timeout)
            return self.frames.popleft()
        except (OSError,ProtocolError):
            self.close()
            raise ProtocolError("Socket receive failed") from None

    def close(self):
        if not self.closed:
            self.closed=True
            self.frames.clear()
            self.decoder.buffer.clear()
            self.decoder.header=None
            self.decoder.failed=True
            self._partial_deadline=None
            try:
                self.sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()
