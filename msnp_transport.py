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

    def receive(self):
        if self.closed:
            raise ProtocolError("Connection closed")
        try:
            deadline=time.monotonic()+self.timeout
            while not self.frames:
                remaining=deadline-time.monotonic()
                if remaining<=0:
                    raise ProtocolError("Frame deadline exceeded")
                self.sock.settimeout(remaining)
                chunk=self.sock.recv(8192)
                if time.monotonic()>=deadline:
                    raise ProtocolError("Frame deadline exceeded")
                if not chunk:
                    self.decoder.finish()
                    raise ProtocolError("Connection ended")
                self.frames.extend(self.decoder.feed(chunk))
            self.sock.settimeout(self.timeout)
            return self.frames.popleft()
        except (OSError,ProtocolError):
            self.close()
            raise ProtocolError("Socket receive failed") from None

    def close(self):
        if not self.closed:
            self.closed=True
            try:
                self.sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()
