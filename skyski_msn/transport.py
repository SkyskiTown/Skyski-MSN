"""Independent adapter boundary. No fabricated CrossTalk connection state."""
from typing import Protocol
from .core import Router


class DeliveryNotAttempted(RuntimeError):
    """A driver can prove no message frame was sent; safe to defer."""


class MSNDriver(Protocol):
    # Driver must obtain the authenticated roster from CrossTalk, and confirm
    # the intended private peer before writing; only a protocol ACK is True.
    def send_private(self,peer:str,body:str)->bool: ...


class MSNAdapter:
    def __init__(self,router:Router,driver:MSNDriver):
        self.router,self.driver=router,driver

    def roster(self,peer,name,*,eligible,online):
        self.router.register_contact(peer,name,eligible=eligible,online=online)

    def incoming(self,event,peer,text):
        return self.router.receive_msn(event,peer,text)

    def disconnected(self):
        self.router.disconnect_contacts()

    def send_one(self):
        delivery=self.router.claim("msn")
        if delivery is None:
            return False
        try:
            result=self.driver.send_private(delivery.target,delivery.body)
            if type(result) is not bool:
                raise RuntimeError("msn_ack_invalid")
        except DeliveryNotAttempted:
            self.router.defer(delivery,delay_seconds=5)
            raise
        except BaseException:
            self.router.finish(delivery.id,"unknown")
            raise
        self.router.finish(delivery.id,"sent" if result else "rejected")
        return True
