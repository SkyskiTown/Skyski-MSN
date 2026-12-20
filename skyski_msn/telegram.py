"""Telegram Bot API transport: group messages only; no private/ topic relay."""
from __future__ import annotations
import http.client
import json
import re
import ssl
from dataclasses import dataclass
from .core import RuleError, is_identity_command


class TelegramFailure(RuntimeError):
    def __init__(self, reason, *, rejected=False, retry_after=0, not_attempted=False):
        super().__init__(reason)
        self.reason, self.rejected, self.retry_after = reason, rejected, retry_after
        self.not_attempted=not_attempted


def positive(value):
    return type(value) is int and 0 < value < 2**53


def group_id(value):
    return type(value) is int and -2**53 < value < 0


@dataclass(frozen=True)
class GroupEvent:
    chat: int
    message: int
    actor: int
    name: str
    text: str
    bridge: bool = False


@dataclass(frozen=True)
class PrivateIdentityEvent:
    actor: int
    name: str
    text: str


class TelegramBot:
    """Fixed HTTPS endpoint, no redirects; HTTP injected in unit tests."""

    def __init__(self, token, bot_id, *, bridge_bot_ids=(), request=None):
        if (not positive(bot_id) or not isinstance(token,str) or
            not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{1,200}",token) or
            int(token.split(":")[0])!=bot_id or
            any(not positive(x) or x==bot_id for x in bridge_bot_ids)):
            raise ValueError("invalid_bot_config")
        self._token=token
        self.id=bot_id
        self.bridges=frozenset(bridge_bot_ids)
        self._request=request or self._https
        self.ready=False
        self.approved_groups=frozenset()

    def _https(self,method,params,timeout):
        connection=http.client.HTTPSConnection("api.telegram.org",443,timeout=timeout,
                                                context=ssl.create_default_context())
        try:
            connection.request("POST",f"/bot{self._token}/{method}",
                               json.dumps(params,ensure_ascii=False).encode(),
                               {"Content-Type":"application/json","Connection":"close"})
            response=connection.getresponse()
            return response.status,response.read(4*1024*1024+1)
        finally:
            connection.close()

    def _call(self,method,params,timeout=15):
        try:
            status,raw=self._request(method,params,timeout)
        except ssl.SSLError:
            raise TelegramFailure("telegram_tls") from None
        except (OSError,http.client.HTTPException):
            raise TelegramFailure("telegram_transport") from None
        except Exception:
            raise TelegramFailure("telegram_transport_invalid") from None
        try:
            doc=json.loads(raw) if isinstance(raw,bytes) and len(raw)<=4*1024*1024 else None
        except (ValueError,UnicodeError,RecursionError):
            doc=None
        if status==429:
            delay=doc.get("parameters",{}) if isinstance(doc,dict) else {}
            delay=delay.get("retry_after") if isinstance(delay,dict) else None
            raise TelegramFailure("telegram_rate_limit",
                                  retry_after=delay if type(delay) is int and 1<=delay<=86400 else 30,
                                  not_attempted=(method=="sendMessage" and isinstance(doc,dict)
                                    and doc.get("ok") is False and doc.get("error_code")==429))
        if not isinstance(doc,dict):
            raise TelegramFailure("telegram_response_invalid")
        if status!=200:
            rejected=(method=="sendMessage" and status in (400,403)
                      and doc.get("ok") is False and type(doc.get("error_code")) is int
                      and doc["error_code"]==status)
            raise TelegramFailure("telegram_auth" if status==401 else "telegram_conflict" if status==409 else
                                  "telegram_send_rejected" if rejected else "telegram_request_failed",rejected=rejected)
        if doc.get("ok") is not True or "result" not in doc:
            raise TelegramFailure("telegram_response_invalid")
        return doc["result"]

    def preflight(self, chats=()):
        """Explicit read-only checks; no getUpdates, message or webhook mutation."""
        self.ready=False
        self.approved_groups=frozenset()
        own=self._call("getMe",{})
        if (not isinstance(own,dict) or type(own.get("id")) is not int or own["id"]!=self.id
            or own.get("is_bot") is not True):
            raise TelegramFailure("telegram_identity")
        hook=self._call("getWebhookInfo",{})
        if not isinstance(hook,dict) or not isinstance(hook.get("url"),str):
            raise TelegramFailure("telegram_response_invalid")
        if hook["url"]:
            raise TelegramFailure("telegram_webhook_active")
        for chat in chats:
            if not group_id(chat):
                raise TelegramFailure("telegram_not_group")
            info=self._call("getChat",{"chat_id":chat})
            if (not isinstance(info,dict) or type(info.get("id")) is not int or info["id"]!=chat
                or info.get("type") not in ("group","supergroup") or info.get("is_forum") is True):
                raise TelegramFailure("telegram_not_plain_group")
            member=self._call("getChatMember",{"chat_id":chat,"user_id":self.id})
            if (not isinstance(member,dict) or not isinstance(member.get("user"),dict)
                or member["user"].get("id")!=self.id or member.get("status") not in ("member","administrator","creator")):
                raise TelegramFailure("telegram_not_member")
            if own.get("can_read_all_group_messages") is not True and member.get("status") not in ("administrator","creator"):
                raise TelegramFailure("telegram_privacy_mode")
        self.approved_groups=frozenset(chats)
        self.ready=True
        return {"identity_verified":True,"webhook_active":False,"groups_checked":len(chats),
                "bot_to_bot_capability_reported":own.get("can_communicate_with_bots") is True}

    def updates(self,offset,*,timeout=10):
        if not self.ready or type(offset) is not int or not 0<=offset<2**53 or type(timeout) is not int or not 0<=timeout<=30:
            raise TelegramFailure("telegram_not_ready")
        rows=self._call("getUpdates",{"offset":offset,"limit":50,"timeout":timeout,"allowed_updates":["message"]},timeout+10)
        if not isinstance(rows,list) or len(rows)>50:
            raise TelegramFailure("telegram_response_invalid")
        ids=[]
        for row in rows:
            if not isinstance(row,dict) or type(row.get("update_id")) is not int or not 0<=row["update_id"]<2**53-1:
                raise TelegramFailure("telegram_response_invalid")
            ids.append(row["update_id"])
        if len(ids)!=len(set(ids)):
            raise TelegramFailure("telegram_response_invalid")
        return sorted(rows,key=lambda r:r["update_id"])

    def parse(self,update):
        m=update.get("message")
        if not isinstance(m,dict) or not isinstance(m.get("chat"),dict) or not isinstance(m.get("from"),dict):
            return None
        chat,sender=m["chat"],m["from"]
        if (chat.get("type") not in ("group","supergroup") or not group_id(chat.get("id")) or
            chat.get("id") not in self.approved_groups or chat.get("is_forum") is True or m.get("is_topic_message") is True or "message_thread_id" in m or
            "sender_chat" in m or not positive(m.get("message_id")) or
            not positive(sender.get("id")) or sender["id"]==self.id or not isinstance(m.get("text"),str)):
            return None
        bridge=sender.get("is_bot") is True and sender["id"] in self.bridges
        if sender.get("is_bot") is not False and not bridge:
            return None
        name=" ".join(x for x in (sender.get("first_name"),sender.get("last_name")) if isinstance(x,str))
        return GroupEvent(chat["id"],m["message_id"],sender["id"],name,m["text"],bridge)

    def parse_identity_control(self,update):
        # No ordinary private chats, groups, topics or bot relays can prove
        # identity here. Sender and direct private chat must be the same ID.
        m=update.get("message")
        if not isinstance(m,dict) or not isinstance(m.get("chat"),dict) or not isinstance(m.get("from"),dict):
            return None
        chat,sender=m["chat"],m["from"]
        if (chat.get("type")!="private" or not positive(chat.get("id")) or
            not positive(sender.get("id")) or chat["id"]!=sender["id"] or sender["id"]==self.id or
            sender.get("is_bot") is not False or not positive(m.get("message_id")) or
            any(k in m for k in ("sender_chat","message_thread_id","forward_origin","forward_date","forward_from","forward_from_chat","forward_sender_name","via_bot","is_automatic_forward")) or
            m.get("is_topic_message") is True or not is_identity_command(m.get("text"))):
            return None
        name=" ".join(x for x in (sender.get("first_name"),sender.get("last_name")) if isinstance(x,str))
        return PrivateIdentityEvent(sender["id"],name,m["text"])

    def send_identity_control(self,event,text):
        # This is a private reply solely to the user who issued an identity
        # control command. The room send API stays strictly group-only.
        if (not self.ready or not isinstance(event,PrivateIdentityEvent) or not positive(event.actor) or
            event.actor==self.id or not is_identity_command(event.text) or not isinstance(text,str) or not text.strip() or
            len(text.encode("utf-16-le"))//2>4096):
            raise TelegramFailure("telegram_invalid_identity_reply",rejected=True)
        reply=self._call("sendMessage",{"chat_id":event.actor,"text":text,"link_preview_options":{"is_disabled":True}})
        if (not isinstance(reply,dict) or not positive(reply.get("message_id")) or
            not isinstance(reply.get("chat"),dict) or reply["chat"].get("type")!="private" or
            reply["chat"].get("id")!=event.actor):
            raise TelegramFailure("telegram_response_invalid")
        return reply["message_id"]

    def send(self,chat,text):
        if (not self.ready or not group_id(chat) or not isinstance(text,str) or not text.strip() or
            len(text.encode("utf-16-le"))//2>4096):
            raise TelegramFailure("telegram_invalid_group_send",rejected=True)
        if chat not in self.approved_groups:
            raise TelegramFailure("telegram_group_not_preflighted",not_attempted=True)
        # Recheck the chat type before sending; a negative ID alone is not
        # enough to distinguish a channel, plain group, or a forum.
        try:
            info=self._call("getChat",{"chat_id":chat})
            if (not isinstance(info,dict) or info.get("id")!=chat or info.get("type") not in ("group","supergroup")
                or info.get("is_forum") is True):
                raise TelegramFailure("telegram_not_plain_group")
        except TelegramFailure as exc:
            raise TelegramFailure(exc.reason,retry_after=exc.retry_after,not_attempted=True) from None
        # No thread ID, reply target, parse mode or private-chat destination.
        result=self._call("sendMessage",{"chat_id":chat,"text":text,"link_preview_options":{"is_disabled":True}})
        if (not isinstance(result,dict) or not positive(result.get("message_id")) or
            not isinstance(result.get("chat"),dict) or result["chat"].get("id")!=chat or
            result["chat"].get("type") not in ("group","supergroup") or
            result["chat"].get("is_forum") is True or result.get("is_topic_message") is True):
            raise TelegramFailure("telegram_response_invalid")
        return result["message_id"]


class GroupAdapter:
    def __init__(self,bot,router):
        self.bot,self.router=bot,router

    def poll_once(self,timeout=10):
        offset=self.router.cursor_plan(self.bot.id)
        batch=self.bot.updates(offset,timeout=timeout)
        count=0
        for update in batch:
            identity=self.bot.parse_identity_control(update)
            if identity is not None:
                reply=self.router.receive_telegram_identity(bot=self.bot.id,update=update["update_id"],
                    actor=identity.actor,name=identity.name,text=identity.text)
                if reply is not None:
                    try:
                        self.bot.send_identity_control(identity,reply)
                    except TelegramFailure as exc:
                        self.router.transport_fault("telegram_identity_reply_failed")
                        if not exc.rejected:
                            raise
                continue
            event=self.bot.parse(update)
            kw={} if event is None else dict(chat=event.chat,message=event.message,actor=event.actor,
                                             name=event.name,text=event.text,trusted_bridge=event.bridge)
            count+=self.router.receive_telegram(bot=self.bot.id,update=update["update_id"],**kw)=="room"
        return count

    def inspect_expired_cursor(self):
        """Explicit zero-offset probe without acknowledging old IDs.
        Nonempty ambiguous batches are not processed or discarded."""
        if self.bot.updates(0,timeout=0):
            raise RuleError("telegram_cursor_review")
        self.router.rotate_empty_cursor(self.bot.id)

    def send_one(self):
        delivery=self.router.claim("telegram")
        if delivery is None:
            return False
        try:
            self.bot.send(int(delivery.target),delivery.body)
        except TelegramFailure as exc:
            if exc.not_attempted:
                self.router.defer(delivery,delay_seconds=max(5,exc.retry_after))
                raise
            self.router.finish(delivery.id,"rejected" if exc.rejected else "unknown")
            if not exc.rejected:
                raise
        except BaseException:
            self.router.finish(delivery.id,"unknown")
            raise
        else:
            self.router.finish(delivery.id,"sent")
        return True
