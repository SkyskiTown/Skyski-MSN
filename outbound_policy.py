"""Conservative local outbound safety, not a complete CrossTalk moderator.

No message is sent to an external classifier or logged by this module.
Rules apply to both MSN service profiles. The original message is not modified.
"""
from collections import deque
from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
import time
import unicodedata
from urllib.parse import urlsplit, unquote


class PolicyRejected(ValueError):
    """Explicit NOT-sent decision. Only a fixed code is exposed."""
    def __init__(self, code="policy_blocked"):
        if code not in ("policy_blocked","rate_limited"):
            raise ValueError("Invalid rejection code")
        self.code=code
        super().__init__(code)


def normalized(value):
    # Normalize for detection only; keep legitimate original Unicode text.
    value=unicodedata.normalize("NFKC",value).casefold().replace("’", "'").replace("‘", "'")
    value="".join(c for c in value if unicodedata.category(c)!="Cf")
    return " ".join(value.split())


# Deliberately short, high-risk phrases. Avoid blanket bans on ordinary
# identity, political, medical or sexual-health vocabulary and names.
_DEFAULT_PHRASES=(
    "i will kill you","i'm going to kill you","i will find and kill you",
    "我要杀了你","我會殺了你","我要殺了你","我会杀了你",
    "send me nudes","send nudes","给我发裸照","給我發裸照","发裸照给我","發裸照給我",
)
_URL=re.compile(r"(?i)\bhttps?://[^\s<>\x00-\x1f]+|\bwww\.[^\s<>\x00-\x1f]+")
_UNSAFE_SCHEME=re.compile(r"(?<![\w])(?:javascript\s*:|vbscript\s*:|data\s*:\s*(?:text/html|application/(?:javascript|x-javascript)))",re.I)
_PRIVATE_KEY=re.compile(r"-----\s*begin\s+(?:[a-z0-9]+\s+)*private\s+key\s*-----",re.I)


def _host(value):
    if not isinstance(value,str) or not value or len(value)>253:
        raise ValueError("Invalid policy domain")
    try:
        host=value.rstrip(".").encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise ValueError("Invalid policy domain") from None
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?",host) or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in host.split(".")):
        raise ValueError("Invalid policy domain")
    return host


def _phrase_pattern(value):
    # ASCII word boundaries avoid matching substrings of ordinary words.
    # CJK phrases use contiguous substring checks.
    return re.compile((r"(?<![a-z0-9])" if value[0].isascii() and value[0].isalnum() else "")+
                      re.escape(value)+(r"(?![a-z0-9])" if value[-1].isascii() and value[-1].isalnum() else ""))


@dataclass(frozen=True)
class OutboundPolicy:
    blocked_phrases: tuple[str,...] = ()
    blocked_domains: tuple[str,...] = ()

    def __post_init__(self):
        if not isinstance(self.blocked_phrases,tuple) or len(self.blocked_phrases)>200:
            raise ValueError("Invalid policy phrase list")
        if not isinstance(self.blocked_domains,tuple) or len(self.blocked_domains)>200:
            raise ValueError("Invalid policy domain list")
        words=[]
        for phrase in self.blocked_phrases:
            if not isinstance(phrase,str) or len(phrase)>200:
                raise ValueError("Invalid policy phrase")
            phrase=normalized(phrase)
            if not 2<=len(phrase)<=200:
                raise ValueError("Invalid policy phrase")
            words.append(phrase)
        domains=tuple(sorted({_host(h) for h in self.blocked_domains}))
        object.__setattr__(self,"blocked_phrases",tuple(sorted(set(words))))
        object.__setattr__(self,"blocked_domains",domains)
        object.__setattr__(self,"_patterns",tuple(_phrase_pattern(p) for p in
                                                 dict.fromkeys((*_DEFAULT_PHRASES,*words))))

    def check(self,text):
        if not isinstance(text,str) or len(text)>1200:
            raise ValueError("Invalid message")
        folded=normalized(text)
        if (any(pattern.search(folded) for pattern in self._patterns)
                or _PRIVATE_KEY.search(folded) or _UNSAFE_SCHEME.search(folded)):
            raise PolicyRejected()
        for match in _URL.finditer(folded):
            token=match.group(0).rstrip(".,;!?)]}，。！？；")
            try:
                candidate=token if token.startswith(("https://","http://")) else "https://"+token
                parsed=urlsplit(candidate.replace("\\","/"))
                if parsed.password is not None or parsed.username is not None:
                    raise PolicyRejected()
                host=_host(unquote(parsed.hostname)) if parsed.hostname else None
            except PolicyRejected:
                raise
            except ValueError:
                # A malformed or non-DNS URL is not proof of abuse. Direct
                # scheme rules still apply; this checker never visits links.
                continue
            if host and any(host==domain or host.endswith("."+domain) for domain in self.blocked_domains):
                raise PolicyRejected()


DEFAULT_POLICY=OutboundPolicy()


class SendBudget:
    """Per-runtime monotonic anti-flood limits shared by all send sources.

    Store only a keyed digest for short-term duplicate detection, no text.
    Claim before actual wire send; ambiguous sends still consume allowance.
    A restart resets this local rolling window, not the durable outbox.
    """
    def __init__(self,*,clock=time.monotonic):
        self.clock=clock
        self._secret=secrets.token_bytes(32)
        self._attempts=deque()

    def claim(self,provider,account,peer,text):
        now=self.clock()
        while self._attempts and self._attempts[0][0]<=now-60:
            self._attempts.popleft()
        digest=hmac.new(self._secret,normalized(text).encode("utf-8"),hashlib.sha256).digest()
        scope=(provider,account)
        account_count=peer_count=repeat_count=0
        for at,route,recipient,old_digest in self._attempts:
            if route==scope:
                account_count+=1
                if recipient==peer:
                    peer_count+=1
                    if at>now-30 and hmac.compare_digest(old_digest,digest):
                        repeat_count+=1
        # Conservative local limits, NOT published CrossTalk server quotas.
        if account_count>=30 or peer_count>=10 or repeat_count>=3:
            raise PolicyRejected("rate_limited")
        self._attempts.append((now,scope,peer,digest))
