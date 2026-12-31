"""Where one-time codes go: the ``OtpSender`` port, and the dev inbox that stands in for delivery.

The notifications sender arrives in Plan 8. Until then the dev inbox is the only sender, and the
app never starts with it in prod: it shows codes to anyone who can reach the service.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Callable, Protocol

from aalai_common.keys import FieldCipher, blind_index
from aalai_common.kv import KV

from .otp import FailClosedKV

INBOX_KEY_LABEL = "authentication:dev-inbox:v1"  # encrypts the codes the dev inbox keeps
INBOX_SIZE = 10  # codes kept per destination
INBOX_TTL_S = 3600


class OtpSender(Protocol):
    def send(self, channel: str, destination: str, code: str, purpose: str) -> None:
        """Deliver ``code`` to ``destination`` (normalized). Neither may ever be logged."""


class DevInboxSender:
    """Keeps the last 10 codes sent to each destination for an hour, for the dev console and tests.

    One KV entry per destination, keyed by the blind index of ``type:normalized`` (so every
    spelling reads the same inbox) and encrypted as a whole, so the KV holds no code in clear.
    """

    def __init__(self, kv: KV, cipher: FieldCipher, index_key: bytes, clock: Callable[[], float] = time.time):
        self.kv = FailClosedKV(kv)
        self.cipher = cipher
        self.index_key = index_key
        self.clock = clock

    def _key(self, channel: str, destination: str) -> str:
        return "dev-inbox:" + blind_index(self.index_key, f"{channel}:{destination}")

    def _entries(self, key: str, now: float) -> list[dict]:
        sealed = self.kv.get(key)
        if sealed is None:
            return []
        entries = json.loads(self.cipher.decrypt(sealed, aad=key))
        return [e for e in entries if now - e["sent_at"] < INBOX_TTL_S]

    def send(self, channel: str, destination: str, code: str, purpose: str) -> None:
        # Not atomic, but two sends to one destination never overlap: the resend cooldown is a setnx.
        key, now = self._key(channel, destination), self.clock()
        entries = [{"code": code, "channel": channel, "purpose": purpose, "sent_at": now},
                   *self._entries(key, now)][:INBOX_SIZE]
        self.kv.set(key, self.cipher.encrypt(json.dumps(entries), aad=key), INBOX_TTL_S)

    def read(self, channel: str, destination: str) -> list[dict]:
        """The codes sent to ``destination`` (normalized) in the last hour, newest first."""
        return [{"code": e["code"], "channel": e["channel"], "purpose": e["purpose"],
                 "sent_at": datetime.fromtimestamp(e["sent_at"], timezone.utc).isoformat()}
                for e in self._entries(self._key(channel, destination), self.clock())]
