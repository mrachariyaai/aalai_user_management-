"""Small key-value abstraction over Redis, with an in-memory twin for tests."""
from __future__ import annotations

import threading
import time
from typing import Protocol

import redis


def _now() -> float:
    return time.monotonic()


class KV(Protocol):
    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str, ttl_s: int | None = None) -> None: ...
    def setnx(self, key: str, value: str, ttl_s: int) -> bool: ...
    def incr(self, key: str, ttl_s: int | None = None) -> int: ...
    def delete(self, key: str) -> None: ...
    def ping(self) -> bool: ...


class RedisKV:
    def __init__(self, url: str, prefix: str):
        self._r = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2)
        self._p = prefix

    def get(self, key):
        return self._r.get(self._p + key)

    def set(self, key, value, ttl_s=None):
        self._r.set(self._p + key, value, ex=ttl_s)

    def setnx(self, key, value, ttl_s):
        return bool(self._r.set(self._p + key, value, ex=ttl_s, nx=True))

    # Redis 6 has no EXPIRE NX, so set the TTL atomically on the first increment.
    _INCR_TTL = ("local v = redis.call('INCR', KEYS[1]) "
                 "if v == 1 and tonumber(ARGV[1]) > 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end "
                 "return v")

    def incr(self, key, ttl_s=None):
        return int(self._r.eval(self._INCR_TTL, 1, self._p + key, int(ttl_s or 0)))

    def delete(self, key):
        self._r.delete(self._p + key)

    def ping(self):
        try:
            return bool(self._r.ping())
        except redis.RedisError:
            return False


class MemoryKV:
    def __init__(self):
        self._d: dict[str, tuple[str, float | None]] = {}
        self._lock = threading.Lock()

    def _live(self, key):
        item = self._d.get(key)
        if item and item[1] is not None and item[1] <= _now():
            del self._d[key]
            return None
        return item

    def get(self, key):
        with self._lock:
            item = self._live(key)
            return item[0] if item else None

    def set(self, key, value, ttl_s=None):
        with self._lock:
            self._d[key] = (str(value), _now() + ttl_s if ttl_s else None)

    def setnx(self, key, value, ttl_s):
        with self._lock:
            if self._live(key):
                return False
            self._d[key] = (str(value), _now() + ttl_s if ttl_s else None)
            return True

    def incr(self, key, ttl_s=None):
        with self._lock:
            item = self._live(key)
            if item:
                value, exp = int(item[0]) + 1, item[1]
            else:
                value, exp = 1, (_now() + ttl_s if ttl_s else None)
            self._d[key] = (str(value), exp)
            return value

    def delete(self, key):
        with self._lock:
            self._d.pop(key, None)

    def ping(self):
        return True
