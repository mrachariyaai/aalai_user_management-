"""Fixed-window rate limits per client IP."""
from __future__ import annotations

import logging
import math
import time
from typing import Callable

from aalai_common.kv import KV

log = logging.getLogger("aalai.gateway.ratelimit")

WINDOW_S = 60
# Requests per client IP in each window: the defaults of the gateway settings that set them (main.GatewaySettings).
ALL_LIMIT = 300  # every request
OTP_LIMIT = 20  # one-time-code requests
OTP_PREFIX = "/v1/auth/otp"


def bucket_limits(all_requests: int = ALL_LIMIT, otp: int = OTP_LIMIT) -> list[tuple[str, str | None, int]]:
    """(bucket, path prefix or None for every request, requests per window)."""
    return [("all", None, all_requests), ("otp", OTP_PREFIX, otp)]


LIMITS = bucket_limits()


class FixedWindowLimiter:
    def __init__(self, kv: KV, clock: Callable[[], float] = time.time,
                 limits: list[tuple[str, str | None, int]] = LIMITS, window_s: int = WINDOW_S):
        self.kv, self.clock, self.limits, self.window_s = kv, clock, limits, window_s

    def check(self, client: str, path: str) -> int | None:
        """Count one request. Returns None if allowed, else the seconds until the window resets.

        If the counter store is unreachable the request is allowed (fail open): the gateway
        stays usable, and sensitive endpoints keep their own per-account attempt limits.
        """
        now = self.clock()
        window = int(now // self.window_s)
        retry = math.ceil(self.window_s - now % self.window_s) or self.window_s
        blocked = False
        for bucket, prefix, limit in self.limits:
            if prefix is not None and not (path == prefix or path.startswith(prefix + "/")):
                continue
            try:
                count = self.kv.incr(f"rl:{bucket}:{client}:{window}", ttl_s=self.window_s + 1)
            except Exception as e:
                log.warning("rate limit store unavailable, allowing request: %s", e)
                return None
            blocked = blocked or count > limit
        return retry if blocked else None
