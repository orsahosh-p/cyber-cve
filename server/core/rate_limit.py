import math
import threading
import time
from collections import defaultdict, deque

from server.exceptions import RateLimitError


class RateLimiter:

    def __init__(self, limit: int, window: float = 60):
        self.limit = limit
        self.window = window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str):
        now = time.monotonic()
        with self.lock:
            hits = self.hits[key]
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                raise RateLimitError(max(1, math.ceil(self.window - (now - hits[0]))))
            hits.append(now)
