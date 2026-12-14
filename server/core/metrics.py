import threading
import time
from collections import defaultdict, deque

WINDOW = 500


class Metrics:

    def __init__(self):
        self.started = time.time()
        self.lock = threading.Lock()
        self.endpoints = defaultdict(lambda: {"count": 0, "errors": 0, "times": deque(maxlen=WINDOW)})
        self.extractions = deque(maxlen=10_000)
        self.counts = {"requests": 0, "errors": 0, "extractions": 0}

    def record_request(self, path: str, status: int, ms: float):
        with self.lock:
            entry = self.endpoints[path]
            entry["count"] += 1
            entry["errors"] += status >= 400
            entry["times"].append(ms)
            self.counts["requests"] += 1
            self.counts["errors"] += status >= 400

    def record_extraction(self, seconds: float):
        with self.lock:
            self.extractions.append((time.time(), seconds))
            self.counts["extractions"] += 1

    def totals(self) -> dict:
        """Counters since start, for rates between two moments."""
        with self.lock:
            return dict(self.counts)

    def snapshot(self) -> dict:
        now = time.time()
        with self.lock:
            endpoints = [
                {
                    "path": path,
                    "count": entry["count"],
                    "errors": entry["errors"],
                    "avg_ms": round(sum(entry["times"]) / len(entry["times"]), 1) if entry["times"] else None,
                    "p95_ms": round(percentile(entry["times"], 95), 1) if entry["times"] else None,
                }
                for path, entry in sorted(self.endpoints.items())
            ]
            durations = [seconds for _, seconds in self.extractions]
            last_minute = sum(1 for at, _ in self.extractions if at > now - 60)

        avg = sum(durations) / len(durations) if durations else None
        return {
            "uptime_seconds": round(now - self.started),
            "requests": sum(e["count"] for e in endpoints),
            "errors": sum(e["errors"] for e in endpoints),
            "extractions": len(durations),
            "extractions_last_minute": last_minute,
            "avg_model_seconds": round(avg, 2) if avg else None,
            "capacity_per_minute": round(60 / avg, 1) if avg else None,
            "endpoints": endpoints,
        }


def percentile(values, q: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q / 100 * (len(ordered) - 1))))
    return ordered[index]
