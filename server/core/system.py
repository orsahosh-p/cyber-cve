"""Server load: a snapshot now and samples of the last hour, kept in memory."""
import os
import threading
import time
from collections import deque

import psutil

from server.config import STATE_DIR

INTERVAL = 10          # seconds between samples
KEEP = 360             # one hour of samples


class SystemMonitor:

    def __init__(self, metrics, jobs=None, interval: float = INTERVAL, start: bool = True):
        self.metrics = metrics
        self.jobs = jobs
        self.interval = interval
        self.samples = deque(maxlen=KEEP)
        self.process = psutil.Process()
        self.process.cpu_percent(None)
        psutil.cpu_percent(None)
        self._last = self._counters()
        self.lock = threading.Lock()
        if start:
            threading.Thread(target=self._run, name="system-monitor", daemon=True).start()

    def _counters(self) -> tuple[float, int, int, int]:
        totals = self.metrics.totals()
        return time.time(), totals["requests"], totals["errors"], totals["extractions"]

    def sample(self) -> dict:
        now, requests, errors, extractions = self._counters()
        then, r0, e0, x0 = self._last
        self._last = (now, requests, errors, extractions)
        minutes = max((now - then) / 60, 1e-9)
        memory = psutil.virtual_memory()
        entry = {
            "t": round(now),
            "cpu": psutil.cpu_percent(None),
            "memory": memory.percent,
            "process_mb": round(self.process.memory_info().rss / 2**20, 1),
            "rpm": round((requests - r0) / minutes, 1),
            "errors_pm": round((errors - e0) / minutes, 1),
            "extractions_pm": round((extractions - x0) / minutes, 2),
        }
        with self.lock:
            self.samples.append(entry)
        return entry

    def _run(self):
        while True:
            time.sleep(self.interval)
            try:
                self.sample()
            except Exception:  # noqa: BLE001  a failed sample must not stop the monitor
                pass

    def snapshot(self) -> dict:
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(str(STATE_DIR if STATE_DIR.exists() else "/"))
        with self.process.oneshot():
            process = {
                "rss_mb": round(self.process.memory_info().rss / 2**20, 1),
                "cpu": self.process.cpu_percent(None),
                "threads": self.process.num_threads(),
            }
        load = os.getloadavg() if hasattr(os, "getloadavg") else (None, None, None)
        with self.lock:
            series = list(self.samples)
        return {
            "cpu": psutil.cpu_percent(None),
            "cpu_count": psutil.cpu_count(),
            "load": [round(v, 2) if v is not None else None for v in load],
            "memory": {"percent": memory.percent, "used_mb": round(memory.used / 2**20),
                       "total_mb": round(memory.total / 2**20)},
            "disk": {"percent": disk.percent, "free_gb": round(disk.free / 2**30, 1),
                     "total_gb": round(disk.total / 2**30, 1)},
            "process": process,
            "jobs": self.jobs.load() if self.jobs else None,
            "interval": self.interval,
            "series": series,
        }
