import pytest

from server.core import rate_limit
from server.exceptions import RateLimitError
from server.core.metrics import Metrics, percentile
from server.core.rate_limit import RateLimiter


def test_rate_limiter_blocks_and_recovers(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(rate_limit.time, "monotonic", lambda: clock[0])
    limiter = RateLimiter(limit=2, window=60)

    limiter.check("alice")
    limiter.check("alice")
    with pytest.raises(RateLimitError) as error:
        limiter.check("alice")
    assert error.value.retry_after == 60

    limiter.check("bob")
    clock[0] = 61
    limiter.check("alice")


def test_metrics_snapshot():
    metrics = Metrics()
    metrics.record_request("POST /extract", 200, 100)
    metrics.record_request("POST /extract", 500, 300)
    metrics.record_extraction(6.0)
    metrics.record_extraction(4.0)

    data = metrics.snapshot()

    assert data["requests"] == 2
    assert data["errors"] == 1
    assert data["extractions"] == 2
    assert data["extractions_last_minute"] == 2
    assert data["avg_model_seconds"] == 5.0
    assert data["capacity_per_minute"] == 12.0
    assert data["endpoints"][0] == {"path": "POST /extract", "count": 2, "errors": 1, "avg_ms": 200.0, "p95_ms": 300}


def test_empty_metrics():
    data = Metrics().snapshot()

    assert data["avg_model_seconds"] is None
    assert data["endpoints"] == []


def test_percentile():
    assert percentile(range(1, 101), 95) == 95
    assert percentile([7], 95) == 7
