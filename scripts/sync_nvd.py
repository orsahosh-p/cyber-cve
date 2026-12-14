import argparse
import json
import time
from datetime import datetime, timedelta, timezone

from engine.config import NVD_API_KEY, NVD_URL, RAG_DIR, TEST_CVE_IDS
from engine.cve_service import CVEService
from engine.retrieval import RetrievalService
from scripts.build_dataset import PAGE_SIZE, WINDOW_DAYS, nvd_time, to_example

STATE = RAG_DIR / "sync.json"


def parse_args():
    parser = argparse.ArgumentParser(description="Add new and changed NVD CVEs to the example index")
    parser.add_argument("--days", type=int, default=None, help="look back this many days instead of the last sync")
    parser.add_argument("--splits", nargs="*", default=[], help="also add these dataset splits, e.g. valid test")
    parser.add_argument("--max-products", type=int, default=5)
    parser.add_argument("--max-chars", type=int, default=2200)
    parser.add_argument("--batch", type=int, default=64)
    return parser.parse_args()


def last_sync() -> datetime | None:
    if not STATE.exists():
        return None
    return datetime.fromisoformat(json.loads(STATE.read_text())["last"])


def changed(service: CVEService, start: datetime, end: datetime):
    while start < end:
        stop = min(start + timedelta(days=WINDOW_DAYS), end)
        index = 0
        while True:
            params = {
                "lastModStartDate": nvd_time(start),
                "lastModEndDate": nvd_time(stop),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": index,
                "noRejected": "",
            }
            response = service.session.get(NVD_URL, params=params, timeout=180)
            response.raise_for_status()
            data = response.json()
            items = data.get("vulnerabilities") or []
            total = data.get("totalResults", 0)
            print(f"{start:%Y-%m-%d} – {stop:%Y-%m-%d}: {min(index + len(items), total)}/{total}", flush=True)

            for item in items:
                yield item["cve"]

            index += len(items)
            time.sleep(0.7 if NVD_API_KEY else 6.5)
            if not items or index >= total:
                break
        start = stop


def add(retrieval: RetrievalService, examples: list[dict], batch: int) -> int:
    added = 0
    for i in range(0, len(examples), batch):
        added += retrieval.add(examples[i:i + batch])
    return added


def main():
    args = parse_args()
    retrieval = RetrievalService()
    if not retrieval.ready:
        raise SystemExit("Build the index first: python -m scripts.build_knowledge")

    for split in args.splits:
        rows = [json.loads(line) for line in open(f"data/dataset/{split}.jsonl", encoding="utf-8")]
        print(f"{split}: added {add(retrieval, rows, args.batch)} of {len(rows)}")

    end = datetime.now(timezone.utc)
    start = end - timedelta(days=args.days) if args.days else last_sync()
    if start is None:
        print("No previous sync, use --days to choose how far back to look")
        return

    service = CVEService()
    examples = []
    for cve in changed(service, start, end):
        example = to_example(service, cve, args.max_products, args.max_chars)
        if example and example["cve_id"] not in TEST_CVE_IDS:
            examples.append(example)

    print(f"NVD: added {add(retrieval, examples, args.batch)} of {len(examples)} usable CVEs, {len(retrieval.examples)} in total")
    STATE.write_text(json.dumps({"last": end.isoformat()}))


if __name__ == "__main__":
    main()
