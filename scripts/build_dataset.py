import argparse
import gzip
import json
import random
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from engine.config import NVD_API_KEY, NVD_URL, TEST_CVE_IDS
from engine.cve_service import CVEService

ANSWER_KEYS = [
    "cwe",
    "products",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
]

WINDOW_DAYS = 119
PAGE_SIZE = 2000


def parse_args():
    parser = argparse.ArgumentParser(description="Build a labelled CVE dataset from NVD")
    parser.add_argument("--from-year", type=int, default=2018)
    parser.add_argument("--to-year", type=int, default=2025)
    parser.add_argument("--valid-year", type=int, default=2023)
    parser.add_argument("--test-from-year", type=int, default=2024)
    parser.add_argument("--train-size", type=int, default=0)
    parser.add_argument("--eval-size", type=int, default=500)
    parser.add_argument("--max-products", type=int, default=5)
    parser.add_argument("--max-chars", type=int, default=2200)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--raw-dir", default="data/nvd")
    parser.add_argument("--out-dir", default="data/dataset")
    return parser.parse_args()


def windows(from_year: int, to_year: int):
    start = datetime(from_year, 1, 1, tzinfo=timezone.utc)
    end = min(datetime(to_year + 1, 1, 1, tzinfo=timezone.utc), datetime.now(timezone.utc))

    while start < end:
        stop = min(start + timedelta(days=WINDOW_DAYS), end)
        yield start, stop
        start = stop


def nvd_time(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_page(session, raw_dir: Path, start: datetime, stop: datetime, index: int) -> dict:
    path = raw_dir / f"{start:%Y%m%d}_{stop:%Y%m%d}_{index}.json.gz"

    if path.exists():
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)

    params = {
        "pubStartDate": nvd_time(start),
        "pubEndDate": nvd_time(stop),
        "resultsPerPage": PAGE_SIZE,
        "startIndex": index,
        "noRejected": "",
    }

    response = session.get(NVD_URL, params=params, timeout=180)
    response.raise_for_status()
    data = response.json()

    with gzip.open(path, "wt", encoding="utf-8") as f:
        json.dump(data, f)

    time.sleep(0.7 if NVD_API_KEY else 6.5)
    return data


def download(session, raw_dir: Path, from_year: int, to_year: int):
    for start, stop in windows(from_year, to_year):
        index = 0
        while True:
            data = fetch_page(session, raw_dir, start, stop, index)
            items = data.get("vulnerabilities") or []
            total = data.get("totalResults", 0)

            print(f"{start:%Y-%m-%d} – {stop:%Y-%m-%d}: {min(index + len(items), total)}/{total}", flush=True)

            for item in items:
                yield item["cve"]

            index += len(items)
            if not items or index >= total:
                break


def to_example(service: CVEService, cve: dict, max_products: int, max_chars: int) -> dict | None:
    if cve.get("vulnStatus") in ("Rejected", "Reserved"):
        return None

    parsed = service.parse(cve)
    description = (parsed["description"] or "").strip()

    if not description or description.startswith("** "):
        return None

    if not parsed["cwe"] or not parsed["products"] or not parsed["attack_vector"]:
        return None

    if len(parsed["products"]) > max_products:
        return None

    answer = {key: parsed[key] for key in ANSWER_KEYS}

    if len(description) + len(json.dumps(answer, ensure_ascii=False)) > max_chars:
        return None

    return {
        "cve_id": parsed["cve_id"],
        "published": cve.get("published", "")[:10],
        "description": description,
        "answer": answer,
    }


def write_split(out_dir: Path, name: str, examples: list[dict]):
    with open(out_dir / f"{name}.jsonl", "w", encoding="utf-8") as f:
        for example in examples:
            f.write(json.dumps(example, ensure_ascii=False) + "\n")


def describe(name: str, examples: list[dict]) -> dict:
    av = Counter(e["answer"]["attack_vector"] for e in examples)
    cwe = Counter(c for e in examples for c in e["answer"]["cwe"])
    return {
        "count": len(examples),
        "attack_vector": dict(av.most_common()),
        "top_cwe": dict(cwe.most_common(15)),
        "distinct_cwe": len(cwe),
    }


def main():
    args = parse_args()
    random.seed(args.seed)

    raw_dir = Path(args.raw_dir)
    out_dir = Path(args.out_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    service = CVEService()
    session = service.session

    excluded = set(TEST_CVE_IDS)
    seen_descriptions = set()
    pools = {"train": [], "valid": [], "test": []}
    skipped = 0

    for cve in download(session, raw_dir, args.from_year, args.to_year):
        example = to_example(service, cve, args.max_products, args.max_chars)

        if example is None or example["cve_id"] in excluded:
            skipped += 1
            continue

        key = example["description"].lower()
        if key in seen_descriptions:
            skipped += 1
            continue
        seen_descriptions.add(key)

        year = int(example["published"][:4])

        if year >= args.test_from_year:
            pools["test"].append(example)
        elif year == args.valid_year:
            pools["valid"].append(example)
        elif year < args.valid_year:
            pools["train"].append(example)

    sizes = {"train": args.train_size, "valid": args.eval_size, "test": args.eval_size}
    stats = {"skipped": skipped, "available": {k: len(v) for k, v in pools.items()}}

    for name, pool in pools.items():
        random.shuffle(pool)
        chosen = pool[:sizes[name]] if sizes[name] else pool
        write_split(out_dir, name, chosen)
        stats[name] = describe(name, chosen)

    with open(out_dir / "stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)

    print(json.dumps({k: stats[k]["count"] for k in pools}, indent=2))
    print(f"Saved to {out_dir.resolve()}")


if __name__ == "__main__":
    main()
