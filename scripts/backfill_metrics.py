"""Add attack complexity and scope to examples built before these metrics were extracted.

Reads them from the NVD pages cached by build_dataset (data/nvd), optionally asks the NVD for the rest,
and rewrites the dataset splits and the example index in place. The order of the examples is kept,
so the embeddings stay valid. Running it again changes nothing.
"""
import argparse
import gzip
import json
import os
import time
from pathlib import Path

from engine.config import NVD_API_KEY, RAG_DIR
from engine.cve_service import CVEService
from scripts.build_dataset import ANSWER_KEYS

NEW = {"attack_complexity": "attackComplexity", "scope": "scope"}


def parse_args():
    parser = argparse.ArgumentParser(description="Add attack complexity and scope to existing examples")
    parser.add_argument("--raw-dir", default="data/nvd")
    parser.add_argument("--files", nargs="*", default=[
        "data/dataset/train.jsonl", "data/dataset/valid.jsonl", "data/dataset/test.jsonl",
        str(RAG_DIR / "examples.jsonl"),
    ])
    parser.add_argument("--fetch", action="store_true", help="ask the NVD for CVEs that are not cached")
    return parser.parse_args()


def from_cache(raw_dir: Path) -> dict:
    metrics = {}
    for path in sorted(raw_dir.glob("*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for item in json.load(f).get("vulnerabilities") or []:
                cve = item["cve"]
                cvss = CVEService._get_cvss(cve)
                if cvss:
                    metrics[cve["id"]] = {field: cvss.get(key) for field, key in NEW.items()}
    return metrics


def from_nvd(service: CVEService, cve_id: str) -> dict | None:
    try:
        parsed = service.process(service.fetch_data(cve_id))
    except Exception as e:  # noqa: BLE001  one missing CVE must not stop the rest
        print(f"{cve_id}: {e}")
        return None
    finally:
        time.sleep(0.7 if NVD_API_KEY else 6.5)
    return {field: parsed.get(field) for field in NEW}


def ordered(answer: dict) -> dict:
    keys = [k for k in ANSWER_KEYS if k in answer] + [k for k in answer if k not in ANSWER_KEYS]
    return {k: answer[k] for k in keys}


def main():
    args = parse_args()
    metrics = from_cache(Path(args.raw_dir))
    print(f"NVD cache: metrics for {len(metrics)} CVEs")
    service = CVEService() if args.fetch else None

    for name in args.files:
        path = Path(name)
        if not path.exists():
            continue
        rows = [json.loads(line) for line in open(path, encoding="utf-8")]
        added = missing = 0

        for row in rows:
            answer = row["answer"]
            if all(answer.get(field) for field in NEW):
                continue
            cve_id = row.get("cve_id") or ""
            found = metrics.get(cve_id)
            if found is None and service and cve_id.startswith("CVE-"):
                found = metrics[cve_id] = from_nvd(service, cve_id)
            if not found or not all(found.values()):
                missing += 1
                continue
            row["answer"] = ordered({**answer, **found})
            added += 1

        if added:
            tmp = path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                for row in rows:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
            os.replace(tmp, path)
        print(f"{path}: added to {added}, not found for {missing}, {len(rows)} in total")


if __name__ == "__main__":
    main()
