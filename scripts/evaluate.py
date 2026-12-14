import argparse
import json
import time
from collections import Counter, defaultdict
from pathlib import Path

from server.api.tester import is_match
from engine.config import (
    CWE_CANDIDATES,
    FIELDS,
    INSTRUCTION,
    MODELS_NAME,
    RAG_EXAMPLES,
    VOTE_FIELDS,
    VOTE_MIN,
    VOTE_NEIGHBOURS,
)
from engine.exceptions import AppError, LLMUnavailableError
from engine.llm_service import LLMService, Options

PERFECT = 80
OUTAGE_RETRIES = 10      # a long run waits out a restarting Ollama instead of failing every CVE after it
OUTAGE_WAIT = 30


def parse_args():
    parser = argparse.ArgumentParser(description="Evaluate the extraction pipeline on a dataset split")
    parser.add_argument("--name", required=True)
    parser.add_argument("--model", default=MODELS_NAME[-1])
    parser.add_argument("--schema", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--instruction", choices=["basic", "short", "detailed"], default=INSTRUCTION)
    parser.add_argument("--examples", type=int, default=RAG_EXAMPLES)
    parser.add_argument("--normalize", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--vote", default=",".join(VOTE_FIELDS), help="comma-separated fields taken from neighbour voting, empty for none")
    parser.add_argument("--neighbours", type=int, default=VOTE_NEIGHBOURS)
    parser.add_argument("--cwe-candidates", type=int, default=CWE_CANDIDATES)
    parser.add_argument("--vote-min", type=float, default=VOTE_MIN)
    parser.add_argument("--split", default="test")
    parser.add_argument("--dataset-dir", default="data/dataset")
    parser.add_argument("--resume", action="store_true", help="continue a run that stopped, keeping the CVEs already done")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--out-dir", default="data/eval")
    return parser.parse_args()


def main():
    args = parse_args()
    rows = [json.loads(line) for line in open(f"{args.dataset_dir}/{args.split}.jsonl", encoding="utf-8")]
    rows = rows[:args.limit] if args.limit else rows

    service = LLMService()
    options = Options(schema=args.schema, instruction=args.instruction, examples=args.examples, normalize=args.normalize,
                      vote_fields=tuple(f for f in args.vote.split(",") if f), neighbours=args.neighbours,
                      cwe_candidates=args.cwe_candidates, vote_min=args.vote_min,
                      exclude=frozenset(row["cve_id"] for row in rows))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    field_ok = Counter()
    class_total, class_ok = defaultdict(Counter), defaultdict(Counter)
    scores, times, failed = [], [], 0

    def count(record: dict):
        nonlocal failed
        for field, ok in record["matched"].items():
            field_ok[field] += ok
            if field not in ("cwe", "products"):
                class_total[field][record["expected"][field]] += 1
                class_ok[field][record["expected"][field]] += ok
        scores.append(record["score"])
        times.append(record["seconds"])
        failed += record.get("failed", False)

    path = out_dir / f"{args.name}.jsonl"
    done = {}
    if args.resume and path.exists():
        with open(path, encoding="utf-8") as f:
            done = {r["cve_id"]: r for r in map(json.loads, f) if not r.get("failed")}
        print(f"Resuming: {len(done)} of {len(rows)} already done", flush=True)

    with open(path, "w", encoding="utf-8") as f:
        for i, row in enumerate(rows, 1):
            if row["cve_id"] in done:
                record = done[row["cve_id"]]
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                count(record)
                continue

            expected = row["answer"]
            started = time.perf_counter()
            got, error = None, None
            for attempt in range(OUTAGE_RETRIES + 1):
                try:
                    got = service.process(row["description"], args.model, None, options)
                    break
                except LLMUnavailableError as e:
                    error = e
                    print(f"{row['cve_id']}: model unavailable ({attempt + 1}/{OUTAGE_RETRIES}), waiting {OUTAGE_WAIT}s",
                          flush=True)
                    time.sleep(OUTAGE_WAIT)
                except AppError as e:          # invalid JSON, "not a vulnerability": counted as a miss
                    error = e
                    break
            broken = got is None
            if broken:
                print(f"{row['cve_id']} failed: {error}", flush=True)
                got = {field: [] if field in ("cwe", "products") else None for field in FIELDS}
            seconds = time.perf_counter() - started

            matched = {field: is_match(field, expected, got) for field in FIELDS}
            score = sum(matched.values()) / len(FIELDS) * 100
            got.pop("description", None)
            got.pop("context", None)
            record = {"cve_id": row["cve_id"], "score": score, "seconds": round(seconds, 2), "matched": matched,
                      "expected": expected, "got": got, "failed": broken}
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
            f.flush()
            count(record)

            print(f"{i}/{len(rows)} {row['cve_id']} {score:.0f}%  avg {sum(scores) / len(scores):.1f}%  {seconds:.1f}s", flush=True)

    n = len(rows)
    summary = {
        "name": args.name,
        "finished": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "dataset": f"{args.dataset_dir}/{args.split}.jsonl",
        "model": args.model,
        "options": {key: value for key, value in vars(options).items() if key != "exclude"},
        "count": n,
        "avg_score": round(sum(scores) / n, 1),
        "perfect": sum(s > PERFECT for s in scores),
        "failed": failed,
        "avg_seconds": round(sum(times) / n, 2),
        "fields": {field: round(field_ok[field] / n * 100, 1) for field in FIELDS},
        "classes": {field: {value: f"{class_ok[field][value]}/{total}" for value, total in class_total[field].most_common()}
                    for field in class_total},
    }

    with open(out_dir / f"{args.name}.summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
