"""Puts the result of an evaluation run on the welcome page (server/frontend/accuracy.json).

    python -m scripts.publish_accuracy night_1000
"""
import argparse
import json
from pathlib import Path

LABELS = {
    "cwe": "CWE", "products": "Products", "attack_vector": "Attack vector", "attack_complexity": "Attack complexity",
    "privileges_required": "Privileges", "user_interaction": "User interaction", "scope": "Scope",
    "confidentiality_impact": "Confidentiality", "integrity_impact": "Integrity", "availability_impact": "Availability",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name", help="the --name of the evaluate run")
    parser.add_argument("--eval-dir", default="data/eval")
    parser.add_argument("--out", default="server/frontend/accuracy.json")
    args = parser.parse_args()

    summary = json.loads(Path(args.eval_dir, f"{args.name}.summary.json").read_text())
    fields = sorted(summary["fields"].items(), key=lambda item: -item[1])
    published = {
        "count": summary["count"],
        "score": round(summary["avg_score"]),
        "perfect": summary["perfect"],
        "failed": summary["failed"],
        "avg_seconds": summary["avg_seconds"],
        "model": summary["model"],
        "finished": summary.get("finished"),
        "years": "2024–2025",
        "fields": [{"field": field, "label": LABELS.get(field, field), "value": round(value)} for field, value in fields],
    }
    Path(args.out).write_text(json.dumps(published, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{args.out}: {published['score']}% on {published['count']} CVEs")


if __name__ == "__main__":
    main()
