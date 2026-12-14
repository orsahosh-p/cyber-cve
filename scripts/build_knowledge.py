import argparse
import csv
import io
import re
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import requests

from engine.config import KNOWLEDGE_DIR, RAG_DIR
from engine.retrieval import RetrievalService

CWE_CSV_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
NVD_CWE = {
    "NVD-CWE-Other": "Other weakness not in the NVD CWE list",
    "NVD-CWE-noinfo": "Insufficient information to pick a CWE",
}
CVSS_FIELDS = {
    "attack_vector": "AV",
    "attack_complexity": "AC",
    "privileges_required": "PR",
    "user_interaction": "UI",
    "scope": "S",
    "confidentiality_impact": "C",
    "integrity_impact": "I",
    "availability_impact": "A",
}


def parse_args():
    parser = argparse.ArgumentParser(description="Build the CWE reference, product dictionary and example index")
    parser.add_argument("--train", default="data/dataset/train.jsonl")
    parser.add_argument("--top-cwe", type=int, default=50)
    parser.add_argument("--min-product-count", type=int, default=2)
    parser.add_argument("--skip-index", action="store_true")
    parser.add_argument("--batch", type=int, default=64)
    return parser.parse_args()


def load_cwe_names(cache: Path) -> dict:
    if not cache.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        response = requests.get(CWE_CSV_URL, timeout=60)
        response.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            cache.write_bytes(archive.read(archive.namelist()[0]))

    names = {}
    for row in csv.DictReader(io.StringIO(cache.read_text(encoding="utf-8"))):
        alias = ""
        for part in row.get("Alternate Terms", "").split("::"):
            if part.startswith("TERM:"):
                alias = part.removeprefix("TERM:").split(":")[0].strip()
                break
        names[f"CWE-{row['CWE-ID']}"] = {"name": row["Name"].strip(), "alias": alias}
    return names


def sentences(text: str, limit: int) -> str:
    text = re.sub(r"\s*\[REF-\d+\]", "", text).strip()
    out = ""
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        if out and len(out) + len(sentence) > limit:
            break
        out = f"{out} {sentence}".strip()
    return out[:limit]


def parse_entries(field: str) -> list[dict]:
    entries = []
    for chunk in field.split("::"):
        if not chunk:
            continue
        parts = chunk.split(":")
        entry = {}
        for key, value in zip(parts[0::2], parts[1::2]):
            entry.setdefault(key, []).append(value)
        entries.append(entry)
    return entries


def build_cwe_details(cache: Path, used: set) -> dict:
    details = {}
    for row in csv.DictReader(io.StringIO(cache.read_text(encoding="utf-8"))):
        cwe = f"CWE-{row['CWE-ID']}"
        if cwe not in used:
            continue
        impacts = []
        for entry in parse_entries(row.get("Common Consequences", "")):
            for impact in entry.get("IMPACT", []):
                if impact not in impacts:
                    impacts.append(impact)
        mitigations = []
        for entry in parse_entries(row.get("Potential Mitigations", "")):
            text = sentences(" ".join(entry.get("DESCRIPTION", [])), 260)
            if text and text not in [m["text"] for m in mitigations]:
                mitigations.append({"phase": ", ".join(entry.get("PHASE", [])), "text": text})
        details[cwe] = {
            "description": sentences(row.get("Description", ""), 420),
            "likelihood": row.get("Likelihood of Exploit", "").strip() or None,
            "impacts": impacts[:5],
            "mitigations": mitigations[:3],
        }
    return details


def build_cwe_reference(examples: list[dict], names: dict, top: int) -> list[dict]:
    counts = Counter(c for e in examples for c in e["answer"]["cwe"])
    vectors = defaultdict(Counter)

    for e in examples:
        vector = tuple(e["answer"].get(field) for field in CVSS_FIELDS)
        for cwe in e["answer"]["cwe"]:
            vectors[cwe][vector] += 1

    reference = []
    for cwe, count in counts.most_common():
        if cwe not in names:
            continue
        typical = dict(zip(CVSS_FIELDS, vectors[cwe].most_common(1)[0][0]))
        reference.append({"id": cwe, "count": count, **names[cwe], "typical": typical})
        if len(reference) == top:
            break
    return reference


def build_products(examples: list[dict], min_count: int) -> dict:
    pairs = Counter((p["vendor"], p["product"]) for e in examples for p in {(x["vendor"], x["product"]): x for x in e["answer"]["products"]}.values())
    products = defaultdict(list)
    for (vendor, product), count in pairs.most_common():
        if count >= min_count:
            products[product].append([vendor, count])
    return dict(sorted(products.items()))


def build_index(examples: list[dict], batch: int):
    RAG_DIR.mkdir(parents=True, exist_ok=True)
    retrieval = RetrievalService(load=False)
    vectors = []

    for start in range(0, len(examples), batch):
        chunk = [e["description"] for e in examples[start:start + batch]]
        vectors.append(retrieval.embed(chunk, query=False))
        print(f"embedded {min(start + batch, len(examples))}/{len(examples)}", flush=True)

    matrix = np.vstack(vectors).astype(np.float16)
    np.save(RAG_DIR / "embeddings.npy", matrix)

    with open(RAG_DIR / "examples.jsonl", "w", encoding="utf-8") as f:
        for e in examples:
            f.write(json.dumps({"cve_id": e["cve_id"], "description": e["description"], "answer": e["answer"]}, ensure_ascii=False) + "\n")


def main():
    args = parse_args()
    examples = [json.loads(line) for line in open(args.train, encoding="utf-8")]

    names = load_cwe_names(Path("data/cwe/1000.csv"))
    KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)

    used = {cwe for example in examples for cwe in example["answer"]["cwe"]}
    cwe_names = {cwe: names[cwe]["name"] for cwe in sorted(used) if cwe in names}
    cwe_names.update(NVD_CWE)
    with open(KNOWLEDGE_DIR / "cwe_names.json", "w", encoding="utf-8") as f:
        json.dump(cwe_names, f, indent=0, ensure_ascii=False)

    with open(KNOWLEDGE_DIR / "cwe_details.json", "w", encoding="utf-8") as f:
        json.dump(build_cwe_details(Path("data/cwe/1000.csv"), used), f, indent=0, ensure_ascii=False)

    reference = build_cwe_reference(examples, names, args.top_cwe)
    with open(KNOWLEDGE_DIR / "cwe_reference.json", "w", encoding="utf-8") as f:
        json.dump(reference, f, indent=1, ensure_ascii=False)

    products = build_products(examples, args.min_product_count)
    with open(KNOWLEDGE_DIR / "products.json", "w", encoding="utf-8") as f:
        json.dump(products, f, ensure_ascii=False, separators=(",", ":"))

    print(f"cwe reference: {len(reference)} entries, products: {len(products)}")

    if not args.skip_index:
        build_index(examples, args.batch)
        print(f"index: {len(examples)} examples in {RAG_DIR}")


if __name__ == "__main__":
    main()
