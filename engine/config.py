import os
import re
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

NVD_API_KEY = os.getenv("NVD_API_KEY")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

TEST_CVE_IDS = [
    "CVE-2019-1010218", "CVE-2021-44228", "CVE-2014-0160", "CVE-2021-4034",
    "CVE-2016-5195", "CVE-2021-3156", "CVE-2017-0199", "CVE-2020-11022",
    "CVE-2017-13077", "CVE-2008-4250", "CVE-2017-0144", "CVE-2014-6271",
    "CVE-2018-11776", "CVE-2019-0708", "CVE-2020-1472", "CVE-2021-26855",
    "CVE-2022-22965", "CVE-2022-0847", "CVE-2017-5638", "CVE-2019-19781",
]

FIELDS = [
  "cwe",
  "products",
  "attack_vector",
  "attack_complexity",
  "privileges_required",
  "user_interaction",
  "scope",
  "confidentiality_impact",
  "integrity_impact",
  "availability_impact"
]

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
MODELS_NAME = ["qwen3:1.7b"]
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "300"))

EXTRACTION_PROMPT = """
Extract vulnerability data from the CVE description. Return only JSON.

Format:
{
  "cwe": ["CWE-<number>"],
  "products": [{"vendor": "<string>", "product": "<string>", "version_end": "<string> | null"}],
  "attack_vector": "NETWORK | ADJACENT_NETWORK | LOCAL | PHYSICAL | null",
  "attack_complexity": "LOW | HIGH | null",
  "privileges_required": "NONE | LOW | HIGH | null",
  "user_interaction": "NONE | REQUIRED | null",
  "scope": "UNCHANGED | CHANGED | null",
  "confidentiality_impact": "NONE | LOW | HIGH | null",
  "integrity_impact": "NONE | LOW | HIGH | null",
  "availability_impact": "NONE | LOW | HIGH | null"
}

Rules:
- cwe: CWE ID from the text, otherwise the closest fitting one (buffer overflow -> CWE-120).
- vendor, product: lowercase with "_", without words like "latest" or "version".
- version_end: only the version number from "before X", "through X", "up to X", "X and earlier".
- attack_vector: remote -> NETWORK, same LAN/Wi-Fi/Bluetooth -> ADJACENT_NETWORK, needs code on the machine -> LOCAL, physical access -> PHYSICAL.
- attack_complexity: HIGH only if the attack depends on conditions the attacker cannot control (race condition, man-in-the-middle position, non-default configuration), otherwise LOW.
- privileges_required: no login -> NONE, authenticated user -> LOW, admin/root -> HIGH.
- user_interaction: REQUIRED only if a victim must open a file, click a link or visit a page.
- scope: CHANGED if the impact reaches beyond the vulnerable component (XSS in the victim's browser, VM or container escape, sandbox escape), otherwise UNCHANGED.
- impacts, only what the text says: DoS -> availability HIGH, others NONE; reading data -> confidentiality; changing data -> integrity; code execution -> all HIGH.
- Use null only if the info is really missing. Do not invent products or versions.
"""

# the project root; in the Mac app it is the folder the bundle unpacks to
ROOT_DIR = Path(__file__).resolve().parents[1]
KNOWLEDGE_DIR = ROOT_DIR / "engine" / "knowledge"
RAG_DIR = Path(os.getenv("RAG_DIR", ROOT_DIR / "data" / "knowledge"))
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")

USE_SCHEMA = True
INSTRUCTION = "detailed"
RAG_EXAMPLES = 5
NORMALIZE_PRODUCTS = True
VOTE_FIELDS = (
    "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
    "confidentiality_impact", "integrity_impact", "availability_impact",
)
VOTE_NEIGHBOURS = 10
VOTE_MIN = 0.7
CWE_CANDIDATES = 5
CANDIDATE_POOL = 20
MIN_SIMILARITY = 0.68
LOW_AGREEMENT = 0.6
MAX_DESCRIPTION_LENGTH = 5000
