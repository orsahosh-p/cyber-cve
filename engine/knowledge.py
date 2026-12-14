import difflib
import json
import logging
import re

from engine.config import KNOWLEDGE_DIR

logger = logging.getLogger(__name__)

SHORT = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P",
         "NONE": "N", "LOW": "L", "HIGH": "H", "REQUIRED": "R", "UNCHANGED": "U", "CHANGED": "C"}

TYPICAL_ORDER = ["attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
                 "confidentiality_impact", "integrity_impact", "availability_impact"]
TYPICAL_CODES = {"attack_vector": "AV", "attack_complexity": "AC", "privileges_required": "PR",
                 "user_interaction": "UI", "scope": "S", "confidentiality_impact": "C",
                 "integrity_impact": "I", "availability_impact": "A"}

BASE_PROMPT = """Extract vulnerability data from the CVE description. Return only JSON with these keys:
- cwe: list of CWE IDs, for example ["CWE-79"]
- products: list of {"vendor", "product", "version_end"}
- attack_vector: NETWORK | ADJACENT_NETWORK | LOCAL | PHYSICAL
- attack_complexity: LOW | HIGH
- privileges_required: NONE | LOW | HIGH
- user_interaction: NONE | REQUIRED
- scope: UNCHANGED | CHANGED
- confidentiality_impact, integrity_impact, availability_impact: NONE | LOW | HIGH

Rules:
- vendor, product: lowercase, spaces become "_". Open-source projects without a company usually use vendor "<name>_project".
- version_end: the last affected version from "before X", "through X", "up to X", "X and earlier"; null if not given.
- attack_vector: remote or over the network -> NETWORK; same LAN, Wi-Fi or Bluetooth -> ADJACENT_NETWORK; local user or opening a local file -> LOCAL; physical access -> PHYSICAL.
- attack_complexity: HIGH only for a race condition, a man-in-the-middle position, a non-default configuration or other conditions the attacker cannot control; otherwise LOW.
- privileges_required: unauthenticated -> NONE; authenticated or low-privileged user -> LOW; administrator -> HIGH.
- user_interaction: REQUIRED only if a victim must click a link, open a file or visit a page.
- scope: CHANGED if the impact reaches another component (XSS runs in the victim's browser, VM, container or sandbox escape); otherwise UNCHANGED.
- impacts: rate what an attacker gains. Code execution usually H/H/H, denial of service N/N/H, information disclosure H/N/N, XSS L/L/N."""

DETAILED_PROMPT = """You are a vulnerability analyst at the NVD. Read the CVE description and fill in the fields the way NVD analysts do. Answer with JSON only.

1. cwe - the weakness at the root of the bug, as a list of IDs. One ID is usually enough.
   Look at the cause, not the effect: "SQL injection leads to data leak" is CWE-89.
   Choose from the list below when an entry fits; use another CWE ID only if none does.

2. products - every product the description says is affected.
   vendor and product: lowercase, spaces become "_" (for example "apache" / "http_server").
   Open-source projects without a company use vendor "<project>_project".
   version_end: the last affected version from "before X", "through X", "up to X", "X and earlier"; null if none.

3. attack_vector
   NETWORK - remote attacker, web request, HTTP, API, network packet, "remotely".
   ADJACENT_NETWORK - same local network, Wi-Fi, Bluetooth.
   LOCAL - local user, local process, or a victim opens a crafted file (document, image, project file).
   PHYSICAL - physical access to the device, USB.

4. attack_complexity
   LOW - the attack works whenever the attacker tries it. This is the usual case.
   HIGH - success depends on conditions outside the attacker's control: winning a race condition,
   a man-in-the-middle position, a non-default configuration, or secrets the attacker must learn first.

5. privileges_required
   NONE - unauthenticated or "remote attacker" with no account mentioned.
   LOW - authenticated user, low-privileged user, subscriber, contributor, local user account.
   HIGH - administrator, admin panel, root, high privileges.

6. user_interaction
   REQUIRED - a victim must click a link, visit a page, open a file or perform an action. Every XSS and CSRF.
   NONE - the attacker succeeds alone.

7. scope
   CHANGED - the impact reaches a component other than the vulnerable one: XSS (the script runs in the
   victim's browser), escape from a VM, container or sandbox, a hypervisor or kernel reached from a guest.
   UNCHANGED - the impact stays within the vulnerable component. This is the usual case.

8. confidentiality_impact, integrity_impact, availability_impact (NONE | LOW | HIGH)
   code or command execution, SQL injection, authentication bypass -> HIGH / HIGH / HIGH
   XSS, open redirect -> LOW / LOW / NONE
   crash, hang, denial of service -> NONE / NONE / HIGH
   reading files, sensitive data, information disclosure -> HIGH / NONE / NONE
   If the text names only one effect, the other impacts are NONE."""


def name_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


class Knowledge:

    def __init__(self):
        self.reference = self._read("cwe_reference.json", [])
        self.products = self._read("products.json", {})
        self.cwe_names = self._read("cwe_names.json", {})
        self.cwe_details = self._read("cwe_details.json", {})
        self.product_names = list(self.products)
        self.product_keys = {name_key(name): name for name in self.products}
        self.vendor_keys = {name_key(vendor): vendor for pairs in self.products.values() for vendor, _ in pairs}
        self.prompts = {"short": self._build_prompt(BASE_PROMPT), "detailed": self._build_prompt(DETAILED_PROMPT)}

    @staticmethod
    def _read(name: str, default):
        path = KNOWLEDGE_DIR / name
        if not path.exists():
            logger.warning("%s not found, using defaults", path)
            return default
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def _build_prompt(self, base: str) -> str:
        if not self.reference:
            return base

        lines = []
        for entry in self.reference:
            name = entry["name"] + (f" ({entry['alias']})" if entry["alias"] else "")
            order = [field for field in TYPICAL_ORDER if entry["typical"].get(field)]
            typical = "/".join(SHORT[entry["typical"][field]] for field in order)
            lines.append(f"{entry['id']} {name} | {typical}")

        codes = "/".join(TYPICAL_CODES[field] for field in TYPICAL_ORDER if self.reference[0]["typical"].get(field))
        return (
            base
            + f"\n\nCommon CWEs with their usual {codes} values:\n"
            + "\n".join(lines)
            + "\n\nPick the CWE of the root cause. Prefer one from this list; use another CWE ID only if none fits."
            " The usual values are hints: follow the description when it says otherwise."
        )

    def normalize_products(self, products: list[dict], description: str) -> list[dict]:
        if not self.products:
            return products

        text = description.lower().replace("-", " ").replace("_", " ")
        result = []

        for item in products:
            vendor, product = self._normalize_pair(item["vendor"], item["product"], text)
            normalized = {**item, "vendor": vendor, "product": product}
            if normalized not in result:
                result.append(normalized)

        return result

    def _normalize_pair(self, vendor: str, product: str, text: str) -> tuple[str, str]:
        if product not in self.products:
            product = self.product_keys.get(name_key(product), product)
        if not self._vendors(product) or vendor not in self._vendors(product):
            vendor = self.vendor_keys.get(name_key(vendor), vendor)
        joined = f"{vendor}_{product}"
        if joined in self.products and vendor in self._vendors(joined):
            return vendor, joined

        if product not in self.products:
            for candidate in difflib.get_close_matches(product, self.product_names, n=3, cutoff=0.85):
                if candidate.replace("_", " ") in text:
                    product = candidate
                    break
            else:
                return vendor, product

        vendors = self._vendors(product)
        if vendor in vendors:
            return vendor, product

        for known in vendors:
            if known.replace("_", " ") in text:
                return known, product

        return vendor, product

    def _vendors(self, product: str) -> list[str]:
        return [vendor for vendor, _ in self.products.get(product, [])]
