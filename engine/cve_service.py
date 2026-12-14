import logging
import re

from engine.config import CVE_ID_RE, NVD_API_KEY, NVD_URL
from engine.exceptions import CVENotFoundError, InvalidInputError
from engine.http import make_session

logger = logging.getLogger(__name__)

CPE_VENDOR, CPE_PRODUCT, CPE_VERSION = 3, 4, 5

class CVEService:

    def __init__(self, timeout: float = 15):
        self.timeout = timeout
        self.session = make_session(retries=5, backoff=2, methods=("GET",))

        if NVD_API_KEY:
            self.session.headers["apiKey"] = NVD_API_KEY

    def fetch_data(self, cve_id: str) -> dict:

        if not CVE_ID_RE.match(cve_id):
            raise InvalidInputError(f"Invalid CVE ID: {cve_id!r}")

        logger.info("Query %s in the NVD", cve_id)

        response = self.session.get(NVD_URL, params={"cveId": cve_id}, timeout=self.timeout)

        response.raise_for_status()

        return response.json()

    def process(self, data: dict) -> dict:

        vulnerabilities = data.get("vulnerabilities") or []

        if not vulnerabilities:
            raise CVENotFoundError("The NVD did not return any data")

        if len(vulnerabilities) > 1:
            raise InvalidInputError(f"Expected 1 CVE, got {len(vulnerabilities)}")

        cve = data["vulnerabilities"][0]["cve"]

        if cve.get("vulnStatus") == "Rejected":
            raise CVENotFoundError(f"{cve['id']} is rejected")

        result = self.parse(cve)

        logger.info("Processed %s", cve["id"])

        return result

    def parse(self, cve: dict) -> dict:

        cvss = self._get_cvss(cve)
        description = self._get_description(cve)
        product = self._get_main_products(self._get_products(cve), description)
        cwe = self._get_cwes(cve)

        return {
            "cve_id": cve["id"],
            "description": description,
            "cwe": cwe,
            "products": product,
            "attack_vector": cvss.get("attackVector"),
            "attack_complexity": cvss.get("attackComplexity"),
            "privileges_required": cvss.get("privilegesRequired"),
            "user_interaction": cvss.get("userInteraction"),
            "scope": cvss.get("scope"),
            "availability_impact": cvss.get("availabilityImpact"),
            "confidentiality_impact": cvss.get("confidentialityImpact"),
            "integrity_impact": cvss.get("integrityImpact"),
        }

    @staticmethod
    def _get_description(cve: dict) -> str | None:
        for description in cve.get("descriptions", []):
            if description.get("lang") == "en":
                return description.get("value")

        return None

    @staticmethod
    def _get_cwes(cve: dict) -> list[str]:
        cwes = []
        for weakness in cve.get("weaknesses", []):
            for d in weakness.get("description", []):
                value = d.get("value", "")
                if value.startswith("CWE-") and value not in cwes:
                    cwes.append(value)
        return cwes

    @staticmethod
    def _get_products(cve: dict) -> list[dict]:
        products = []

        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    parts = match["criteria"].split(":")

                    version_end = match.get("versionEndIncluding") or match.get("versionEndExcluding")

                    if version_end is None and parts[CPE_VERSION] not in ("*", "-"):
                        version_end = parts[CPE_VERSION]

                    if version_end is None:
                        continue

                    product = {
                        "vendor": parts[CPE_VENDOR],
                        "product": parts[CPE_PRODUCT],
                        "version_end": version_end,
                    }

                    if product not in products:
                        products.append(product)

        return products

    @staticmethod
    def _get_main_products(products: list[dict], description: str | None) -> list[dict]:
        text = (description or "").lower()
        main = []

        for p in products:
            name = p["product"].replace("_", " ")
            if re.search(rf"\b{re.escape(name)}\b", text):
                main.append(p)

        if not main:
            return products

        return main

    @staticmethod
    def _get_cvss(cve: dict) -> dict:
        metrics = cve.get("metrics", {})

        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []

            for entry in entries:
                if entry.get("type") == "Primary":
                    return entry["cvssData"]

            if entries:
                return entries[0]["cvssData"]

        return {}


