import time

import pytest

from engine.cve_service import CVEService

CVE_IDS = [
    "CVE-2019-1010218",
    "CVE-2021-44228",
    "CVE-2014-0160",
    "CVE-2021-4034",
    "CVE-2016-5195",
    "CVE-2021-3156",
    "CVE-2017-0199",
    "CVE-2020-11022",
    "CVE-2017-13077",
    "CVE-2008-4250",
]

PAUSE = 1

@pytest.mark.network
def test_fetch():
    service = CVEService()

    for cve_id in CVE_IDS:
        start = time.perf_counter()
        data = service.fetch_data(cve_id)
        duration = time.perf_counter() - start

        print(f"{cve_id}: {duration:.2f} s")

        assert data["totalResults"] == 1, f"{cve_id}: expected 1 result"
        assert data["vulnerabilities"][0]["cve"]["id"] == cve_id

        time.sleep(PAUSE)

def test_process():
    data = {"vulnerabilities": [{"cve": {
        "id": "CVE-2019-1010218",

        "descriptions": [
            {"lang": "es", "value": "Desbordamiento de bufer"},
            {"lang": "en", "value": "Buffer overflow in Cherokee Web Server, reported by Google."},
        ],

        "weaknesses": [
            {"description": [{"value": "CWE-787"}]},
            {"description": [{"value": "CWE-120"}, {"value": "CWE-787"}]},
            {"description": [{"value": "NVD-CWE-Other"}]},
        ],

        "configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": "cpe:2.3:a:cherokee-project:cherokee_web_server:*:*:*:*:*:*:*:*",
             "versionEndIncluding": "1.2.103"},
            {"criteria": "cpe:2.3:a:cherokee-project:cherokee_web_server:*:*:*:*:*:*:*:*",
             "versionEndIncluding": "1.2.103"},
            {"criteria": "cpe:2.3:a:cherokee-project:cherokee_web_server:1.0.0:*:*:*:*:*:*:*"},
            {"criteria": "cpe:2.3:a:golang:go:1.0:*:*:*:*:*:*:*"},
            {"criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"},
        ]}]}],

        "metrics": {"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"attackVector": "LOCAL"}},
            {"type": "Primary", "cvssData": {
                "attackVector": "NETWORK",
                "attackComplexity": "HIGH",
                "privilegesRequired": "NONE",
                "userInteraction": "NONE",
                "scope": "CHANGED",
                "availabilityImpact": "HIGH",
                "confidentialityImpact": "NONE",
                "integrityImpact": "NONE",
            }},
        ]},
    }}]}

    result = CVEService().process(data)

    assert result == {
        "cve_id": "CVE-2019-1010218",
        "description": "Buffer overflow in Cherokee Web Server, reported by Google.",
        "cwe": ["CWE-787", "CWE-120"],
        "products": [
            {"vendor": "cherokee-project", "product": "cherokee_web_server", "version_end": "1.2.103"},
            {"vendor": "cherokee-project", "product": "cherokee_web_server", "version_end": "1.0.0"},
        ],
        "attack_vector": "NETWORK",
        "attack_complexity": "HIGH",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "CHANGED",
        "availability_impact": "HIGH",
        "confidentiality_impact": "NONE",
        "integrity_impact": "NONE",
    }