import json

from reconic.modules.tech import TechModule, _severity_from_cvss

_NVD_SAMPLE = json.dumps(
    {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-12345",
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                }
            },
            {
                "cve": {
                    "id": "CVE-2019-0001",
                    "metrics": {
                        "cvssMetricV2": [
                            {"cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}
                        ]
                    },
                }
            },
            {"cve": {"id": "CVE-2020-9999", "metrics": {}}},  # no metrics
        ]
    }
)


def test_parse_nvd_extracts_ids_and_severity():
    out = TechModule.parse_nvd(_NVD_SAMPLE)
    assert [c["id"] for c in out] == ["CVE-2021-12345", "CVE-2019-0001", "CVE-2020-9999"]
    assert out[0]["severity"] == "critical"
    assert out[1]["severity"] == "medium"
    assert out[2]["severity"] == "info"  # metrics absent


def test_parse_nvd_handles_garbage():
    assert TechModule.parse_nvd("not json") == []


def test_severity_from_cvss_falls_back_to_score():
    assert _severity_from_cvss(None, 9.5) == "critical"
    assert _severity_from_cvss(None, 7.1) == "high"
    assert _severity_from_cvss(None, 4.0) == "medium"
    assert _severity_from_cvss(None, 0) == "info"
