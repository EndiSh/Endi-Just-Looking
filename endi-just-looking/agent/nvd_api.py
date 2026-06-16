import json
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from config import NVD_API_BASE, NVD_RESULTS_PER_QUERY


def search_nvd(keyword: str) -> list[dict]:
    if not keyword.strip():
        return []

    params = urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": NVD_RESULTS_PER_QUERY,
    })
    request = Request(f"{NVD_API_BASE}?{params}", headers={"User-Agent": "EndiJustLooking/1.0"})

    with urlopen(request, timeout=20) as response:
        data = json.loads(response.read().decode("utf-8", errors="replace"))

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        metrics = cve.get("metrics", {})
        severity = "UNKNOWN"
        score = None

        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            values = metrics.get(key, [])
            if values:
                metric = values[0]
                cvss = metric.get("cvssData", {})
                severity = metric.get("baseSeverity") or cvss.get("baseSeverity") or severity
                score = cvss.get("baseScore")
                break

        description = ""
        for entry in cve.get("descriptions", []):
            if entry.get("lang") == "en":
                description = entry.get("value", "")
                break

        references = [ref.get("url") for ref in cve.get("references", []) if ref.get("url")][:5]
        results.append({
            "cve_id": cve.get("id", "unknown"),
            "severity": severity,
            "score": score,
            "published": cve.get("published", ""),
            "description": description,
            "references": references,
        })

    return results
