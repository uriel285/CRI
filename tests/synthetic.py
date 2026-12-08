"""SYNTHETIC, TEST-ONLY fixtures. Never mix with research datasets; identifiers use the CVE-2099-* range."""
import gzip
import json


class FakeResponse:
    def __init__(self, status=200, payload=None, content=None, headers=None):
        self.status_code, self._payload, self.headers = status, payload, headers or {}
        self.content = content if content is not None else json.dumps(payload).encode()

    def json(self):
        if self._payload is None:
            return json.loads(self.content)
        return self._payload


class FakeSession:
    def __init__(self, queue):
        self.queue, self.calls = list(queue), []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append({"url": url, "params": params, "headers": headers})
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def nvd_item(cve_id="cve-2099-0001", v31=7.5, v30=None, v40=None):
    metrics = {}
    if v31 is not None:
        metrics["cvssMetricV31"] = [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": v31, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH",
            "attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE",
            "userInteraction": "NONE", "confidentialityImpact": "HIGH",
            "integrityImpact": "HIGH", "availabilityImpact": "HIGH"}}]
    if v30 is not None:
        metrics["cvssMetricV30"] = [{"type": "Primary", "cvssData": {"baseScore": v30, "attackVector": "LOCAL"}}]
    if v40 is not None:
        metrics["cvssMetricV40"] = [{"type": "Secondary", "cvssData": {"baseScore": v40, "baseSeverity": "CRITICAL"}}]
    return {"cve": {
        "id": cve_id, "published": "2099-01-01T00:00:00.000", "lastModified": "2099-01-02T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "synthetic description"}],
        "metrics": metrics,
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "CWE-20"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:other:os:1:*:*:*:*:*:*:*"}]}]}]}}


def page(items, total):
    return {"totalResults": total, "vulnerabilities": items}


def epss_gz(rows, comment="#model_version:vTEST,score_date:2099-01-01T00:00:00Z", header="cve,epss,percentile"):
    lines = ([comment] if comment else []) + [header] + rows
    return gzip.compress("\n".join(lines).encode())


def kev_payload(n=2):
    return {"catalogVersion": "TEST", "dateReleased": "2099-01-01", "count": n, "vulnerabilities": [
        {"cveID": f"CVE-2099-{i:04d}", "vendorProject": "Acme", "product": "Widget",
         "vulnerabilityName": "synthetic", "dateAdded": "2099-01-01", "shortDescription": "s",
         "requiredAction": "a", "dueDate": "2099-02-01", "knownRansomwareCampaignUse": "Unknown",
         "notes": "", "cwes": ["CWE-79"]} for i in range(1, n + 1)]}


