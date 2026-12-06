import os
import re
import time
from datetime import date, timedelta

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
UA = {"User-Agent": "cti-report-bot/1.0"}
VERSIONS = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}


def load_kev():
    """CISA KEV(悪用が確認された脆弱性)。{CVE番号: 項目}"""
    try:
        r = requests.get(KEV_URL, headers=UA, timeout=30)
        r.raise_for_status()
        return {v["cveID"].upper(): v for v in r.json().get("vulnerabilities", []) if v.get("cveID")}
    except Exception as e:
        print(f"KEVの取得に失敗: {e}")
        return {}


def kev_recent(kev, days=7):
    since = (date.today() - timedelta(days=days)).isoformat()
    items = [v for v in kev.values() if v.get("dateAdded", "") >= since]
    return sorted(items, key=lambda v: v["dateAdded"], reverse=True)


def _severity(score):
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"


def pick_metric(metrics):
    for key, ver in VERSIONS.items():
        entries = sorted(metrics.get(key) or [], key=lambda e: e.get("type") != "Primary")
        if entries:
            e = entries[0]
            d = e.get("cvssData", {})
            if d.get("baseScore") is not None:
                score = float(d["baseScore"])
                sev = (d.get("baseSeverity") or e.get("baseSeverity") or _severity(score)).upper()
                return {"score": score, "severity": sev, "version": ver}
    return None


def nvd_lookup(cves, limit=25):
    """NVDからCVSSスコアを取得。キーなしは5回/30秒の制限があるため、間隔をあけます"""
    key = os.environ.get("NVD_API_KEY")
    headers = dict(UA)
    if key:
        headers["apiKey"] = key
    gap = 0.8 if key else 6.5
    out = {}
    for cve in list(cves)[:limit]:
        if not CVE_RE.match(cve):
            continue
        for _ in range(2):
            try:
                r = requests.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=30)
                if r.status_code in (403, 429, 503):
                    time.sleep(30)
                    continue
                r.raise_for_status()
                vulns = r.json().get("vulnerabilities") or []
                if vulns:
                    c = vulns[0]["cve"]
                    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                    out[cve] = {"cvss": pick_metric(c.get("metrics", {})), "desc_en": desc[:500]}
                break
            except Exception as e:
                print(f"NVD取得失敗 {cve}: {e}")
                break
        time.sleep(gap)
    return out


def epss_lookup(cves):
    """FIRSTのEPSS(今後30日で悪用される確率)"""
    cves = [c for c in cves if CVE_RE.match(c)]
    out = {}
    for i in range(0, len(cves), 50):
        try:
            r = requests.get(EPSS_URL, params={"cve": ",".join(cves[i:i + 50])}, headers=UA, timeout=30)
            r.raise_for_status()
            for row in r.json().get("data", []):
                out[row["cve"].upper()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except Exception as e:
            print(f"EPSS取得失敗: {e}")
    return out
