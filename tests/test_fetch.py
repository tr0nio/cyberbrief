"""Tests sin red: comprueban los parsers y la mezcla con datos de ejemplo.
Ejecutar:  python -m pytest tests/
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import fetch  # noqa: E402

NOW = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc)
SRC = {"name": "Test", "region": "es", "category": "noticias"}
CONFIG = {"keep_days": 14, "urgent_days": 3, "urgent_min_cvss": 10.0,
          "urgent_keywords": ["zero-day", "explotada activamente"]}

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
<item><title>Nuevo zero-day en Chrome</title><link>https://ej.com/a?utm_source=rss</link>
<pubDate>Sat, 14 Nov 2026 08:00:00 +0000</pubDate><description>&lt;p&gt;Afecta a CVE-2026-1111&lt;/p&gt;</description></item>
<item><title>Noticia normal</title><link>https://ej.com/b</link>
<pubDate>Fri, 13 Nov 2026 08:00:00 +0000</pubDate><description>Nada grave, ver cve-2026-2222</description></item>
<item><title>Muy vieja</title><link>https://ej.com/c</link>
<pubDate>Mon, 01 Jan 2024 08:00:00 +0000</pubDate></item>
</channel></rss>"""

KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-2222", "vendorProject": "Acme", "product": "VPN", "vulnerabilityName": "RCE",
     "dateAdded": "2026-11-10", "shortDescription": "desc", "knownRansomwareCampaignUse": "Known",
     "dueDate": "2026-12-01"},
    {"cveID": "CVE-2020-0001", "vendorProject": "Old", "product": "X", "vulnerabilityName": "Y",
     "dateAdded": "2020-01-01", "shortDescription": "", "knownRansomwareCampaignUse": "Unknown"},
]}

NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-2026-3333", "published": "2026-11-14T12:00:00.000", "vulnStatus": "Analyzed",
             "descriptions": [{"lang": "en", "value": "Critical bug"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
    {"cve": {"id": "CVE-2026-4444", "published": "2026-11-14T12:00:00.000",
             "descriptions": [{"lang": "en", "value": "Meh"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
]}


def test_rss():
    items = fetch.parse_rss(RSS, SRC, NOW)
    assert len(items) == 3
    assert items[0]["cves"] == ["CVE-2026-1111"]
    assert items[0]["summary"] == "Afecta a CVE-2026-1111"      # HTML limpio
    assert items[1]["cves"] == ["CVE-2026-2222"]                # minúsculas normalizadas


def test_utm_dedup():
    assert fetch.make_id("https://ej.com/a?utm_source=rss") == fetch.make_id("https://EJ.com/a/")


def test_kev_and_nvd():
    kev = fetch.parse_kev(KEV, 30, NOW)
    assert len(kev) == 1 and kev[0]["kev"] and "ransomware" in kev[0]["summary"]
    nvd = fetch.parse_nvd(NVD, 9.0)
    assert [i["cves"][0] for i in nvd] == ["CVE-2026-3333"]


def test_merge_urgency_and_pruning():
    items = fetch.parse_rss(RSS, SRC, NOW) + fetch.parse_kev(KEV, 30, NOW)
    merged = fetch.merge([], items, CONFIG, NOW)
    by_title = {i["title"]: i for i in merged}
    assert "Muy vieja" not in by_title                     # > 14 días, fuera
    assert by_title["Nuevo zero-day en Chrome"]["urgent"]  # palabra clave
    assert by_title["Noticia normal"]["urgent"]            # menciona un CVE de KEV
    assert merged == sorted(merged, key=lambda x: x["published"], reverse=True)


def test_merge_keeps_history_and_dedups_titles():
    first = fetch.merge([], fetch.parse_rss(RSS, SRC, NOW), CONFIG, NOW)
    dup = dict(first[0], id="otro", link="https://espejo.com/x")  # mismo titular, otra URL
    merged = fetch.merge(first, [dup], CONFIG, NOW)
    assert len([i for i in merged if i["title"] == first[0]["title"]]) == 1
    assert len(merged) == len(first)


class FakeResp:
    def __init__(self, content, url="https://ok"):
        self.content, self.url = content, url
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def raise_for_status(self): pass
    def iter_content(self, n):
        for i in range(0, len(self.content), n):
            yield self.content[i:i + n]


class FakeSession:
    headers = {}
    def __init__(self, body=RSS, final_url="https://ok"):
        self.body, self.final_url = body, final_url
    def get(self, url, **kw):
        if "roto" in url:
            raise ConnectionError("boom")
        return FakeResp(self.body, self.final_url)


def test_broken_source_does_not_stop_others():
    cfg = {"rss": [dict(SRC, url="https://roto"), dict(SRC, name="Bien", url="https://ok")]}
    items, status = fetch.collect(cfg, NOW, FakeSession())
    assert [s["ok"] for s in status] == [False, True]
    assert len(items) == 3


def test_http_get_rejects_insecure_and_huge():
    for url, sess in [("http://x", FakeSession()),                              # sin TLS
                      ("https://x", FakeSession(final_url="http://evil")),      # redirección a http
                      ("https://x", FakeSession(body=b"a" * (fetch.MAX_BYTES + 1)))]:  # demasiado grande
        try:
            fetch.http_get(sess, url)
        except ValueError:
            continue
        raise AssertionError(f"debería fallar: {url}")


def test_rss_drops_dangerous_links():
    evil = RSS.replace(b"https://ej.com/b", b"javascript:alert(1)")
    links = [i["link"] for i in fetch.parse_rss(evil, SRC, NOW)]
    assert not any(l.startswith("javascript") for l in links)


def test_urgent_only_if_recent_and_relevant():
    kev = fetch.parse_kev(KEV, 30, NOW)          # añadido el 10/11, 5 días antes de NOW
    nvd = fetch.parse_nvd(NVD, 9.0)              # CVSS 9.8, sin explotación conocida
    merged = {i["source"]: i for i in fetch.merge([], kev + nvd, CONFIG, NOW)}
    assert not merged["CISA KEV"]["urgent"]      # KEV de hace 5 días: ya no es urgente
    assert not merged["NVD"]["urgent"]           # 9.8 no basta
