"""
Recolector de noticias de ciberseguridad.

Qué hace, en orden:
  1. Lee las fuentes de sources.yaml
  2. Descarga cada fuente (RSS, catálogo KEV de CISA, API de NVD)
  3. Convierte todo a un formato común ("item")
  4. Marca como urgente lo reciente (KEV nuevo, CVSS 10, palabras clave)
  5. Lo mezcla con lo que ya había en docs/data/news.json (histórico), quita duplicados
  6. Guarda docs/data/news.json, que es lo que lee la app

Si una fuente falla, las demás siguen: el error queda registrado en "sources"
dentro del JSON y la app lo muestra.

Uso:  python scripts/fetch.py
"""

import hashlib
import html
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser
import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCES_FILE = ROOT / "sources.yaml"
OUTPUT_FILE = ROOT / "docs" / "data" / "news.json"

MAX_ITEMS = 2000          # tope de seguridad para que el JSON no crezca sin límite
MAX_PER_FEED = 50         # cuántas entradas leemos de cada RSS
SUMMARY_CHARS = 400
TIMEOUT = 25              # segundos por petición
MAX_BYTES = 15_000_000    # tope por respuesta (el catálogo KEV ronda 1,5 MB)
USER_AGENT = "cyberbrief/1.0 (personal news reader; +https://github.com)"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
SPACES_RE = re.compile(r"\s+")


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def clean_text(raw: str, limit: int = SUMMARY_CHARS) -> str:
    """Quita HTML y espacios sobrantes, y recorta."""
    text = html.unescape(TAG_RE.sub(" ", raw or ""))
    text = SPACES_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + "…"
    return text


def normalize_url(url: str) -> str:
    """Quita parámetros de tracking (utm_*) y el #fragmento para detectar duplicados."""
    parts = urlsplit((url or "").strip())
    query = [(k, v) for k, v in parse_qsl(parts.query) if not k.lower().startswith("utm_")]
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path.rstrip("/"), urlencode(query), ""))


def make_id(url: str) -> str:
    return hashlib.sha1(normalize_url(url).encode()).hexdigest()[:16]


def title_key(title: str) -> str:
    """Título reducido a letras y números, para pillar el mismo titular con URLs distintas."""
    return re.sub(r"[^a-z0-9áéíóúñü]", "", (title or "").lower())


def find_cves(*texts: str) -> list:
    found = set()
    for t in texts:
        found.update(m.upper() for m in CVE_RE.findall(t or ""))
    return sorted(found)


def has_keyword(text: str, keywords: list) -> bool:
    low = (text or "").lower()
    return any(k.lower() in low for k in keywords)


# --------------------------------------------------------------------------
# Parsers: convierten la respuesta de cada tipo de fuente en una lista de items
# --------------------------------------------------------------------------

def parse_rss(content: bytes, src: dict, now: datetime) -> list:
    feed = feedparser.parse(content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"RSS ilegible: {feed.bozo_exception}")

    items = []
    for e in feed.entries[:MAX_PER_FEED]:
        link = e.get("link")
        title = clean_text(e.get("title", ""), 300)
        if not link or not title or not link.startswith(("https://", "http://")):
            continue   # descarta enlaces javascript:, data:, etc.

        t = e.get("published_parsed") or e.get("updated_parsed")
        published = datetime(*t[:6], tzinfo=timezone.utc) if t else now
        if published > now + timedelta(hours=1):   # fechas futuras = feed mal configurado
            published = now

        summary = clean_text(e.get("summary") or e.get("description") or "")
        items.append({
            "id": make_id(link),
            "title": title,
            "link": link,
            "source": src["name"],
            "region": src["region"],
            "category": src["category"],
            "published": iso(published),
            "summary": summary,
            "cves": find_cves(title, summary),
        })
    return items


def parse_kev(data: dict, days: int, now: datetime) -> list:
    """Catálogo CISA KEV: vulnerabilidades con explotación activa confirmada."""
    cutoff = (now - timedelta(days=days)).date()
    items = []
    for v in data.get("vulnerabilities", []):
        try:
            added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            continue
        if added.date() < cutoff:
            continue
        cve = v.get("cveID", "")
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        ransomware = v.get("knownRansomwareCampaignUse", "").lower() == "known"
        summary = v.get("shortDescription", "")
        if ransomware:
            summary = "Usada en campañas de ransomware. " + summary
        if v.get("dueDate"):
            summary += f" (Plazo CISA: {v['dueDate']})"
        items.append({
            "id": make_id(link + "#kev"),
            "title": f"{cve} · {v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', '')}",
            "link": link,
            "source": "CISA KEV",
            "region": "global",
            "category": "vulnerabilidades",
            "published": iso(added),
            "summary": clean_text(summary),
            "cves": [cve] if cve else [],
            "kev": True,
            "urgent": True,
        })
    return items


def _nvd_score(metrics: dict):
    """Devuelve la mejor puntuación CVSS disponible (v4.0 > v3.1 > v3.0)."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if score is not None:
                return float(score)
    return None


def parse_nvd(data: dict, min_cvss: float) -> list:
    items = []
    for wrap in data.get("vulnerabilities", []):
        cve = wrap.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id or cve.get("vulnStatus") == "Rejected":
            continue
        score = _nvd_score(cve.get("metrics", {}))
        if score is None or score < min_cvss:
            continue
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        published = cve.get("published", "")[:19]
        try:
            pub = datetime.strptime(published, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        items.append({
            "id": make_id(link),
            "title": f"{cve_id} (CVSS {score}): {clean_text(desc, 140)}",
            "link": link,
            "source": "NVD",
            "region": "global",
            "category": "vulnerabilidades",
            "published": iso(pub),
            "summary": clean_text(desc),
            "cves": [cve_id],
            "cvss": score,
            "urgent": True,
        })
    return items


# --------------------------------------------------------------------------
# Descarga
# --------------------------------------------------------------------------

class Response:
    """Respuesta ya descargada y con tamaño limitado."""
    def __init__(self, content: bytes):
        self.content = content

    def json(self):
        return json.loads(self.content)


def http_get(session: requests.Session, url: str, **kw) -> Response:
    """GET seguro: solo HTTPS, timeout y tope de tamaño (una fuente comprometida
    no puede colgar el proceso ni llenarlo de basura)."""
    if not url.startswith("https://"):
        raise ValueError("solo se permiten URLs https://")
    with session.get(url, timeout=TIMEOUT, stream=True, **kw) as r:
        r.raise_for_status()
        if not r.url.startswith("https://"):
            raise ValueError("redirección a una URL no https")
        chunks, total = [], 0
        for chunk in r.iter_content(64 * 1024):
            total += len(chunk)
            if total > MAX_BYTES:
                raise ValueError(f"respuesta mayor de {MAX_BYTES // 1_000_000} MB")
            chunks.append(chunk)
    return Response(b"".join(chunks))


def fetch_nvd(session, cfg: dict, now: datetime) -> dict:
    start = now - timedelta(days=cfg.get("days", 3))
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "cvssV3Severity": "CRITICAL",
    }
    headers = {}
    if os.environ.get("NVD_API_KEY"):          # opcional: más cuota con API key gratuita
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    return http_get(session, "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params=params, headers=headers).json()


def collect(config: dict, now: datetime, session=None):
    """Descarga todas las fuentes. Devuelve (items, estado_de_cada_fuente)."""
    session = session or requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    items, status = [], []

    def run(name, fn):
        try:
            got = fn()
            items.extend(got)
            status.append({"name": name, "ok": True, "count": len(got)})
            print(f"  OK   {name}: {len(got)}")
        except Exception as exc:  # una fuente rota no debe tumbar el resto
            msg = f"{type(exc).__name__}: {exc}"[:200]
            status.append({"name": name, "ok": False, "count": 0, "error": msg})
            print(f"  FAIL {name}: {msg}", file=sys.stderr)

    for src in config.get("rss", []):
        if src.get("enabled", True):
            run(src["name"], lambda s=src: parse_rss(http_get(session, s["url"]).content, s, now))

    kev = config.get("kev", {})
    if kev.get("enabled"):
        run("CISA KEV", lambda: parse_kev(http_get(session, kev["url"]).json(), kev.get("days", 30), now))

    nvd = config.get("nvd", {})
    if nvd.get("enabled"):
        run("NVD", lambda: parse_nvd(fetch_nvd(session, nvd, now), nvd.get("min_cvss", 9.0)))

    return items, status


# --------------------------------------------------------------------------
# Mezcla con el histórico, deduplicado y urgencia
# --------------------------------------------------------------------------

def merge(old_items: list, new_items: list, config: dict, now: datetime) -> list:
    keywords = config.get("urgent_keywords", [])
    cutoff = now - timedelta(days=config.get("keep_days", 14))

    # 1) Unimos histórico + nuevo por id (lo nuevo pisa a lo viejo, conservando first_seen)
    by_id = {}
    for it in old_items:
        by_id[it["id"]] = it
    for it in new_items:
        prev = by_id.get(it["id"])
        it["first_seen"] = prev.get("first_seen", it["published"]) if prev else iso(now)
        by_id[it["id"]] = it

    # 2) Quitamos lo antiguo y los titulares repetidos (misma noticia, URL distinta)
    seen_titles = set()
    result = []
    for it in sorted(by_id.values(), key=lambda x: x["published"], reverse=True):
        if parse_iso(it["published"]) < cutoff:
            continue
        tk = title_key(it["title"])
        if tk in seen_titles:
            continue
        seen_titles.add(tk)
        result.append(it)

    # 3) Urgencia: solo lo RECIENTE (últimos urgent_days) que además sea:
    #    nuevo en KEV, CVSS máximo, palabra clave, o noticia sobre un CVE de KEV.
    #    Un CVSS 9 sin explotación conocida no es urgente: sale en "Vulns" con su badge.
    fresh_cutoff = iso(now - timedelta(days=config.get("urgent_days", 3)))
    min_cvss = config.get("urgent_min_cvss", 10.0)
    kev_cves = {c for it in result if it.get("kev") for c in it.get("cves", [])}
    for it in result:
        it["urgent"] = it["published"] >= fresh_cutoff and bool(
            it.get("kev")
            or (it.get("cvss") or 0) >= min_cvss
            or has_keyword(it["title"] + " " + it.get("summary", ""), keywords)
            or any(c in kev_cves for c in it.get("cves", []))
        )

    return result[:MAX_ITEMS]


def main() -> int:
    config = yaml.safe_load(SOURCES_FILE.read_text(encoding="utf-8"))
    now = now_utc()

    old = {"items": [], "sources": []}
    if OUTPUT_FILE.exists():
        try:
            old = json.loads(OUTPUT_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            print("news.json corrupto, empiezo de cero", file=sys.stderr)

    print("Descargando fuentes…")
    new_items, status = collect(config, now)
    items = merge(old.get("items", []), new_items, config, now)

    # Si no ha cambiado nada no reescribimos (evita commits vacíos)
    if items == old.get("items") and status == old.get("sources"):
        print("Sin cambios.")
        return 0

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(
        {"generated_at": iso(now), "sources": status, "items": items},
        ensure_ascii=False, separators=(",", ":"),
    ), encoding="utf-8")
    print(f"Guardadas {len(items)} noticias ({sum(i['urgent'] for i in items)} urgentes).")

    # Falla solo si TODAS las fuentes fallan (probablemente problema de red del runner)
    return 1 if status and not any(s["ok"] for s in status) else 0


if __name__ == "__main__":
    sys.exit(main())
