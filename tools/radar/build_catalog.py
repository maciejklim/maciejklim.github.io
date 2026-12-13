#!/usr/bin/env python3
"""Build unified static catalog.json for Threat Radar (CISA KEV + High-EPSS Pre-KEV).

Standard library only. Designed to run locally and inside GitHub Actions deploy.yml.
Output:
  - static/radar/data/catalog.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "static" / "radar" / "data"
CATALOG_OUT = DATA_DIR / "catalog.json"

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/"

USER_AGENT = "ThreatRadarBot/1.0 (+https://maciejklim.github.io/radar/)"
ENRICH_TTL_DAYS = 14
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
GENERIC_REF_RE = re.compile(r"(cisa\.gov/known-exploited|nvd\.nist\.gov|cve\.org)", re.IGNORECASE)


def http_json(url: str, timeout: int = 30, retries: int = 3) -> Any:
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 404:
                return None
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(1.2 * (attempt + 1))
                continue
            raise
        except Exception as e:
            last_err = e
            time.sleep(0.8 * (attempt + 1))
    if last_err:
        raise last_err
    return None


def load_existing(path: pathlib.Path, seed_url: str = "") -> dict[str, dict[str, Any]]:
    raw = None
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            raw = None
    if raw is None and seed_url:
        try:
            raw = http_json(seed_url, timeout=20, retries=2)
            if isinstance(raw, dict):
                print(f"  Loaded enrichment cache from {seed_url} ({len(raw.get('items', []))} items)")
        except Exception as e:
            print(f"  No remote cache available ({e}); performing full enrichment.")
            raw = None
    if not isinstance(raw, dict):
        return {}
    return {item["id"]: item for item in raw.get("items", []) if item.get("id")}


def is_fresh(cached: dict[str, Any] | None, now_ts: float) -> bool:
    if not cached:
        return False
    ts = cached.get("_e")
    if not isinstance(ts, (int, float)):
        return False
    return (now_ts - ts) < (ENRICH_TTL_DAYS * 86400)


def pick_advisory(notes: str, refs: list[str]) -> str:
    candidates: list[str] = []
    seen: set[str] = set()
    for url in URL_RE.findall(notes or ""):
        clean = url.rstrip("),.;")
        if clean not in seen:
            seen.add(clean)
            candidates.append(clean)
    for url in refs or []:
        clean = (url or "").strip().rstrip("),.;")
        if re.match(r"^https?://", clean, re.IGNORECASE) and clean not in seen:
            seen.add(clean)
            candidates.append(clean)
    for url in candidates:
        if not GENERIC_REF_RE.search(url):
            return url
    return candidates[0] if candidates else ""


def extract_cvss(containers: list[dict[str, Any]]) -> tuple[float | None, str | None, str | None]:
    best_score: float | None = None
    best_ver: str | None = None
    best_vec: str | None = None
    keys = [
        ("cvssV3_1", "3.1"),
        ("cvssV4_0", "4.0"),
        ("cvssV3_0", "3.0"),
        ("cvssV2_0", "2.0"),
    ]
    for cont in containers:
        for m in cont.get("metrics") or []:
            if not isinstance(m, dict):
                continue
            for key, default_ver in keys:
                block = m.get(key)
                if not isinstance(block, dict):
                    continue
                score = block.get("baseScore")
                if isinstance(score, (int, float)):
                    score_f = round(float(score), 1)
                    if best_score is None or score_f > best_score:
                        best_score = score_f
                        best_ver = str(block.get("version") or default_ver)
                        best_vec = block.get("vectorString") or None
    return best_score, best_ver, best_vec


def extract_cwes(containers: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for cont in containers:
        for pt in cont.get("problemTypes") or []:
            for desc in pt.get("descriptions") or []:
                for val in (desc.get("cweId"), desc.get("description")):
                    if not isinstance(val, str):
                        continue
                    for match in CWE_RE.findall(val):
                        code = match.upper()
                        if code not in seen:
                            seen.add(code)
                            found.append(code)
    return found[:4]


def extract_refs(containers: list[dict[str, Any]]) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for cont in containers:
        for ref in cont.get("references") or []:
            url = (ref.get("url") or "").strip()
            if not url or not re.match(r"^https?://", url, re.IGNORECASE):
                continue
            if url not in seen:
                seen.add(url)
                urls.append(url)
            if len(urls) >= 6:
                return urls
    return urls


def clean_val(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    return "" if re.match(r"^n/?a$", s, re.IGNORECASE) else s


def fetch_cve_org(cve_id: str) -> dict[str, Any] | None:
    try:
        data = http_json(f"{CVE_ORG_URL}{urllib.parse.quote(cve_id)}", timeout=18, retries=2)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    containers_obj = data.get("containers") or {}
    cna = containers_obj.get("cna") or {}
    adp = containers_obj.get("adp") or []
    all_conts = [cna] + [a for a in adp if isinstance(a, dict)]

    cvss, cvss_ver, vector = extract_cvss(all_conts)
    cwes = extract_cwes(all_conts)
    refs = extract_refs(all_conts)

    vendor = ""
    product = ""
    for aff in cna.get("affected") or []:
        v = clean_val(aff.get("vendor"))
        p = clean_val(aff.get("product"))
        if v and not vendor:
            vendor = v
        if p and not product:
            product = p
        if vendor and product:
            break

    title = clean_val(cna.get("title"))
    desc = ""
    for d in cna.get("descriptions") or []:
        if (d.get("lang") or "").lower().startswith("en") and d.get("value"):
            desc = re.sub(r"\s+", " ", str(d["value"])).strip()
            break
    if not desc:
        for d in cna.get("descriptions") or []:
            if d.get("value"):
                desc = re.sub(r"\s+", " ", str(d["value"])).strip()
                break

    published = ((data.get("cveMetadata") or {}).get("datePublished") or "")[:10]

    return {
        "cvss": cvss,
        "cvssVer": cvss_ver,
        "vector": vector,
        "cwes": cwes,
        "refs": refs,
        "vendor": vendor,
        "product": product,
        "title": title,
        "desc": desc[:500] if desc else "",
        "published": published,
    }


def fetch_epss_bulk(cve_ids: list[str]) -> tuple[dict[str, tuple[float, float]], str]:
    result: dict[str, tuple[float, float]] = {}
    epss_date = ""
    chunk_size = 100
    for i in range(0, len(cve_ids), chunk_size):
        chunk = cve_ids[i : i + chunk_size]
        query = urllib.parse.urlencode({"cve": ",".join(chunk)})
        try:
            payload = http_json(f"{EPSS_API_URL}?{query}", timeout=30, retries=3)
        except Exception as e:
            print(f"[warn] EPSS batch {i} failed: {e}", file=sys.stderr)
            continue
        if not isinstance(payload, dict):
            continue
        for row in payload.get("data") or []:
            cid = row.get("cve")
            if not cid:
                continue
            try:
                score = round(float(row["epss"]), 5)
                pct = round(float(row["percentile"]), 4)
            except (KeyError, ValueError, TypeError):
                continue
            result[cid] = (score, pct)
            if not epss_date and row.get("date"):
                epss_date = str(row["date"])
    return result, epss_date


def fetch_epss_top(limit: int = 200) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    epss_date = ""
    page = 100
    for offset in range(0, limit, page):
        n = min(page, limit - offset)
        # Keep "!epss" unencoded; FIRST's API ignores percent-encoded "%21epss".
        url = f"{EPSS_API_URL}?order=!epss&epss-gt=0.5&limit={n}&offset={offset}"
        payload = http_json(url, timeout=30, retries=3)
        if not isinstance(payload, dict):
            break
        batch = payload.get("data") or []
        if not batch:
            break
        for row in batch:
            cid = row.get("cve")
            if not cid:
                continue
            try:
                rows.append({
                    "id": cid,
                    "epss": round(float(row["epss"]), 5),
                    "epssPct": round(float(row["percentile"]), 4),
                })
                if not epss_date and row.get("date"):
                    epss_date = str(row["date"])
            except (KeyError, ValueError, TypeError):
                continue
    return rows, epss_date


def enrich_many(cve_ids: list[str], workers: int = 16) -> dict[str, dict[str, Any]]:
    enriched: dict[str, dict[str, Any]] = {}
    if not cve_ids:
        return enriched
    total = len(cve_ids)
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        future_map = {ex.submit(fetch_cve_org, cid): cid for cid in cve_ids}
        for fut in concurrent.futures.as_completed(future_map):
            cid = future_map[fut]
            done += 1
            try:
                res = fut.result()
                if res:
                    enriched[cid] = res
            except Exception:
                pass
            if done % 250 == 0 or done == total:
                print(f"  CVE.org enriched {done}/{total}")
    return enriched


def main() -> int:
    parser = argparse.ArgumentParser(description="Build unified Threat Radar catalog.json.")
    parser.add_argument("--workers", type=int, default=16, help="Concurrent CVE.org workers (default: 16)")
    parser.add_argument("--refresh-all", action="store_true", help="Re-fetch CVE.org metadata for all CVEs")
    parser.add_argument("--seed-url", default="", help="Optional live catalog.json URL to seed enrichment cache in CI")
    parser.add_argument("--epss-top", type=int, default=200, help="Top high-EPSS CVEs to scan for Pre-KEV hits (default: 200)")
    args = parser.parse_args()

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_ts = time.time()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    cached = {} if args.refresh_all else load_existing(CATALOG_OUT, args.seed_url)

    print("1/4 Fetching CISA KEV catalog...")
    kev_raw = http_json(CISA_KEV_URL, timeout=45, retries=3)
    vulns = kev_raw.get("vulnerabilities") or []
    kev_ids = [v["cveID"] for v in vulns if v.get("cveID")]
    kev_id_set = set(kev_ids)
    print(f"  CISA KEV count: {len(kev_ids)} (catalog {kev_raw.get('catalogVersion')})")

    print("2/4 Fetching FIRST EPSS scores (KEV + Pre-KEV >50% EPSS)...")
    epss_map, epss_date = fetch_epss_bulk(kev_ids)
    epss_top_rows, epss_top_date = fetch_epss_top(limit=args.epss_top)
    if not epss_date:
        epss_date = epss_top_date
    pre_kev_rows = [r for r in epss_top_rows if r["id"] not in kev_id_set]
    print(f"  EPSS matched {len(epss_map)} KEVs, found {len(pre_kev_rows)} Pre-KEV high-EPSS CVEs (date {epss_date})")

    to_enrich_set: set[str] = set()
    for cid in kev_ids:
        c = cached.get(cid)
        if not is_fresh(c, now_ts) or c.get("cvss") is None:
            to_enrich_set.add(cid)
    for row in pre_kev_rows:
        cid = row["id"]
        c = cached.get(cid)
        if not is_fresh(c, now_ts) or not c.get("desc"):
            to_enrich_set.add(cid)

    to_enrich = sorted(to_enrich_set, reverse=True)
    print(f"3/4 Enriching {len(to_enrich)} CVEs from CVE.org ({args.workers} workers)...")
    fresh_meta = enrich_many(to_enrich, workers=args.workers)

    print("4/4 Writing compact catalog.json...")
    items: list[dict[str, Any]] = []

    for v in vulns:
        cid = v.get("cveID")
        if not cid:
            continue
        prev = cached.get(cid) or {}
        meta = fresh_meta.get(cid)
        cisa_cwes = [c.upper() for c in (v.get("cwes") or []) if isinstance(c, str) and c.strip()]
        epss_pair = epss_map.get(cid)

        cvss = meta["cvss"] if meta and meta["cvss"] is not None else prev.get("cvss")
        cvss_ver = meta["cvssVer"] if meta and meta["cvssVer"] else prev.get("cvssVer")
        vector = meta["vector"] if meta and meta["vector"] else prev.get("vector")
        cwes = cisa_cwes or (meta["cwes"] if meta and meta["cwes"] else prev.get("cwes") or [])
        fix = pick_advisory(v.get("notes") or "", meta["refs"] if meta else prev.get("refs") or ([prev["fix"]] if prev.get("fix") else []))
        published = (meta["published"] if meta and meta["published"] else prev.get("published")) or ""
        enriched_ts = int(now_ts) if meta else prev.get("_e")
        added = (v.get("dateAdded") or "").strip()

        item: dict[str, Any] = {
            "id": cid,
            "inKev": True,
            "date": added,
            "vendor": (v.get("vendorProject") or "").strip(),
            "product": (v.get("product") or "").strip(),
            "name": (v.get("vulnerabilityName") or "").strip(),
            "added": added,
            "due": (v.get("dueDate") or "").strip(),
            "ransomware": (v.get("knownRansomwareCampaignUse") or "Unknown").strip(),
            "desc": (v.get("shortDescription") or "").strip(),
            "action": (v.get("requiredAction") or "").strip(),
            "cvss": cvss,
            "epss": epss_pair[0] if epss_pair else prev.get("epss"),
        }
        if published and published != added:
            item["published"] = published
        if cvss_ver:
            item["cvssVer"] = cvss_ver
        if vector:
            item["vector"] = vector
        if cwes:
            item["cwes"] = cwes
        if fix:
            item["fix"] = fix
        if enriched_ts:
            item["_e"] = enriched_ts
        items.append(item)

    for row in pre_kev_rows:
        cid = row["id"]
        prev = cached.get(cid) or {}
        meta = fresh_meta.get(cid) or {}

        vendor = meta.get("vendor") or prev.get("vendor") or ""
        product = meta.get("product") or prev.get("product") or ""
        desc = meta.get("desc") or prev.get("desc") or ""
        name = meta.get("title") or prev.get("name") or (desc[:115] + ("..." if len(desc) > 115 else "") if desc else cid)
        published = meta.get("published") or prev.get("published") or ""
        cvss = meta.get("cvss") if meta.get("cvss") is not None else prev.get("cvss")
        cvss_ver = meta.get("cvssVer") or prev.get("cvssVer")
        vector = meta.get("vector") or prev.get("vector")
        cwes = meta.get("cwes") or prev.get("cwes") or []
        fix = pick_advisory("", meta.get("refs") or prev.get("refs") or ([prev["fix"]] if prev.get("fix") else []))
        enriched_ts = int(now_ts) if meta else prev.get("_e")

        item = {
            "id": cid,
            "inKev": False,
            "date": published,
            "vendor": vendor,
            "product": product,
            "name": name,
            "desc": desc,
            "cvss": cvss,
            "epss": row["epss"],
        }
        if published:
            item["published"] = published
        if cvss_ver:
            item["cvssVer"] = cvss_ver
        if vector:
            item["vector"] = vector
        if cwes:
            item["cwes"] = cwes
        if fix:
            item["fix"] = fix
        if enriched_ts:
            item["_e"] = enriched_ts
        items.append(item)

    items.sort(key=lambda x: (x["date"] or "", x["id"]), reverse=True)

    payload = {
        "generated": now_iso,
        "catalogVersion": kev_raw.get("catalogVersion") or "",
        "dateReleased": kev_raw.get("dateReleased") or "",
        "epssDate": epss_date,
        "count": len(items),
        "kevCount": len(kev_ids),
        "preKevCount": len(pre_kev_rows),
        "items": items,
    }
    CATALOG_OUT.write_text(json.dumps(payload, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")

    kb = CATALOG_OUT.stat().st_size / 1024
    print(f"Done: catalog.json ({len(items)} items: {len(kev_ids)} KEV + {len(pre_kev_rows)} Pre-KEV, {kb:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
