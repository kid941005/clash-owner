#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aggregate ad-blocking upstreams -> plain domain list for numa / clash rule-provider.

Usage (from repo root):
    python scripts/build-blocklist.py

Outputs:
    dist/numa-block.txt    one domain per line, sorted, deduped
    dist/manifest.json     generated time, per-source counts, sha256

Editing sources: change SOURCES below. Supported input formats: plain domain,
hosts file (0.0.0.0 / 127.0.0.1 / ::), AdGuard (||domain^). File extension is irrelevant.
Whitelist: blocklist/allow.txt (one domain per line, # comments) is subtracted from the result.
"""
import concurrent.futures, datetime, gzip, hashlib, json, os, re, sys, urllib.request

SOURCES = [
    {"name": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/pro-onlydomains.txt", "fmt": "domain"},
    {"name": "anti-ad",    "url": "https://anti-ad.net/domains.txt", "fmt": "domain"},
    {"name": "217heidai",  "url": "https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdns.txt", "fmt": "adblock"},
    {"name": "oisd-small", "url": "https://small.oisd.nl/domainswild", "fmt": "domain"},
    {"name": "adguard-dns", "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "fmt": "adblock"},
]

ALLOW_FILES = ["blocklist/allow.txt"]
OUT = "dist/numa-block.txt"
MANIFEST = "dist/manifest.json"
UA = {"User-Agent": "clash-owner-blocklist-builder/1.0"}
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
BAD = {"localhost", "localhost.localdomain", "broadcasthost", "local"}


def fetch(url, timeout=180):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        if r.headers.get("Content-Encoding") == "gzip" or url.endswith(".gz"):
            data = gzip.decompress(data)
        return data.decode("utf-8", "replace")


def valid(d):
    return bool(d) and "." in d and d not in BAD and DOMAIN_RE.match(d) is not None


def parse(text, fmt):
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        if line.startswith(("0.0.0.0", "127.0.0.1", "::")):
            parts = line.split("#")[0].split()
            for a in parts[1:]:
                d = a.lower().strip(".")
                if valid(d):
                    out.add(d)
            continue
        if " " in line or "\t" in line:
            continue
        if line.startswith("@@"):
            continue
        if fmt == "adblock":
            d = line[2:] if line.startswith("||") else line
            d = d.split("$")[0].rstrip("^")
        else:
            d = line
        d = d.lstrip("*.").strip(".").lower()
        if valid(d):
            out.add(d)
    return out


def load_allow():
    allow = set()
    for fn in ALLOW_FILES:
        if os.path.exists(fn):
            for l in open(fn, encoding="utf-8"):
                l = l.strip().lower()
                if l and not l.startswith("#"):
                    allow.add(l)
    return allow


def main():
    results, merged = {}, set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch, s["url"]): s for s in SOURCES}
        for f in concurrent.futures.as_completed(futs):
            s = futs[f]
            try:
                doms = parse(f.result(), s["fmt"])
                results[s["name"]] = {"ok": True, "count": len(doms)}
                merged |= doms
            except Exception as e:
                results[s["name"]] = {"ok": False, "error": str(e)[:200]}

    before = sum(v.get("count", 0) for v in results.values() if v.get("ok"))
    allow = load_allow()
    merged -= allow

    if sum(1 for v in results.values() if v.get("ok")) == 0:
        print("all sources failed; refusing to overwrite", file=sys.stderr)
        return 1
    if not merged:
        print("empty result; refusing to overwrite", file=sys.stderr)
        return 1

    os.makedirs("dist", exist_ok=True)
    lines = sorted(merged)
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    sha = hashlib.sha256(payload).hexdigest()
    unchanged = os.path.exists(OUT) and open(OUT, "rb").read() == payload
    if not unchanged:
        with open(OUT, "wb") as fh:
            fh.write(payload)
    manifest = {
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "total": len(lines),
        "entries_before_dedupe": before,
        "duplicates_removed": before - len(lines),
        "allowlisted": len(allow),
        "sources": results,
        "sha256": sha,
        "output": OUT,
        "bytes": len(payload),
        "unchanged": unchanged,
    }
    if not unchanged:
        with open(MANIFEST, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
