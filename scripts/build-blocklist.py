#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aggregate ad-blocking upstreams -> plain domain list for numa / clash rule-provider.

Usage (from repo root):
    python scripts/build-blocklist.py

Outputs:
    dist/numa-block.txt    one domain per line, sorted, deduped
    dist/manifest.json     generated time, per-source counts, sha256

Editing sources: change SOURCES below. Supported input formats: plain domain,
hosts file (0.0.0.0 / 127.0.0.1 / ::), AdGuard (||domain^), clash rule-provider payload
(payload: + "  - '+.domain'"). File extension is irrelevant.
Sources marked optional:True are skipped unless env BLOCKLIST_OPTIONAL=1.
Whitelist: blocklist/allow.txt (one domain per line, # comments) is subtracted from the result.
"""
import concurrent.futures, datetime, gzip, hashlib, json, os, re, sys, urllib.request

SOURCES = [
    {"name": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/pro-onlydomains.txt", "fmt": "domain"},
    {"name": "anti-ad",    "url": "https://anti-ad.net/domains.txt", "fmt": "domain"},
    {"name": "217heidai",  "url": "https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdns.txt", "fmt": "adblock"},
    {"name": "oisd-small", "url": "https://small.oisd.nl/domainswild", "fmt": "domain"},
    {"name": "adguard-dns", "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "fmt": "adblock"},
    # 中文补充：Loyalsoldier clash-rules reject 列表（clash payload 格式，维护活跃）
    {"name": "loyalsoldier-reject", "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt", "fmt": "clash-payload"},
    # 可选源：默认不参与构建（上游 2021-06 后停更，仅历史国内推广位）。BLOCKLIST_OPTIONAL=1 时启用。
    {"name": "neohosts-basic", "url": "https://cdn.jsdelivr.net/gh/neoFelhz/neohosts@gh-pages/basic/hosts.txt", "fmt": "domain", "optional": True},
]

ALLOW_FILES = ["blocklist/allow.txt"]
OUT = "dist/numa-block.txt"
MANIFEST = "dist/manifest.json"
UA = {"User-Agent": "clash-owner-blocklist-builder/1.0"}
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
BAD = {"localhost", "localhost.localdomain", "broadcasthost", "local"}
# 误杀保护：这些域（含其子域）永远不允许整域封禁
BRANDS = {
    "baidu.com", "163.com", "126.net", "qq.com", "tencent.com", "taobao.com", "tmall.com",
    "alipay.com", "jd.com", "t.cn", "weibo.com", "bilibili.com", "zhihu.com", "douyin.com",
    "xiaomi.com", "huawei.com", "apple.com", "microsoft.com", "google.com", "github.com",
    "aliyun.com", "alicdn.com", "gtimg.com", "qqmail.com", "sina.com.cn", "sohu.com",
    "iqiyi.com", "youku.com", "puma.com", "12306.cn", "icbc.com.cn", "cmbchina.com",
    "unionpay.com", "meituan.com", "dianping.com", "pinduoduo.com", "kuaishou.com",
    "xiaohongshu.com", "dingtalk.com", "feishu.cn", "wps.cn", "qcloud.com", "myqcloud.com",
    "bdstatic.com", "gstatic.com", "cloudflare.com",
}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def parse_strict(text):
    """仅接受 \"||domain^\" 这种整域封禁；丢弃带 $ 选项、带路径、元素隐藏、例外、裸 IP 与品牌域。
    返回 (domains, skipped) —— skipped 记录各类丢弃数量，写进 manifest 便于审计。"""
    out, skipped = set(), {"options": 0, "path": 0, "cosmetic": 0, "exception": 0, "ip": 0, "brand": 0, "invalid": 0}
    for line in text.splitlines():
        s = line.strip()
        if not s or s[0] in "#!":
            continue
        if s.startswith("@@"):
            skipped["exception"] += 1
            continue
        if "#" in s:
            skipped["cosmetic"] += 1
            continue
        if s.startswith("||"):
            body = s[2:]
            if "$" in body:
                skipped["options"] += 1
                continue
            if "/" in body:
                skipped["path"] += 1
                continue
            d = body.rstrip("^").strip(".").lower()
        elif s.startswith(("0.0.0.0", "127.0.0.1", "::")):
            parts = s.split("#")[0].split()
            d = parts[1].lower().strip(".") if len(parts) > 1 else ""
        else:
            continue
        if not d or "." not in d or not valid(d):
            skipped["invalid"] += 1
            continue
        if IP_RE.match(d):
            skipped["ip"] += 1
            continue
        if any(d == b or d.endswith("." + b) for b in BRANDS):
            skipped["brand"] += 1
            continue
        out.add(d)
    return out, skipped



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
        if fmt == "clash-payload":
            # clash rule-provider：首行 payload:，其后每行 "  - '+.domain'"；非域名规则由 valid() 过滤
            if not line.startswith("-"):
                continue
            d = line[1:].strip().strip("\"'")
            for pfx in ("+.", "*.", "."):
                if d.startswith(pfx):
                    d = d[len(pfx):]
                    break
            d = d.lower().strip(".")
            if valid(d):
                out.add(d)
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


def active_sources():
    want_optional = os.environ.get("BLOCKLIST_OPTIONAL", "").strip().lower() in ("1", "true", "yes", "on")
    return [s for s in SOURCES if not s.get("optional") or want_optional]


def main():
    results, merged = {}, set()
    sources = active_sources()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch, s["url"]): s for s in sources}
        for f in concurrent.futures.as_completed(futs):
            s = futs[f]
            try:
                if s["fmt"] == "adblock-strict":
                    doms, skipped = parse_strict(f.result())
                else:
                    doms, skipped = parse(f.result(), s["fmt"]), {}
                res = {"ok": True, "count": len(doms)}
                if skipped:
                    res["skipped"] = skipped
                results[s["name"]] = res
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
