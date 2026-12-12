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
import concurrent.futures, datetime, gzip, hashlib, json, os, re, sys, time, urllib.request

SOURCES = [
    {"name": "hagezi-light", "url": "https://fastly.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/light-onlydomains.txt", "fmt": "domain"},
    {"name": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/pro-onlydomains.txt", "fmt": "domain"},
    # anti-ad.net 源站会对构建机限速/断连（2026-12-12 实测 60s 只给 100KB），改用官方仓库的 jsDelivr 镜像，源站仅作兜底
    {"name": "anti-ad",    "url": "https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-domains.txt",
                           "mirrors": ["https://anti-ad.net/domains.txt"], "fmt": "domain"},
    {"name": "217heidai",  "url": "https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdns.txt", "fmt": "adblock"},
    {"name": "oisd-small", "url": "https://small.oisd.nl/domainswild", "fmt": "domain"},
    # OISD big（约 21.4 万条，只进 full 档）：定位「Block. Don't break.」，误伤率低于 Hagezi 激进档。
    # 行格式为 *.domain，parse() 末尾的 lstrip("*.") 已处理。
    {"name": "oisd-big", "url": "https://big.oisd.nl/domainswild", "fmt": "domain"},
    {"name": "adguard-dns", "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "fmt": "adblock"},
    # 中文补充：Loyalsoldier clash-rules reject 列表（clash payload 格式，维护活跃）
    {"name": "loyalsoldier-reject", "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt", "fmt": "clash-payload"},
    # 自建精选：国内广告 / 埋点 / 落地页（blocklist/curated-cn.txt，随仓库版本化；slim / full 两档都带上）
    {"name": "curated-cn", "url": "blocklist/curated-cn.txt", "fmt": "domain"},
    # 秋风去广告（AWAvenue Ads Rule，AdGuard 语法，约 977 条；其条目已全部包含在关圣列表中）
    {"name": "awavenue", "url": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt", "fmt": "adblock"},
    # 关圣去广告（TheBestAdrules，AdGuard 语法，约 61.7 万条 / 14 MB；已合并秋风 + GOODBYEADS 全部条目）。
    # 走 adblock-strict：只收整域封禁，并按 BRANDS 剔除主流站域名；文件大，单源超时放宽到 300s。
    {"name": "guansheng", "url": "https://raw.githubusercontent.com/guandasheng/adguardhome/master/rule/domain.txt", "fmt": "adblock-strict", "timeout": 300},
    # 可选源：默认不参与构建（上游 2021-06 后停更，仅历史国内推广位）。BLOCKLIST_OPTIONAL=1 时启用。
    {"name": "neohosts-basic", "url": "https://cdn.jsdelivr.net/gh/neoFelhz/neohosts@gh-pages/basic/hosts.txt", "fmt": "domain", "optional": True},
]

ALLOW_FILES = ["blocklist/allow.txt"]
OUT = "dist/numa-block.txt"
MANIFEST = "dist/manifest.json"

# 产物档位。slim 给 numa 快速启动（Hagezi Light + anti-AD + Loyalsoldier），full 为全量。
# BLOCKLIST_PROFILE=slim|full 只构建其中一档；不设则两档都构建。
PROFILES = {
    # 关圣（guansheng，约 62 万条 / 14 MB）只进 full：slim 保持 numa 快速启动的量级。
    "slim": {"sources": ["hagezi-light", "anti-ad", "loyalsoldier-reject", "curated-cn", "awavenue"],
             "out": OUT, "manifest": MANIFEST},
    "full": {"sources": ["hagezi-pro", "anti-ad", "loyalsoldier-reject", "217heidai", "oisd-big", "curated-cn", "awavenue", "guansheng"],
             "out": "dist/numa-block-full.txt", "manifest": "dist/manifest-full.json"},
}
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
    if "://" not in url:
        # 本地数据源（如 blocklist/curated-cn.txt）：随仓库版本化，不走网络
        with open(url, encoding="utf-8") as fh:
            return fh.read()
    req = urllib.request.Request(url, headers=UA)
    last = None
    for attempt in range(3):  # 上游 CDN 偶发 RemoteDisconnected，重试两次再放弃
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
                gz = r.headers.get("Content-Encoding") == "gzip" or url.endswith(".gz")
            if gz:
                data = gzip.decompress(data)
            return data.decode("utf-8", "replace")
        except Exception as e:
            last = e
            if attempt < 2:
                time.sleep(2 * (attempt + 1))
    raise last


def fetch_source(src):
    """按 url → mirrors 顺序取源：单个 CDN 抖动时不至于让整个构建失败。"""
    last = None
    for u in [src["url"]] + list(src.get("mirrors", [])):
        try:
            return fetch(u, src.get("timeout", 180))
        except Exception as e:
            last = e
            print("[fetch] %s: %s failed: %s" % (src["name"], u, str(e)[:120]), file=sys.stderr)
    raise last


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


def prune_children(s):
    """去掉父域已在集合里的子域：numa/clash 都按后缀命中，父域已覆盖，删掉不改变拦截效果。"""
    return {d for d in s if not (d.count(".") > 1 and d.split(".", 1)[1] in s)}


def main():
    allow = load_allow()
    wanted = os.environ.get("BLOCKLIST_PROFILE", "").strip().lower()
    profiles = {k: v for k, v in PROFILES.items() if not wanted or k == wanted}
    if not profiles:
        print("unknown BLOCKLIST_PROFILE=%s (choose: %s)" % (wanted, ", ".join(PROFILES)), file=sys.stderr)
        return 1

    by_name = {s["name"]: s for s in active_sources()}
    extra = [n for n, s in by_name.items() if s.get("optional")]
    need = []
    for spec in profiles.values():
        for n in spec["sources"] + extra:
            if n in by_name and n not in need:
                need.append(n)

    doms_by_source, fetched = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_source, by_name[n]): n for n in need}
        for f in concurrent.futures.as_completed(futs):
            n = futs[f]
            try:
                if by_name[n]["fmt"] == "adblock-strict":
                    doms, skipped = parse_strict(f.result())
                else:
                    doms, skipped = parse(f.result(), by_name[n]["fmt"]), {}
                doms_by_source[n] = doms
                fetched[n] = {"ok": True, "count": len(doms)}
                if skipped:
                    fetched[n]["skipped"] = skipped
            except Exception as e:
                fetched[n] = {"ok": False, "error": str(e)[:200]}

    failed = [n for n in need if n not in extra and not fetched.get(n, {}).get("ok")]
    if failed:
        # 必需源缺失时拒绝写盘：否则会静默产出残缺 dist（2026-12-12 曾因网络抖动发生）
        print("[build] required sources failed: %s; refusing to write dist" % ", ".join(failed), file=sys.stderr)
        return 1

    os.makedirs("dist", exist_ok=True)
    rc = 0
    for name, spec in profiles.items():
        use = spec["sources"] + extra
        merged = set()
        for n in use:
            if n in doms_by_source:
                merged |= doms_by_source[n]
        if not merged:
            print("[%s] all sources failed; refusing to overwrite" % name, file=sys.stderr)
            rc = 1
            continue
        before = sum(fetched[n]["count"] for n in use if n in doms_by_source)
        merged = prune_children(merged - allow)
        lines = sorted(merged)
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        sha = hashlib.sha256(payload).hexdigest()
        out, man = spec["out"], spec["manifest"]
        unchanged = os.path.exists(out) and open(out, "rb").read() == payload
        if not unchanged:
            with open(out, "wb") as fh:
                fh.write(payload)
        manifest = {
            "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "profile": name,
            "total": len(lines),
            "entries_before_dedupe": before,
            "duplicates_removed": before - len(lines),
            "allowlisted": len(allow),
            "sources": {n: fetched[n] for n in use if n in fetched},
            "sha256": sha,
            "output": out,
            "bytes": len(payload),
            "unchanged": unchanged,
        }
        if not unchanged:
            with open(man, "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
        print(json.dumps({"profile": name, "total": len(lines), "bytes": len(payload), "unchanged": unchanged,
                          "sources": {n: fetched[n].get("count") for n in use if n in fetched}}, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    sys.exit(main())
