clash 自用图标，配置文件
## 去广告域名表（numa / clash 通用）

每天 03:23（北京时间）由 GitHub Actions 自动聚合上游 → 归一为纯域名 → 去重 → 稳定排序 → 提交。

- 产物：`dist/numa-block.txt`（一行一个域名，约 41.4 万条 / 8.6 MB）、`dist/manifest.json`（生成时间、各源条数、去重统计、sha256）
- 构建脚本：`scripts/build-blocklist.py`（Python 3.12 标准库，无第三方依赖；本地跑：`python scripts/build-blocklist.py`）
- 工作流：`.github/workflows/update-numa-blocklist.yml`（定时 + 手动 `workflow_dispatch`）
- 白名单：`blocklist/allow.txt`（一行一个域名，# 注释；构建时从结果中扣除）

### numa 用法
```toml
[blocking]
enabled = true
lists = [
  "https://cdn.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt",
  "file:///root/.config/numa/block-extra.txt",
]
```
jsDelivr 缓存约 12 小时，需要立刻生效就访问
`https://purge.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt` 刷新。

### clash 用法（rule-provider）
```yaml
rule-providers:
  numa-block:
    type: http
    behavior: domain
    url: "https://cdn.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt"
    path: ./ruleset/numa-block.yaml
    interval: 86400
rules:
  - RULE-SET,numa-block,REJECT
```

### 上游与许可
| 源 | 条数 | 许可 |
|---|---|---|
| [Hagezi DNS blocklists](https://github.com/hagezi/dns-blocklists) pro | 235,046 | GPL-3.0 |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | 241,710 | 见上游仓库 |
| [anti-AD](https://github.com/privacy-protection-tools/anti-AD) | 108,784 | MIT |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | 199,523 | GPL-3.0 |
| [neoHosts](https://github.com/neoFelhz/neohosts) basic（hosts；**上游 2021-06 后停更**） | 2,411 | MIT |
| [OISD](https://oisd.nl) small | 64,512 | 见 oisd.nl |

合计 851,748 条 → 去重后 414,174 条（去重 51%）。

> `neohosts` basic 是 hosts 格式的国内补充表，实测贡献 404 个新域名（如 `*.adsina.allyes.com`、`2052.flash2-http.qq.com`、`2016.sina.cn`）。**该上游 2021-06 之后未再更新**，属于「仍在生效的老推广位」，不要指望它覆盖新广告位；要持续的中文补充可接 Loyalsoldier clash-rules 的 reject 列表（YAML payload 格式，需给脚本加解析）。
>
> 误杀防护两层：(1) 丢弃 `localhost`、裸 IP、非法域名；(2) `adblock-strict` 模式（浏览器层规则专用）丢弃带 `$` 选项、带路径、元素隐藏(`##`)、例外(`@@`)以及命中 `BRANDS` 主站保护名单的整域规则，丢弃明细写进 `dist/manifest.json` 的 `skipped`。改源请编辑 `scripts/build-blocklist.py` 的 `SOURCES`；支持纯域名、hosts、AdGuard(`||domain^`) 三种格式。

输出已排序，且只在域名内容真正变化时才提交（manifest 的时间戳不会造成空提交）。

