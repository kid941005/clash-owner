clash 自用图标，配置文件
## 去广告域名表（numa / clash 通用）

每天 03:23（北京时间）由 GitHub Actions 自动聚合上游 → 归一为纯域名 → 去重 → 稳定排序 → 提交。

- 产物：`dist/numa-block.txt`（一行一个域名，约 41.9 万条 / 8.7 MB）、`dist/manifest.json`（生成时间、各源条数、去重统计、sha256）
- 构建脚本：`scripts/build-blocklist.py`（Python 3.12 标准库，无第三方依赖；本地跑：`python scripts/build-blocklist.py`；可选源用 `BLOCKLIST_OPTIONAL=1 python scripts/build-blocklist.py` 启用）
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
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) reject（clash payload） | 209,169 | MIT |
| [neoHosts](https://github.com/neoFelhz/neohosts) basic（hosts；**可选源，上游 2021-06 后停更**） | 2,411 | MIT |
| [OISD](https://oisd.nl) small | 64,512 | 见 oisd.nl |

合计 1,058,744 条 → 去重后 418,893 条（去重 60%）。

> 源分两档：6 个**必选**源 + 1 个**可选**源（`neohosts`，默认不参与，`BLOCKLIST_OPTIONAL=1` 才启用；上游 2021-06 后停更，仅补历史国内推广位，实测 +404 条）。
>
> `Loyalsoldier/clash-rules` 的 reject 是 clash rule-provider payload 格式（`payload:` + `  - '+.domain'`），脚本新增 `clash-payload` 解析：只取域名条目，`GEOIP`/`PROCESS-NAME` 等非域名规则自动丢弃。该源 209,169 条，以广告/统计子域为主（`ad.qq.com`、`ads-union.jd.com`、`pixel.spotify.com`），对最终结果贡献 4,719 个新域名。已核验：**主站整域 0 命中**（qq/baidu/netflix/github/taobao 等均未被整域封禁），293 条主站子域全部是广告/遥测主机。
>
> 误杀防护：(1) 丢弃 `localhost`、裸 IP、非法域名；(2) `adblock-strict` 模式（浏览器层规则专用）丢弃带 `$` 选项、带路径、元素隐藏(`##`)、例外(`@@`)以及命中 `BRANDS` 主站保护名单的整域规则，丢弃明细写进 `dist/manifest.json` 的 `skipped`。改源请编辑 `scripts/build-blocklist.py` 的 `SOURCES`；支持纯域名、hosts、AdGuard(`||domain^`)、clash payload 四种格式。

输出已排序，且只在域名内容真正变化时才提交（manifest 的时间戳不会造成空提交）。

