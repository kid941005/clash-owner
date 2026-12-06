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
| [OISD](https://oisd.nl) small | 64,512 | 见 oisd.nl |

合计 849,575 条 → 去重后 413,966 条（去重 51%）。改源请编辑 `scripts/build-blocklist.py` 的 `SOURCES`；支持纯域名、hosts、AdGuard(`||domain^`) 三种格式。

输出已排序，且只在域名内容真正变化时才提交（manifest 的时间戳不会造成空提交）。

