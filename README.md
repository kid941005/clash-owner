clash 自用图标，配置文件
## 去广告域名表（numa / clash 通用）

每天 03:23（北京时间）由 GitHub Actions 自动聚合上游 → 归一为纯域名 → 去重 → 稳定排序 → 提交。

- 产物：`dist/numa-block.txt`（**slim，278,041 条 / 5.79 MB**，给 numa 快速启动）+ `dist/manifest.json`；`dist/numa-block-full.txt`（**full，634,524 条 / 12.73 MB**）+ `dist/manifest-full.json`
- 构建脚本：`scripts/build-blocklist.py`（Python 3.12 标准库，无第三方依赖；本地跑：`python scripts/build-blocklist.py`；可选源用 `BLOCKLIST_OPTIONAL=1 python scripts/build-blocklist.py` 启用）
- 工作流：`.github/workflows/update-numa-blocklist.yml`（定时 + 手动 `workflow_dispatch`）
- 白名单：`blocklist/allow.txt`（一行一个域名，# 注释；构建时从结果中扣除）
- 自建精选：`blocklist/curated-cn.txt`（28 条国内广告 / 埋点 / 广告落地页，**slim + full 两档都会带上**，随仓库版本化，换设备重建不丢）

### numa 用法
```toml
[blocking]
enabled = true
lists = ["https://cdn.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt"]
```
`dist/numa-block.txt` 是 slim 版（约 5.8 MB），要全量（含关圣 61.7 万条，约 12.7 MB）就把 URL 换成 `dist/numa-block-full.txt`。jsDelivr 缓存约 12 小时，需要立刻生效就访问
`https://purge.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt` 刷新。

### 启动还是慢？把列表放本地（真正的解法）
numa 启动时**先下载远端列表**，`blocklist_cache` 只是「下载失败」时的兜底，所以列表越大、jsDelivr 越慢，启动越久。把文件落到 NAS 上、用 `file://` 读取是零等待的：
```sh
# NAS 上每天 04:00 更新一次本地副本（fnOS 计划任务 / cron）
0 4 * * * curl -fsSL -o /var/lib/numa/numa-block.txt https://cdn.jsdelivr.net/gh/kid941005/clash-owner@main/dist/numa-block.txt
```
```toml
[blocking]
enabled = true
lists = ["file:///var/lib/numa/numa-block.txt"]
```
这样启动只读本地文件（毫秒级），列表大小和 jsDelivr 抖动都不再影响开机。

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
| 源 | 条数 | 用于 | 许可 |
|---|---|---|---|
| [Hagezi](https://github.com/hagezi/dns-blocklists) **Light** | 90,145 | slim | GPL-3.0 |
| [Hagezi](https://github.com/hagezi/dns-blocklists) **Pro** | 234,638 | full | GPL-3.0 |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | 241,710 | full | 见上游仓库 |
| [anti-AD](https://github.com/privacy-protection-tools/anti-AD) | 110,033 | slim + full | MIT |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) / [OISD](https://oisd.nl) small | 199,523 / 64,512 | 备用（各自只贡献 243 / 458 条唯一域名，已从两档移除） | — |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) reject（clash payload） | 212,101 | slim + full | MIT |
| [秋风去广告 AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)（AdGuard） | 977 | slim + full | GPL-3.0 |
| [关圣去广告 TheBestAdrules](https://github.com/guandasheng/adguardhome)（AdGuard；已合并秋风 + GOODBYEADS 全部条目） | 617,004 | full | 见上游仓库 |
| 自建精选 `blocklist/curated-cn.txt`（国内广告 / 埋点 / 落地页） | 28 | slim + full | 本仓库 |
| [neoHosts](https://github.com/neoFelhz/neohosts) basic（hosts；**可选源，上游 2021-06 后停更**） | 2,411 | MIT |

- **slim**：413,284 条输入 → 278,041 条 / **5.79 MB**（去重 + 剪掉「父域已被封」的子域）
- **full**：1,416,491 条输入 → 634,524 条 / **12.73 MB**（其中关圣新增约 25 万条有效域）

> 上表条数与产物体积为最近一次构建（2026-12-11）的实测值，会随上游每日变化；准确数字以 `dist/manifest*.json` 为准。注意 Hagezi Light 属「手刷精简版」，上游会整表重制（曾 105,185 → 65,214 → 90,145），体积随之波动并非构建异常。

档位用环境变量切换：`BLOCKLIST_PROFILE=slim|full python scripts/build-blocklist.py`（不设则两档都构建）。

> 产物分两档：**slim**（Hagezi Light + anti-AD + Loyalsoldier + 秋风）给 numa，**full**（再换 Hagezi Pro、加 217heidai 与关圣 61.7 万条）给要全量的场景。两档都会剪掉「父域已被封」的子域——numa/clash 按后缀命中，父域在列表里时子域条目完全冗余，去掉不改变拦截效果（full 约省 2 万条）。
>
> 可选源 `neohosts`（`BLOCKLIST_OPTIONAL=1` 启用于两档；上游 2021-06 后停更，仅补历史国内推广位，实测 +398 条）。
>
> `Loyalsoldier/clash-rules` 的 reject 是 clash rule-provider payload 格式（`payload:` + `  - '+.domain'`），脚本新增 `clash-payload` 解析：只取域名条目，`GEOIP`/`PROCESS-NAME` 等非域名规则自动丢弃。该源 209,169 条，以广告/统计子域为主（`ad.qq.com`、`ads-union.jd.com`、`pixel.spotify.com`），对最终结果贡献 4,719 个新域名。已核验：**主站整域 0 命中**（qq/baidu/netflix/github/taobao 等均未被整域封禁），293 条主站子域全部是广告/遥测主机。
>
> 误杀防护：(1) 丢弃 `localhost`、裸 IP、非法域名；(2) `adblock-strict` 模式（浏览器层规则专用）丢弃带 `$` 选项、带路径、元素隐藏(`##`)、例外(`@@`)以及命中 `BRANDS` 主站保护名单的整域规则，丢弃明细写进 `dist/manifest.json` 的 `skipped`。改源请编辑 `scripts/build-blocklist.py` 的 `SOURCES`；支持纯域名、hosts、AdGuard(`||domain^`)、clash payload 四种格式，源 URL 写相对路径（如 `blocklist/curated-cn.txt`）即按仓库内本地文件读取、不走网络。想加自定义拦截域，直接往 `blocklist/curated-cn.txt` 追加即可（一行一个，`#` 注释），下次构建自动并入两档。

输出已排序，且只在域名内容真正变化时才提交（manifest 的时间戳不会造成空提交）。

