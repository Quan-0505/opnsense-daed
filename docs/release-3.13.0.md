# 3.13.0 原生大厅卡片、WAN 陈旧状态精准清扫与全链路路由追踪

`os-daed 3.13.0` 在 `3.12.0` 免 SSH 升级闭环与设备可视化点选基础上，补齐三大日常生产与运维刚需能力（继续保持纯 IPv4 透明接管与 PF 内核旁路边界，不改动宿主机 IPv6 策略）：

---

## 一、OPNsense 26.7 原生首页 Dashboard Widget 与标准化健康端点

- **原生大厅卡片**：新增 `/usr/local/opnsense/www/js/widgets/Metadata/Daed.xml` 与 `/usr/local/opnsense/www/js/widgets/Daed.js`（遵循 OPNsense 26.7 `BaseTableWidget` ES6 规范），可在 OPNsense 首页大厅直接添加 **Rust DAED** 卡片，实时展示运行状态与版本、常驻内存与 PID、接管范围与排除计数、TUN 收发与丢包统计、旁路表条目数、近 24 小时看门狗告警、WAN 陈旧状态数及一键进入控制台入口。
- **轻量健康摘要接口（`/api/daed/service/health`）**：新增 `daed-helper.py health` 与 `ServiceController::healthAction()`，避免触发重型网卡扫描或外部探测，供大厅卡片、OPNsense Monit 或外部巡检系统单次高频轮询。
- **看门狗 Syslog 联动**：`daed-watchdog.sh` 在触发 Fail-Open 强杀重启、假死超时或 PF 释放异常时，自动通过 `/usr/bin/logger -t daed -p daemon.err` 同步写入系统日志。

---

## 二、PPPoE 换址与开机无 NAT 陈旧 PF State 手术刀式清扫

新增 `os-daed/usr/local/libexec/daed/daed_states.py`，彻底消除开机抢跑生成的无 NAT 外发状态及 PPPoE 重拨换址后的陈旧状态粘滞，同时严格杜绝全局 `pfctl -F states` 震荡：

1. **只清两类严格判定的 IPv4 异常状态**：
   - **WAN 口无 NAT 私网外发状态**：解析 `pfctl -vvss`，仅匹配 `origif == 默认 WAN 接口`、出方向（`->`）、无 `(<nat>)` 转换记录、源地址为 RFC1918 私网（且排除双 NAT 场景下的 WAN 自身接口地址与 CGNAT `100.64.0.0/10`）、目的为公网 IPv4 的条目，逐条使用 **`pfctl -k id -k <id>/<creatorid>`** 精准点杀。
   - **PPPoE / DHCP 换址遗留旧 WAN IP 状态**：在 `/var/run/daed/wan-ip.state` 记录前一次 WAN IPv4；`newwanip` 换址后若前值已不属于本机任何活动接口，仅对该旧 IP 执行定向 `pfctl -k <old_wan_ip>`。
2. **全链路集成**：
   - 接入 `daed.inc` 的 `bootup` 与 `newwanip` 钩子自动执行；
   - 接入「体检与网卡」成为第 11 项体检 **「WAN 状态健康」**（只读巡检）并在标题栏提供一键「清扫 WAN 旧状态」按钮（`POST /api/daed/service/sweepStates`）。

---

## 三、任意域名 / IPv4 一键四层全链路路由追踪

新增 `os-daed/usr/local/libexec/daed/daed_trace.py` 与前端 `#dt-panel`（`POST /api/daed/service/traceRoute`），完全只读、不改防火墙，1 秒串联四层规则回答“这个域名/设备为什么走直连或走了哪个代理组”：

1. **① 客户端接管判定**：依据 `DAED_SCOPE_MODE`、包含/排除名单与受管网段判断指定客户端 IP（或模拟受管设备）是被接管还是排除走 OPNsense 原网关；
2. **② DNS 策略与实时 A 记录解析**：复用 `daed_crosslayer.parse_dns` 与 `daed_geo_match` 定位命中的 `dns.routing.request` 行号与上游，并做超时受控的 IPv4 解析；
3. **③ PF 内核直连旁路判定**：逐 IP 实时测试当前生效表（`<daed_route4>` / `<daed_direct>`），区分是否在内核层直接旁路而不进入 TUN；
4. **④ DAED 路由规则逐行匹配**：复用 `daed_crosslayer.parse_routes`、`geosite.dat` 与同步后的 ChinaRoute/`geoip.dat`，给出命中规则行号、条件摘要与最终出口分组。

同步修复了 OPNsense 主题下 `<select>` 因 `background` 简写导致下拉箭头平铺重复的视觉问题（并在 Playwright 回归中锁死 `backgroundImage === 'none'` 断言）。

---

## 四、全量验收实证（3.13.0）

| 验收项目 | 覆盖范围 | 结果 |
| :--- | :--- | :--- |
| Python 单元测试 | `python3 -I -B -m unittest discover -s tests -p "test_*.py"`（新增 `tests/test_v313_features.py`） | **228 / 228 全部通过** |
| Playwright 浏览器回归 | `console_features.py`（亮/暗 × 4 断点，含路由追踪、WAN 清扫与下拉箭头防平铺断言）+ `console_browser.py`（亮/暗 × 6 断点 × 10 面板） | **全绿通过** |
| 可复现构建与逐文件验签 | 固定 `SOURCE_DATE_EPOCH=1798185600` 构建 `os-daed-3.13.0.pkg`（164 文件，12.27 MB） | 两次摘要一致，终版 SHA-256 `28ce1ff2bb5d60bf28616a979edfdd7972973a3b851de4d5f546e131499aba73`，164 文件验签通过 |
| 实机 180s 受保护热升级与三模块联调 | `3.12.0 → 3.13.0` 受保护试装并确认留用；实测 `configctl daed health`、`sweep-states-dry`、`diagnose`、`trace-route`（国内站点、海外 AI 站点、排除主机三组真实路径） | **11 / 11 项体检全绿**；`www.baidu.com` 精准判定 `pf_kernel_direct`（`<daed_route4>`），`openai.com` 精准判定路由命中 `ai`，排除主机精准判定 `bypass_by_scope`；原生 Widget 落盘就绪，管理通道全程零中断 |
