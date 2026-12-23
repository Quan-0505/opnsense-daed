# 3.14.0 规则隐蔽冲突自检、全链路追踪 2.0 与 DoH/DoT 干扰检测

`os-daed 3.14.0` 聚焦日常排障与规则健壮性，在零数据面改动、保持纯 IPv4 透明接管边界的前提下，新增三项只读诊断增强与单点免登体验合流：

---

## 一、规则隐蔽冲突静态自检（`daed_lint.py`）

语法校验无法发现“规则合法但流量走错”的隐蔽冲突。`3.14.0` 新增纯只读静态审计引擎 `daed_lint.py`（`configctl daed rule-lint` / `GET /api/daed/service/ruleLint`），自动识别三类高频暗坑：

1. **DNS 与路由不对称预警（`dns_routing_asymmetry`）**：扫描所有指向代理分组的显式域名规则，若其在 `dns.routing.request` 中落入国内上游（如 `alidns`），立即标黄预警——在启用 ChinaRoute 时，国内解析 IP 会直接命中 PF `<daed_route4>` 被内核旁路截胡，导致代理规则失效。
2. **被前置 `geosite:cn` 遮蔽的死规则（`shadowed_by_geosite_cn` / `dns_shadowed_by_geosite_cn`）**：对照 `geosite.dat`，检查排在 `domain(geosite:cn) -> direct` 或 `qname(geosite:cn) -> alidns` 之后的代理/海外 DNS 规则，精准标出已被 `geosite:cn` 提前截胡的行号与域名。
3. **外区 App Store 订阅与支付跨区撕裂检测（`apple_subscription_split` / `apple_push_proxied`）**：针对 `finance-app.itunes.apple.com`、`amp-account.itunes.apple.com`、`buy.itunes.apple.com`、`apps.apple.com`、`gsa.apple.com`、`payments.apple.com` 六个核心域名做静态一致性校验，防范“一半大陆直连、一半海外代理”导致的设置页订阅点击无响应，同时提示 `courier.push.apple.com` 是否不慎走了代理。

---

## 二、全链路追踪器 2.0 与终端 DoH/DoT 绕过检测

1. **消除宿主机本地解析导致的假阳性 PF 旁路误判（`daed_trace.py` 2.0）**：
   - 解析 `dns.upstream` 真实目标类型（`cn` / `overseas` / `other`）；
   - 当开启透明 DNS 劫持（`DAED_DNS_HIJACK=1`）且目标域名命中海外 DNS 上游（如 `googledns`），但路由器宿主机本地解析仍返回命中 `<daed_route4>` 的国内缓存 IP 时，追踪器自动标注 `host_dns_mismatch: true` 并输出受管设备的真实最终裁决（经海外 DNS 解析绕开 `<daed_route4>` 进入 TUN 命中路由规则），彻底告别假阳性误判。
2. **局域网设备私开加密 DNS（DoH/DoT）干扰检测（`detect_client_doh_dot`）**：
   - 只读扫描近 1 小时流日志，自动识别直连 `dns.google`、`cloudflare-dns.com`、`dns.quad9.net`、`dns.alidns.com`、`doh.pub` 等 `853/443` 端口的局域网终端并汇总命中次数，帮助一眼排查手机/浏览器端加密 DNS 描述文件绕过路由器分流 DNS 引发的 CDN 错配。
3. **体检升级至 13 项 + 专属自检卡片**：
   - 「服务与网络」体检新增 **「规则一致性自检」** 与 **「终端加密 DNS 干扰」**（共 13 项），并在「体检与网卡」页签新增 **「规则隐蔽冲突与 DoH/DoT 干扰自检」** 卡片（`#dl-panel`），支持中/英双语自适应与亮/暗双主题。
4. **单点免登与 API 禁缓存合流**：
   - 合流 `ServiceController::sessionTokenAction()`（同源 OPNsense 会话自动签发短期 JWT，免内嵌面板二次输入密码）与 `lighttpd.conf` 的 `/daed-ui/api` 禁止缓存响应头。

---

## 三、全量验收实证（3.14.0）

| 验收项目 | 覆盖范围 | 结果 |
| :--- | :--- | :--- |
| Python 单元测试 | `python3 -I -B -m unittest discover -s tests -p "test_*.py"`（新增 `tests/test_v314_features.py`） | **233 / 233 全部通过** |
| Playwright 浏览器回归 | `console_features.py`（亮/暗 × 4 断点，含 `#dl-panel` 冲突/DoH 告警与中英双语切换） | **8 / 8 全部通过** |
| 实机无损热同步与联调 | 插件层零重启热同步至运行中 OPNsense 26.7（原核心进程 PID 保持不变、零断流）；实测 `rule-lint`、`trace-route`（2.0）与 `diagnose` | **13 / 13 项体检全绿**；`rule-lint` 核查 6 条 DNS / 30 条路由规则 0 冲突；`bag.itunes.apple.com` 与 `amp-api-edge.apps.apple.com` 精准识别 `host_dns_mismatch: true` 并判定 `daed_rule -> proxy` |
