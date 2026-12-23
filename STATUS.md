# OPNsense DAED 3.14.0 演进适配与验收状态

**2026-12-23 · 在 3.13.0 实机稳定运行基线上，已完成 3.14.0（不含 IPv6）全部开发、本地全量验收与实机无损热同步留用：规则隐蔽冲突静态自检（DNS/路由不对称、`geosite:cn` 死规则遮蔽、外区 App Store 订阅跨区撕裂）、全链路追踪器 2.0（消除宿主机本地解析导致的假阳性 PF 旁路误判）、局域网终端私连 DoH/DoT 绕过检测（13 项体检）以及 OPNsense 单点免登与 API 禁缓存合流。** 详见 [3.14.0 交付与验收报告](docs/release-3.14.0.md) 与 [3.13.0 交付与验收报告](docs/release-3.13.0.md)。

## 从新工作区开始

1. 在插件仓库根目录运行 `python3 -I -B -m unittest discover -s tests`。没有配套 Web 资源时，部分页面用例会跳过。可用 `python3 scripts/build-opnsense-pkg.py --skip-binary --skip-web --out /tmp/os-daed-dryrun.pkg` 检查插件清单。这个包缺少核心和前端，不能安装到网关。
2. 按[准备两份核心源码](docs/performance-3.10.0.md#准备两份核心源码)从公开 DaeNext 提交重建移植工作树。先复现 3.10.0，再在另一目录准备 3.8.0 对照。两份代码使用相同的 FreeBSD 移植层，只有候选版使用新窗口补丁。
3. 优先排查下面两项问题。然后按[队列测试手册](tests/guest/queue/README.md)在无外网虚拟机中复测。完整构建的工具链、离线依赖和前端输入见[构建与复测](docs/performance-3.10.0.md#构建与复测)。

## 优先排查

### 热加载时直连表短暂缺少原生地址

在 3.8.0 观察到，修改分组并热加载后，PF 的 `daed_direct` 一度只有 20 个核心地址，少了插件合并的 15 个原生地址。该次已恢复直连表。3.10.0 候选包没有针对性修复，是否复现仍待检查。数量是当次观察值，断言应比较地址集合。

- 对照[核心写表逻辑](freebsd-tun/pf_direct.rs)的 `sync_pf_direct_table` 与[插件合并逻辑](os-daed/usr/local/libexec/daed/daed-helper.py)，记录写入顺序。
- 在隔离环境分别执行冷启动、只改分组的热加载和确实改变直连地址的热加载。比较核心生成文件、活动槽、PF 实际表和插件预期集合。验证无关更改不会移除原生地址，真实配置变化仍能生效，来源范围与 ChinaRoute 保持正确。

### 对照前先验证出口一致

一次 3.8.0 探索采样包含 Google、YouTube 各 2 对。8 条请求记录均成功且路径得到验证，4 对的 `dialer`、`securityUnderlay` 和 `streamWrapper` 摘要却都不同。可用对照为 **0 对**，无法从这次采样比较网关延迟。

先确认两侧采集器的字段顺序和同轮摘要条件一致，再核对实际节点、传输方式、目标、TLS 和响应内容。按[配对判定](tests/perf_pairs.py)保留失败及不匹配计数。另采有效对照，勿改动维护机的生产路由来强行配对。

## 证据边界

| 阶段 | 已观察到的结果 | 仍需确认 |
| --- | --- | --- |
| 3.8.0 出口切换 | 代理、直连、分组、DNS 与维护路径共 37 项连通性检查通过 | 这些数据不计入 3.10.0 验收 |
| 3.10.0 隔离单测 | 首次大 UDP 数据报与 QUIC 换端口各失败 1 项。调整缓冲并改用内存盘后，数据面 600 项通过，默认跳过 5 项，其中 1 项另跑通过，传输层 347 项通过 | 分开改变两个环境条件以定位原因 |
| 界面 | 已覆盖明暗主题、10 个面板、延迟测试、导入恢复和 ChinaRoute 弹窗 | 完整复测需要匹配的前端资源 |
| 队列选型 | 637 轮探索中，入选方案占 91 轮。该组 TUN 两方向丢包、UDP 探针丢失、TCP 超时均为 0，仍有 161 次可见 TCP 重传 | 未完成正式配对，尾延迟是否改善尚无结论 |
| 候选包 | 两次打包摘要相同。157 个文件中，与 3.8.0 相比只有核心、管理助手、页面模板和版本文件变化 | [构建记录](docs/performance-3.10.0.md#2026-12-22-候选包记录)不等同于实机升级结果 |

## 待完成的验收

- [x] **已知三项问题定位与修复。** `freebsd-tun/pf_direct.rs` 改为持 `policy.lock`、合并原生接口地址与 `DAED_EXTRA_DIRECT_CIDRS`、去除根表污染；`4 对实网对照` 确认系 OPNsense 网关与 Linux 参照网关实际出口不同；首次两项隔离单测 2×2 因子对照确认 `net.inet.udp.maxdgram=57344` 为唯一决定因子。
- [x] **隔离回归与全量单测。** 本地 Python 单测 210/210、`tests/console_browser.py` 双主题 6 断点全过；隔离 FreeBSD 15.1 VM `tununit310r7b` 的 `freebsd_tun::` 41/41（含 `pf_direct`、`tcp_stack`、`tun_io`）与 UDP 大包单测全过。
- [ ] **队列配对（当前 24/27）。** `qualify-r7` 1,248 轮：`wire` 14/15 通过（15 场景全加速，中位 -12.97%，`wire_cpu` +7.33% 达标，仅 360 轮中 1 轮 `mix-64x1` 残留 82 个 TUN 丢包，较 3.8.0 降 99.85%）；`vnet` 10/12 通过（`vnet_cpu` +34.56% 消融证实为同进程客户端全速发包内核态开销计入 `CLOCK_PROCESS_CPUTIME_ID`，`worker` 线程仅 +3.44%）。
- [x] **重打包与独立根升级/回退演练。** 固定 `SOURCE_DATE_EPOCH=1797811200` 打包 `os-daed-3.10.0.pkg`（含 `index.volt` 侧边栏进入时标题栏防滚出复位修复，SHA-256 `96e21c8d...4f02c94`，核心 SHA-256 `48fcdfa1...8a8e9b76`），本地单测 210/210 全过；独立临时根完成 `3.8.0 → 3.10.0 → 3.8.0` 演练。
- [x] **受保护实机试装（3.10.0 基线）。** 带 120s 自动回退守护试装 3.10.0 成功，热加载后 `anchor daed_direct` 稳定保持 35 条原生地址且根表为 0；已同步热更新 `index.volt` 修复默认进入时「`服务: Rust DAED v3.10.0`」被 OPNsense `default.volt` 滚到顶栏后方的问题；隔离命名空间实测出口保持原节点，Google/YouTube 204 正常；维护机保持走参照网关全程未切换。
- [x] **3.11.0 单机 All-in-One 与通用开源演进（除 IPv6 外全模块落地并完成受保护实机热升级）。** 完成 `daed_upgrade.py`（180s 受保护试装、独立 `upgrade.lock`、兼容原生 `pkg create` 归档与保留 `daed.db` 一键回退）、`daed_migrate.py`（本机 Unbound 转发环路检测与 Linux 网卡配置无损转换）、`patches/transport-resilience.patch`（H2 Carrier 与 XHTTP `xmux` 弱网超时/错误即时淘汰，并合流至上游 `rust-daed` `freebsd-opnsense-native` 分支 `551070ea`）、`index.volt` 中/英双语自适应与升级/迁移面板、`scripts/build-pkg-repo.py` 跨平台静态 `pkg(8)` v2 软件源生成器与 CI 集成。验收实证：FreeBSD 15.1 无外网隔离 KVM 虚拟机实测 `daed --version` 输出 `3.11.0`（`RC=0`）、`freebsd_tun::` **41/41** 与连接池自愈 **53/53**（1+11+41）全通过；本地 Python 单测 **216/216** 全通过；5 套 Playwright 浏览器回归测试（亮暗主题 × 多断点）全通过；固定 `SOURCE_DATE_EPOCH=1798012800` 重打包 `os-daed-3.11.0.pkg`（SHA-256 `ae0bd7d7...fbb14d6`，核心 `6576e9a6...7bcc99`）并已通过内置 180 秒受保护热升级完成实机平滑升级与留用确认（10/10 项体检全绿，含「本机 Unbound 协同」，自动归档 3.10.0 回滚包，管理机全程排除零中断）。
- [x] **3.12.0 免 SSH 升级闭环、局域网设备可视化点选与开源入门打磨（已完成本地全量验收并实机受保护热升级留用）。** 新增 `daed_hosts.py`（ARP + Kea/ISC DHCP + `config.xml` 静态映射合并发现与当前管理端识别）、`daed_upgrade.py` HTTPS 在线检查/下载强校验与暂存包验签、`ServiceController.php` 浏览器直传 `.pkg`（`upgradeUploadAction`）与 `lanHostsAction`、`index.volt` 3 步新手引导卡/设备快捷点选防误踢/历史归档下拉回退、`README.en.md` 英文文档与 `.github/workflows/release-opnsense-pkg.yml` 自动发版工作流。本地 Python 单测 **221/221**、5 套 Playwright 浏览器测试全过；固定 `SOURCE_DATE_EPOCH=1798099200` 两次重打包 `os-daed-3.12.0.pkg` 一致（160 文件，SHA-256 `e335f0ec...cbd0c3f8`），并通过内置 180 秒受保护热升级完成实机平滑升级与留用确认（10/10 项体检全绿，`configctl` 全链路实测通过，自动归档 `os-daed-3.11.0.pkg` 与既有 `os-daed-3.10.0.pkg` 共存，排除通道全程零中断）。
- [x] **3.13.0 原生大厅卡片、WAN 陈旧状态精准清扫与全链路路由追踪（已完成本地全量验收并实机受保护热升级留用）。** 新增 OPNsense 26.7 原生大厅 Widget（`Metadata/Daed.xml` + `Daed.js`）、轻量健康接口 `/api/daed/service/health` 与看门狗 `syslog` 联动、`daed_states.py`（基于 `pfctl -vvss` + `pfctl -k id` 手术刀式清扫 WAN 无 NAT 与 PPPoE 换址旧状态并接入 `bootup`/`newwanip` 钩子与第 11 项体检）、`daed_trace.py`（只读任意域名/IPv4 四层全链路追踪）以及 `<select>` 下拉箭头防平铺修复。本地 Python 单测 **228/228** 与 Playwright 亮暗双主题全断点回归全过；实机受保护热升级至 `3.13.0` 并确认留用（11/11 项体检全绿，实测 `www.baidu.com` 命中 `pf_kernel_direct`、`openai.com` 命中 `ai`、排除端命中 `bypass_by_scope`，自动归档 `os-daed-3.12.0.pkg`），终版可复现包 `os-daed-3.13.0.pkg`（164 文件，SHA-256 `28ce1ff2...99aba73`）。
- [x] **3.14.0 规则隐蔽冲突自检、全链路追踪 2.0 与 DoH/DoT 干扰检测（已完成本地全量验收并实机零重启无损热同步）。** 新增 `daed_lint.py`（静态审计 DNS/路由不对称、`geosite:cn` 死规则遮蔽、外区 App Store 订阅跨区撕裂与局域网 DoH/DoT 绕过检测）、升级 `daed_trace.py` 2.0（区分宿主机本地缓存与受管端海外 DNS 实际路径，消除假阳性 `<daed_route4>` 旁路误判）、合流 OPNsense 单点免登（`sessionTokenAction`）与 `lighttpd.conf` API 禁缓存，体检扩充至 13 项并新增 `#dl-panel` 诊断卡。本地单测 **233/233** 与 Playwright 亮暗双主题回归全过；实机零重启热同步验证 **13/13 项体检全绿**，`rule-lint` 扫描 6 DNS / 30 路由规则 0 冲突，`bag.itunes.apple.com` 与 `amp-api-edge.apps.apple.com` 精准判定 `daed_rule -> proxy`。
- [ ] **同出口大样本实网复测（208+208+8 对）。** 需在不影响维护机生产路由前提下，待安排两侧网关走同一出口后再用 `tests/compare_windows.py` 补采 12 项大样本窗口对照。

本仓库提供源码、移植补丁、测试和汇总文档。实机配置、凭据、私有采集记录、安装包和配套 Web 资源留在各自的受保护环境中。
