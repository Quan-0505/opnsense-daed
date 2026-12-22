# 3.12.0 免 SSH 升级闭环、局域网设备可视化点选与开源交付验收

`os-daed 3.12.0` 在 `3.11.0` 单机 All-in-One 稳定运行基线上，聚焦三大实用方向完成迭代：**免 SSH 的受保护升级闭环（浏览器直传 `.pkg`、HTTPS 在线检查/下载与历史归档下拉回退）**、**局域网设备主机名可视化点选与当前管理端防误踢保护**，以及**3 步首次部署安全引导、完整英文文档与 GitHub Actions 自动发版流水线**。本版本继续保持纯 IPv4 透明接管与 PF 内核旁路边界，不改动宿主机原有 IPv6 策略。

---

## 一、3.11.0 实机受保护热升级复盘与运行基线

在推进 `3.12.0` 前，先在真实 OPNsense（FreeBSD 15.1）单机网关上完成了 `3.10.0 → 3.11.0` 的内置 180 秒受保护热升级，并现场捕获、修复了 3 项 FreeBSD 实机边界问题（已完整并入 `3.11.0` 归档与 `3.12.0`）：

1. **兼容原生 `pkg create` 的 `+MANIFEST` 对象字典格式**：FreeBSD 原生 `pkg create` 写入 `+MANIFEST` 的 `files[path]` 节点是字典结构 `{"sum": "1$<sha256>", "uname": "root", ...}`，而非纯字符串；`daed_upgrade.py` 已同时兼容字符串与字典对象两种合法格式。
2. **区分外部候选升级包与本机历史归档包的校验策略**：
   - 外部待安装的候选 `.pkg`（无论来自浏览器上传、HTTPS 下载还是本机暂存路径）一律强制执行 `inspect_pkg_archive(verify_checksums=True)`，逐文件比对 SHA-256，同时拒绝符号链接、路径穿越与任何 `daed.db` / `secrets.json` 敏感文件。
   - 本机自动生成的回滚归档包由 `pkg create` 从当前运行系统打包，若现网曾热修过个别模板文件，其 `local.sqlite` 旧摘要会与硬盘文件不同；因此在校验受信任归档目录中的历史包时关闭冗余 `sum` 比对（仍严格保留包名、无符号链接、无路径穿越与无敏感文件硬校验），确保任意场景均可一键回滚。
3. **独立 `upgrade.lock` 解耦 `policy.lock` 重入死锁**：`start_trial` 与 `revert_or_rollback` 期间调用 `/usr/local/etc/rc.d/daed onerestart` 时，rc 脚本内部会重新申请 `policy.lock` 执行 PF 清理与重建；原逻辑在持有 `policy.lock` 时调用重启会触发 `PF_CLEAR_ERROR: policy update busy`。改为独立互斥锁 `/var/run/daed/upgrade.lock` 后，实机热升级一次通过。

### 3.11.0 实机连续运行抽检基线（升级留用后 1 小时 42 分钟）

| 观测维度 | 实测值 | 结论 |
| :--- | :--- | :--- |
| 10 项体检状态 | **10 / 10 全绿 `pass`**（含「本机 Unbound 协同」，确认无双向转发环路） | 通过 |
| 常驻内存（RSS） / 主循环 CPU | `158.2 MiB` / `0.0%` | 稳定 |
| TUN 主循环事件轮次与耗时 | `148,697` 轮，P99 `≤ 100 µs`，max `1.62 ms`，`over_5ms = 0` | 通过 |
| 包统计与错误计数 | 收 `24,774` / 发 `34,251` 包，活跃累计 `747` 条 TCP，`idrop/odrop/ierrs/oerrs/bridge_errors/tun_failed/udp_dropped/slow_groups` **全部为 0** | 零丢包零错 |
| ChinaRoute 同步状态 | 已加载 `8,464` 条国内 IPv4 旁路前缀 | 正常 |
| 回滚归档与排除通道 | 自动归档 `os-daed-3.10.0.pkg`；排除列表中的管理主机全程零中断 | 通过 |

---

## 二、3.12.0 核心新增能力与架构契约

### 1. 免 SSH 受保护升级闭环与历史版本下拉回退

扩展 `daed_upgrade.py`、`daed-helper.py`、`actions_daed.conf`、`ServiceController.php` 与 `index.volt` 的 `#du-panel` 面板：

- **浏览器直传 `.pkg`（`upgradeUploadAction`）**：
  - 前端通过 `FormData` + OPNsense 原生 CSRF 令牌直传 `.pkg`，服务端强制校验文件名、大小区间（`512 B ~ 64 MiB`）与合法性后写入 `/tmp/os-daed-upload-*.pkg`，随即调用 `upgrade-inspect` 进行全量包结构与逐文件 SHA-256 验签，失败自动清理临时文件。
- **HTTPS 在线检查与强校验下载（`upgradeCheckAction` / `upgradeFetchAction`）**：
  - 同时支持 **GitHub Releases API**（自动识别 `os-daed-*.pkg` 与 `SHA256SUMS` 资产）和 `scripts/build-pkg-repo.py` 生成的 **静态 `pkg(8)` 软件源**（解析 `SHA256SUMS` 或 `packagesite.pkg`）。
  - 仅允许 `https://` 源，内建 SSRF 防护拦截 `localhost`、回环地址、链路本地与保留网段，限制响应体不超过 `64 MiB`；下载后强制核对 `SHA256SUMS` 摘要并执行 `inspect_pkg_archive(verify_checksums=True)`，双重校验通过才写入暂存路径供 180 秒受保护试装使用。
- **历史归档下拉指定回退（`#du-backup-select`）**：
  - 列出 `/usr/local/etc/daed/backups/packages/` 中按时间倒序排列的全部有效历史包，用户可自由指定目标归档版本执行一键无损回退（POST `target` 至 `upgradeRevert`，返回 `status: "rolled_back"`，完整保留当前 `daed.db`）。

### 2. 局域网设备可视化点选与当前管理端防误踢

新增 `os-daed/usr/local/libexec/daed/daed_hosts.py`，并通过 `lanHostsAction` 接入 `#ds-panel`（`#ds-hosts-wrap`）：

- **四源只读设备发现**：自动合并 FreeBSD `arp -an` 实时邻接表、Kea DHCPv4 租约（`/var/db/kea/kea-leases4.csv`）、ISC `dhcpd.leases` 以及 OPNsense `/conf/config.xml` 静态 DHCP 映射。
- **精准筛选与排序**：仅纳入当前受管 LAN 接口网段内的合法主机 IPv4，自动剔除网关地址、网络地址与广播地址；结合请求头 `$_SERVER['REMOTE_ADDR']` 标记当前浏览器所在管理终端（`is_self: true`），按「当前管理端置顶 → 在线状态 → 有主机名 → IP 升序」输出。
- **点选交互与防误踢警告**：
  - 支持按主机名、IP、MAC 或接口关键字即时过滤，点击芯片直接增删「指定设备」或「排除名单」；
  - 当检测到用户切换至 `全部 LAN` 或将当前管理端划入接管范围且排除名单中未包含本机 IP 时，自动高亮弹出防误踢警告条 `#ds-self-warn`，并提供「一键排除本机」（`#ds-exclude-self`）快捷按钮，配合 60 秒受保护接管试运行杜绝单机路由失联。

### 3. 首次部署 3 步安全引导、英文文档与自动化发版

- **可持久化关闭的 3 步首次部署安全引导（`#daed-onboard`）**：内嵌于 `#pane-general` 顶部，仅在默认 `observe`（仅观察）或待机态且未被用户关闭时展示，清晰引导完成「① 控制台导入节点/订阅 → ② 核对受管网卡与 Unbound 体检 → ③ 排除管理本机并 60 秒试运行接管」，支持中/英双语自适应与全宽布局。
- **完整英文文档与双语互链**：新增 `README.en.md`（覆盖特性亮点、3 种安装/升级方式、3 步首次部署、可复现打包/静态源生成与常见排障速查表），并与中文 `README.md` 顶部互链。
- **自动化发布工作流（`.github/workflows/release-opnsense-pkg.yml`）**：支持 `v*` 标签推送与 `workflow_dispatch` 手动触发，自动执行全量单元测试、构建可复现 `.pkg`、生成静态 FreeBSD `pkg(8)` v2 软件源与 `SHA256SUMS`，并归档至 GitHub Release。

---

## 三、全量验收证据（3.12.0）

| 验收项目 | 执行命令 / 覆盖范围 | 结果 |
| :--- | :--- | :--- |
| Python 单元测试 | `python3 -I -B -m unittest discover -s tests -p "test_*.py"`（新增 `tests/test_v312_features.py`，覆盖四源主机发现、本机标记、HTTPS SSRF 拦截、SHA-256 校验、包上传验签与英文文档检查） | **221 / 221 全部通过** |
| Playwright 浏览器回归 | `console_browser.py`、`console_features.py`、`console_chinaroute.py`、`console_import.py`、`console_latency.py`（亮/暗双主题 × `312px` 移动端至桌面端 6 断点 × 中/英双语，完整覆盖新手引导、设备点选防误踢、浏览器直传、在线检查/下载与下拉回退） | **5 / 5 套件全部通过** |
| 可复现构建与逐文件验签 | 固定 `SOURCE_DATE_EPOCH=1798099200` 连续两次构建 `os-daed-3.12.0.pkg`（160 个文件，12.25 MB），内含 `3.11.0` 验证通过的 FreeBSD 15.1 `x86-64-v2` 通用核心（SHA-256 `6576e9a6...7bcc99`） | 两次产物 SHA-256 完全一致：`e335f0ec7728fc687d13edbd151d234dd10038e7e83583c5afe43dcdcbd0c3f8`，通过 160 文件严苛验签 |
| 静态 `pkg(8)` 软件源验证 | `scripts/build-pkg-repo.py os-daed-3.12.0.pkg` 生成 `meta.pkg`、`packagesite.pkg`、`data.pkg`、`os-daed.conf` 与 `SHA256SUMS` | 结构与校验和全部一致 |
| 实机 180s 受保护热升级与全链路验收 | 通过内置 180 秒受保护升级从 `3.11.0` 平滑升级至 `3.12.0` 并确认留用；实测 `configctl daed diagnose`、`configctl daed lan-hosts`、`configctl daed upgrade-status`、`configctl daed upgrade-check` | **10 / 10 项体检全绿**（零丢包零错）；实时发现局域网 59 台设备并置顶标记当前管理端；GitHub Releases 在线检查正常；自动归档 `os-daed-3.11.0.pkg` 与既有 `os-daed-3.10.0.pkg` 共存；管理排除通道全程零中断 |
| 公开仓库脱敏核查 | 全量扫描变更与新增文件，排除私有网段、主机名、账号与凭据 | **0 泄露** |

---

## 四、后续计划（明确不含 IPv6）

1. **同出口大样本窗口对照**：在保持管理通道不受影响的前提下，待两侧对照网关具备相同出口条件后，按 `tests/compare_windows.py` 补齐 12 项大样本实网延迟对照。
2. **持续完善开源发行体验**：结合 GitHub Actions 自动发版工作流发布正式 `v3.12.0` Release 资产与静态 `pkg(8)` 软件源，便于通用用户一键订阅更新。
