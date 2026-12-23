# os-daed — 原生 OPNsense (FreeBSD 15.1) Rust DAED 插件

**简体中文** | [English](README.en.md)

本插件把 Rust DAED 接入 OPNsense，透明接管由 PF 和 FreeBSD TUN 共同完成，既可作为**单机 OPNsense All-in-One 主路由透明网关**（平滑替代旁路 Linux `daed` 虚拟机），也可作为通用独立插件通过静态 `pkg` 软件源分发维护。下文以插件 **3.14.0**、OPNsense 26.7、FreeBSD 15.1 amd64 为验收环境。插件、Rust 核心与内嵌面板各自有版本号。OPNsense 页标题右侧的版本标识显示已安装核心的产品版本，例如 `v3.14.0`。它复用状态接口，升级或回退后随下一次刷新更新。读不到版本时隐藏，内嵌面板的版本单独计算。

> **3.14.0** 在 3.13.0 基础上新增 **规则隐蔽冲突静态自检（DNS/路由不对称、`geosite:cn` 死规则遮蔽、外区 App Store 订阅跨区撕裂）**、**全链路追踪器 2.0（区分宿主机缓存与海外上游解析，消除假阳性 PF 旁路误判）**、**局域网终端私连 DoH/DoT 绕过检测（13 项体检）**，并合流 OPNsense 单点免登与 API 禁缓存。详见 [3.14.0 交付与验收报告](docs/release-3.14.0.md)、[3.13.0 原生大厅卡片与路由追踪报告](docs/release-3.13.0.md) 与 [现场状态与验收清单](STATUS.md)。

- [3.14.0 规则隐蔽冲突自检、全链路追踪 2.0 与 DoH/DoT 干扰检测](docs/release-3.14.0.md)
- [3.13.0 原生大厅卡片、WAN 陈旧状态精准清扫与全链路路由追踪](docs/release-3.13.0.md)
- [3.12.0 免 SSH 升级闭环、局域网设备可视化点选与开源交付验收](docs/release-3.12.0.md)
- [3.11.0 单机 All-in-One 迁移、受保护热升级、连接池自愈与静态 pkg 源指南](docs/all-in-one-and-upgrade-3.11.0.md)
- [3.10.0 多核回包、窗口控制、时延分段和复测方法](docs/performance-3.10.0.md)
- [3.9.0 的多路上传、共享连接和尾包试验](docs/performance-3.9.0.md)
- [PF + TUN、cBPF 与 Netgraph 高负载实测](docs/datapath-bench-3.9.0.md)
- [3.8.0 的 TUN 调度、Linux 同条件对照和偶发高延迟排查](docs/performance-3.8.0.md)
- [3.7.0 的双出口域名自动发现、独立测速和回退](docs/egress-3.7.0.md)
- [3.6.0 的按访问速度选路、旧 DNS 缓存与共享地址验收](docs/egress-3.6.0.md)
- [3.5.0 的 GeoSite、GeoIP、DNS 与 PF 跨层核验](docs/crosslayer-3.5.0.md)
- [3.4.0 的 ChinaRoute 全地址核验、路由冲突检查与验收](docs/audit-3.4.0.md)
- [用 Rattle 的 AnTT 离线复验地址与规则](verification/antt/README.md)
- [FreeBSD TUN、Linux TCX 与 Netkit 的工作方式](docs/datapath.md)
- [3.3.1 的多出口 DNS 恢复与 3.3.1_1 的跨页测速](docs/dns-3.3.1.md)
- [3.3.0 的 ChinaRoute 联动、3.3.0_1 的延迟测试反馈和上线验收](docs/chinaroute-3.3.0.md)
- [3.2.0_6 连续导入 .dae 和恢复 JSON 的修复与验收](docs/import-3.2.0_6.md)
- [3.2.0_5 全宽布局、接口显示与交互验收](docs/workspace-3.2.0_5.md)
- [3.2.0_4 界面、性能实测与回退](docs/performance-3.2.0.md)
- [3.1.2 接管范围验收和恢复步骤](docs/validation-3.1.2.md)

## 升级前保留独立管理通道

先将管理设备加入来源排除，保留原来的策略网关或本地控制台。用活动网卡、DHCP 租约和新连接验证管理路径。其他受管设备负责测试内置 DAED。两条路径可能共用主路由或基础 DNS，仍须准备本机恢复入口。

升级前保存配置、数据库和匹配的旧包。先在独立环境验证回退，避免为测试清空全局连接或重载整个防火墙。实机脚本的管理目标放在[本机测试配置](docs/live-checks.md)中，仓库不带默认主机。

## 接管范围

打开「服务 → Rust DAED → 通用设置」，按以下步骤调整。

1. 选择「仅观察」「指定设备」或「全部 LAN」。仅观察保留运行中的核心，不把 LAN 客户端导入 TUN。指定设备必须填写有效的 IP 或网段。全部 LAN 根据所选接口的实际网段计算，自动剔除 IPv4 网关、网络地址及广播地址。
2. 在排除名单填写要保留原策略的来源。使用 DHCP 的客户端应先确认网卡对应的租约和地址保留。排除优先，未命中的流量交回 OPNsense 后续规则，原有策略网关可继续生效。
3. 核对 IPv4 覆盖地址数、近期 ARP 记录和预计新增或退出数。ARP 数量只供估算。先保存有改动的通用设置，再单独试运行接管范围。
4. 点击「预检并试运行」，验证受管设备和排除设备的**新连接**。60 秒内确认才保存，取消或超时由路由器本机恢复。调整范围无需重启核心。服务、接口、MTU 等通用设置另行保存和应用。

从 3.1.1 升级时，旧配置暂用 `legacy` 读取。旧值 `none` 表示仅观察，明确的旧空值表示原先的全网模式。新模式用独立字段表达意图。IPv6 代理关闭时，新模式沿用系统 IPv6 策略。带公网 IPv6 的网络应另测 IPv6 路径。旧版全网模式已有的 IPv6 回落规则在迁移前保留。

## 核心特性

1. **Rust 核心与 FreeBSD 数据路径**
   - 直接运行于 OPNsense（FreeBSD 15.1 / OPNsense 26.7+）宿主机，无旁路由虚拟机、无单臂回流。
   - 完整复用 VLESS / XHTTP / Reality / Vision / AnyTLS / Trojan / Hysteria2 / TUIC / Shadowsocks / VMess、BoringSSL 抗量子握手、Sticky-IP 与路由/DNS 分流引擎。
   - 自动导出 FreeBSD 系统 CA 根证书（`SSL_CERT_FILE=/usr/local/share/certs/ca-root-nss.crt`），标准 TLS 节点与 Reality 节点均可即开即用。
   - TUN 主循环用 kqueue 等待网卡、回包及本机 TCP 事件，发生故障时回退到 poll。TCP 四元组分入 64 个 smoltcp 套接字集合，每方向保留 256 KiB 环形缓冲区。根据近期活跃传输分配接收窗口。连续回包时可启用一个独立线程，按顺序处理有界批次。
   - 「体检与网卡」显示 TUN 的 IP 流量、线程 CPU、每轮处理耗时、TCP 活跃数、UDP 队列、重试和错误。等待事件的时间不计入处理耗时，采样过期或线程退出时停止展示旧值。
2. **网卡识别与故障恢复**
   - 在「内核旁路」选用「ChinaRoute · 统一国内 IPv4」后，防火墙 `<daed_route4>` 和 DAED 的 `geoip:cn` IPv4 规则共用经过检查的 ChinaRoute 快照，基础旁路、私网、Telegram、IPv6 和域名规则各自保留。自动同步只读防火墙别名，界面提供预览、核对和恢复上一版。现有其他安装可保留原模式。
   - 命中旁路表的普通连接继续匹配系统规则。开启 DNS 接管时，受管来源的 TCP/UDP 53 优先进入 TUN。实际吞吐取决于硬件、规则和负载。
   - 3.7.0 从 GeoSite 与受管 DNS 发现直连和代理分组混用的域名，逐个比较 HTTPS 首字节时间和成功率。仅对符合当前策略的 IPv4 443 新连接生效。进入「体检与网卡 → ChinaRoute 联动 → 核验地址与规则 → 按访问速度选路」可查当前选择和原因。自动选路默认关闭。受管来源与排除名单沿用原设置。
   - 3.5.0 在同一核验页增加「跨层核验」。点击站点可看 DNS、ChinaRoute、PF 和 TCP／UDP 443 的处理顺序。终端样本来自两台受管设备，规则推演可在没有样本时使用。普通核验只读，不查询外部站点。
   - 3.4.0 在联动写入前用独立算法核验全 IPv4 地址范围。打开「体检与网卡 → ChinaRoute 联动 → 核验地址与规则」即可只读核对来源、运行快照、核心版本、PF 和已选路由。路由提示不会自动修改规则。
   - 3.3.1 在使用直连 UDP DNS 时按需复核出口。若 PPPoE 上线或换址改变源地址，同一分片后续的查询会换用新连接。「体检与网卡」分别核对路由器上游和 DAED 正在使用的 IPv4 UDP 53 连接。没有可核对的连接时显示「空闲」。
   - **网卡识别库与接口检查**（支持递归穿透 **VLAN / LAGG / Bridge** 定位底层物理口做 LRO/TOE 护航）：
     - **Intel 全系**：800 系列 **E810 / E822 / E823**（`ice` / `iavf`）、700 系列 **X710 / XL710 / XXV710 / X722**（`ixl` / `ixlv`）、500 系列 **82599 / X520 / X540 / X550 / X552 / X553**（`ix` / `ixv`）、2.5G **I225 / I226**（`igc`）、1G **I210 / I211 / I350 / I219 / 82574**（`igb` / `em`）
     - **NVIDIA / Mellanox ConnectX 全系**：**ConnectX-3 / 3 Pro**（`mlxen`）、**ConnectX-4 / 4 Lx / 5 / 5 Ex / 6 / 6 Dx / 6 Lx / 7** 含 PF 与 SR-IOV VF（`mce` / `mlx5en`）
     - **企业与官方商用硬件**：AMD EPYC Embedded / OPNsense DEC 标配 10GbE（`axp`）、Broadcom NetXtreme-E/II（`bnxt` / `bxe` / `bce` / `bge`）、Chelsio T3–T7（`cxl` / `cxlv` / `cc` / `ccv` / `cxgbe`）、Cisco UCS VIC（`enic`）、QLogic FastLinQ（`qlnxe` / `qlxgb*`）、Emulex（`oce`）、Solarflare（`sfxge`）、Marvell Aquantia AQC107/113（`aq`）
     - **软路由与云端虚拟化**：Realtek RTL8111/8125/8126/8127（`re` / `rge`）、USB 2.5G/5G MIFI（`ure` / `axge` / `muge` / `cdce` / `urndis`）、Proxmox/KVM `vtnet`、VMware `vmx`、Hyper-V `hn`、AWS `ena`、GCP `gve`、Azure `mana`
   - **看门狗与回读**。退出或连续两次控制通道探测失败时，尝试清除插件自己的 PF 锚点，核对清理结果并按退避策略重启。约每 10 个周期检测空锚点，每 60 个周期核对规则、来源表和直连表。故障期间的可达性取决于原有网关策略，既有会话可能中断。
   - **OPNsense 生命周期钩子（`daed.inc`）**：挂接 `bootup`、`local`、`newwanip` 事件自动同步 PF 锚点；配备 `newsyslog` 日志轮转（5 MB 自动压缩保留 5 份）与 `sqlite3.backup()` 在线数据库热备（保留最近 5 份快照）。
3. **服务 → Rust DAED**
   - 横向标签依次是「总览、日志、配置、DNS、路由、群组、节点、订阅、通用设置、体检与网卡」。下一行显示状态、常驻内存和所用旁路表的条目数。统一模式显示 IPv4 旁路前缀数。右侧依次是启动、停止、重载和独立打开。点击状态可直达体检。
   - 前八项沿用 DAED 3.2.0 应用和页面路由。内嵌时铺满 OPNsense 工作区，只保留上方的「总览」标签。查看路由与工具栏同排，宽度不足时自动换行。快捷入口和浏览器前进后退会同步顶部选中项。弹窗、表单、主题和保存均由原应用管理，切换到通用设置或体检会保留编辑现场。独立打开会进入当前业务页面，并保留原版侧栏或移动底栏。
   - 「通用设置」管理接口、接管范围、排除、预览、限时试运行及 **Linux `daed` 配置接口一键平滑迁移**。「体检与网卡」提供实时采样、队列明细、**180 秒受保护热升级与历史版本一键回退**、网卡及 **9 项检查**（含本机 Unbound DNS 转发环路协同检测）。外层界面支持**简体中文 / English 双语自动适配**。
   - 通过服务菜单进入，或收藏本站的独立入口 `/ui/daed?daed_standalone=1`。外层将接口设为本站的 `/daed-ui/api`，内层经同源 lighttpd 反代连接本机 DAED，默认后端只监听 `127.0.0.1:2023`。各端的账户和配置互相独立。
   - 升级前已打开的标签页，请先保存未提交的编辑，再普通刷新一次。导入 `.dae` 后可在同一页直接恢复 JSON。只需恢复备份时，直接选择「导入备份文件」即可。
   - 「总览 → 节点与订阅 → 延迟测试」和订阅页共用一个测速任务。测速时可取消，结束后显示完成时间、可用数、未连通数，并刷新排行。失败或没有可测节点时会提示原因。
   - FreeBSD 继续使用 PF 和 TUN。Linux 专有的 TCX、Netkit、eBPF 设置以实际核心能力为准。产品版本、节点状态和日志均取自本机。

## 安装与卸载（推荐标准 FreeBSD `.pkg`）

### 常规安装

以下 3.10.0 安装示例用于隔离验证。在线环境请先阅读[受控升级和回退要求](docs/performance-3.10.0.md#升级与回退)，不要直接在在线网关运行刷新 WebGUI 和全局 PF 的常规安装脚本。

```sh
# 方式一：在线网关推荐使用内置 180 秒受保护热升级（免 WebGUI/全局 PF 重载，超时未确认自动回滚）
# 可直接在「服务 → Rust DAED → 体检与网卡 → 受保护升级与版本回退」填入 /tmp/os-daed-3.11.0.pkg 试装

# 方式二：隔离环境首次安装（自动注册菜单、ACL、模板、WebGUI 与 PF 锚点）
pkg add -f os-daed-3.11.0.pkg

# 查看已安装信息
pkg info os-daed

# 干净卸载（自动停服清 PF，保留用户配置 /usr/local/etc/daed/daed.db）
pkg delete -y os-daed
```

### 从插件目录打包和回归检查

```sh
# 1. 运行 Python 回归单元测试（PF 规则、热备、pkg 校验和与脱敏检查）
python3 -m unittest discover -s tests -p "test_*.py" -v

# 2. 使用匹配的静态目录生成可复验的前端包。已有匹配的 daed-web.tar.gz 可跳过。
python3 scripts/build-opnsense-pkg.py --bundle-web /path/to/web
# 3. 可选。需安装 Python Playwright 和 Chromium。Windows 可加 --channel msedge。
python3 tests/console_browser.py
python3 tests/console_import.py
python3 tests/console_chinaroute.py
python3 tests/console_latency.py
python3 tests/console_features.py
# 4. 将另行编译、验证的 daed-freebsd-amd64 放在项目目录后打包，并生成静态 pkg(8) 软件源。
python3 scripts/build-opnsense-pkg.py
python3 scripts/build-pkg-repo.py os-daed-3.11.0.pkg --out dist/pkg-repo
```

设置 `SOURCE_DATE_EPOCH` 可固定包内时间戳。默认版本来源为插件的 `opnsense/version/daed`。常规安装脚本会刷新 WebGUI 和防火墙。

源码仓库包含移植补丁、插件和测试。完整打包需要另行准备匹配的核心和 Web 资源，参见[构建输入](docs/performance-3.10.0.md#构建与复测)。没有这两项时，可用下列命令单独检查插件清单，生成的包仅供测试。

```sh
python3 scripts/build-opnsense-pkg.py --skip-binary --skip-web --out os-daed-dryrun.pkg
```

## 目录结构

- `os-daed/`：OPNsense 原生 MVC 插件（菜单、ACL、模板、PF 钩子、rc.d、看门狗、newsyslog、lighttpd 反代与遥测助手）
- `freebsd-tun/`：FreeBSD TUN + kqueue / poll 与 `smoltcp` + ARP MAC + PF `<daed_direct>` Rust 源码与单元测试
- `patches/freebsd-port.patch` 包含 FreeBSD 移植；`patches/transport-resilience.patch` 提供跨国弱网下 HTTP/2 与 XHTTP `xmux` 出站连接池坏连接即时摘除与自愈。另需通过 `scripts/prepare-smoltcp.py` 准备独立的窗口补丁。
- `tests/guest/queue/` 提供 FreeBSD 内核和 Linux 客户端两套隔离负载、逐字节校验及配对比较。
- `scripts/build-opnsense-pkg.py` 与 `scripts/build-pkg-repo.py`：跨平台标准 FreeBSD `.pkg` 打包工具与静态 `pkg(8)` v2 软件源生成器
- `scripts/install-opnsense.sh`：兼容式 tar 解压安装脚本
- `patches/web-import-refresh.js` 在打包时修正连续导入后的刷新顺序。上游原始包和旧标签页需要的脚本保持完整。
- `patches/web-latency-feedback.js` 显示测速进度、可用数、未连通数和完成时间。总览与订阅页共用任务，只有自定义节点时也可跨页取消。升级前已打开的页面请先保存编辑，再刷新一次。
- `tests/console_browser.py`、`tests/console_import.py`、`tests/console_chinaroute.py`、`tests/console_latency.py`、`tests/console_features.py`、`tests/test_console.py` 和 `tests/test_upgrade_and_migrate.py` 覆盖布局、双语自适应、受保护升级/回退、Linux 配置迁移、Unbound 协同检测、弹窗、导入顺序、联动、测速和包内文件一致性。
- `tests/freebsd_perf.rs` 使用本机数据报和 TCP 回环复验收发、半关闭、异常重置通知及其余连接的数据完整性
- `tests/test_discovery.py` 覆盖动态域名发现、分批复测、受保护规则、共享地址和单独过期。FreeBSD 隔离联调与实测限制见[第四阶段验收](docs/egress-3.7.0.md)。
- `tests/test_egress.py` 覆盖两路评分、连续复测、回退、缓存地址和来源范围。`scripts/check-egress-live.py --live` 在两台指定的受管设备上验证 MiniMax 新旧地址的实际 HTTPS 出口，运行前请阅读[测试范围和条件](docs/egress-3.6.0.md)。
- `tests/test_route_audit.py` 和 `tests/test_antt_certificates.py` 覆盖地址集、规则优先级和证明输入完整性。`scripts/audit-chinaroute-live.py` 可在维护时抽查每段首尾，对照运行核心。
- `tests/test_verified_policy.py` 覆盖范围编译、错误回读、预检失败、回退、DNS 探测及出口源地址核对。Rust 回环回归测试随 FreeBSD 补丁一起应用，参见[复验步骤](docs/dns-3.3.1.md#复验步骤)。
- `tests/test_daed_helper.py`：PF 规则、在线热备与 `.pkg` 完整性回归测试套
- `.github/workflows/build-opnsense-pkg.yml`：CI 自动 lint、单测与 `.pkg` 干跑流水线
