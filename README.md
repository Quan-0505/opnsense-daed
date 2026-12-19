# os-daed — 原生 OPNsense (FreeBSD 15.1) Rust DAED 插件

基于 `Quan-0505/rust-daed`（`dae-core` + BoringSSL ML-KEM + Sticky-IP）深度移植的 OPNsense / FreeBSD 15.1 原生插件，采用 **PF 内核零拷贝直连旁路（`<daed_direct>`）+ FreeBSD `/dev/tun`（`daed0`）+ 零拷贝池化 `smoltcp` 协议栈 + Fail-Open 看门狗** 架构。

## 核心特性

1. **与 Linux 版 100% 同源的 Rust 核心（`28 MB` stripped Release）**
   - 直接运行于 OPNsense（FreeBSD 15.1 / OPNsense 26.7+）宿主机，无旁路由虚拟机、无单臂回流。
   - 完整复用 VLESS / XHTTP / Reality / Vision / AnyTLS / Trojan / Hysteria2 / TUIC / Shadowsocks / VMess、BoringSSL 抗量子握手、Sticky-IP 与路由/DNS 分流引擎。
   - 自动导出 FreeBSD 系统 CA 根证书（`SSL_CERT_FILE=/usr/local/share/certs/ca-root-nss.crt`），标准 TLS 节点与 Reality 节点均可即开即用。
   - 发包路径采用 `libc::writev` 2 段散射写 + `PacketPool` 预分配缓冲池 + `256 KiB` 窗口，显著降低单核 CPU 占用与堆分配开销。
2. **全家族主流高速网卡适配与高可用容灾（Fail-Open）**
   - 启动与重载时自动从 `geoip.dat` 导出私网 + 中国大陆 `CN` IPv4/IPv6 CIDR（约 `5,450+` 条前缀）写入 PF Radix 表 `<daed_direct>`，国内/内网直连流量 100% 走内核线速转发。
   - **40+ OPNsense / FreeBSD 15 官方网卡驱动与芯片级精准适配**（支持递归穿透 **VLAN / LAGG / Bridge** 定位底层物理口做 LRO/TOE 护航）：
     - **Intel 全系**：800 系列 **E810 / E822 / E823**（`ice` / `iavf`）、700 系列 **X710 / XL710 / XXV710 / X722**（`ixl` / `ixlv`）、500 系列 **82599 / X520 / X540 / X550 / X552 / X553**（`ix` / `ixv`）、2.5G **I225 / I226**（`igc`）、1G **I210 / I211 / I350 / I219 / 82574**（`igb` / `em`）
     - **NVIDIA / Mellanox ConnectX 全系**：**ConnectX-3 / 3 Pro**（`mlxen`）、**ConnectX-4 / 4 Lx / 5 / 5 Ex / 6 / 6 Dx / 6 Lx / 7** 含 PF 与 SR-IOV VF（`mce` / `mlx5en`）
     - **企业与官方商用硬件**：AMD EPYC Embedded / OPNsense DEC 标配 10GbE（`axp`）、Broadcom NetXtreme-E/II（`bnxt` / `bxe` / `bce` / `bge`）、Chelsio T3–T7（`cxl` / `cxlv` / `cc` / `ccv` / `cxgbe`）、Cisco UCS VIC（`enic`）、QLogic FastLinQ（`qlnxe` / `qlxgb*`）、Emulex（`oce`）、Solarflare（`sfxge`）、Marvell Aquantia AQC107/113（`aq`）
     - **软路由与云端虚拟化**：Realtek RTL8111/8125/8126/8127（`re` / `rge`）、USB 2.5G/5G MIFI（`ure` / `axge` / `muge` / `cdce` / `urndis`）、Proxmox/KVM `vtnet`、VMware `vmx`、Hyper-V `hn`、AWS `ena`、GCP `gve`、Azure `mana`
   - **Fail-Open 崩溃与假死熔断看门狗（`daed-watchdog.sh`）**：一旦 `daed` 进程意外崩溃（OOM / Panic / `SIGKILL`），1 秒内自动清空 `anchor "daed"` 并销毁 `daed0`（保全屋直连不断网）；每 10 秒对 `control.sock` 执行 Liveness 假死探针，连续 2 次超时即判定死锁并触发 Fail-Open 清 PF + 强杀自动拉起，同时每 10 秒校验 PF 一致性自动自愈。
   - **OPNsense 生命周期钩子（`daed.inc`）**：挂接 `bootup`、`local`、`newwanip` 事件自动同步 PF 锚点；配备 `newsyslog` 日志轮转（5 MB 自动压缩保留 5 份）与 `sqlite3.backup()` 在线数据库热备（保留最近 5 份快照）。
3. **OPNsense 原生 UI 融合（`服务 → Rust DAED`）**
   - 原生 `nav-tabs` 单级菜单，同源 `lighttpd` 反代（`/daed-ui/`，启用 `server.stream-response-body = 2` 零缓冲直通 SSE 实时推送与 WebSocket Upgrade）。
   - 事件驱动（`hashchange` + `MutationObserver`）自适应融入 DaedNext 控制台并跟随亮/暗主题，支持单 IP 灰度白名单、排除名单、纯观察模式与 7 项全链路体检（含 ConnectX-6 Dx 硬件卸载剖析）。
   - 默认监听收敛至 `127.0.0.1:2023`（安全最小暴露面），并支持按需切换 `0.0.0.0`。

## 安装与卸载（推荐标准 FreeBSD `.pkg`）

### 方式一：标准 `.pkg` 原子安装（推荐）

```sh
# 安装或升级（自动刷新菜单、ACL、模板、WebGUI 与 PF 锚点）
pkg add -f os-daed-3.1.1.pkg

# 查看已安装信息
pkg info os-daed

# 干净卸载（自动停服清 PF，保留用户配置 /usr/local/etc/daed/daed.db）
pkg delete -y os-daed
```

### 方式二：从源码构建 `.pkg` 并运行回归单测

```sh
# 1. 运行 Python 回归单元测试（PF 规则、热备、pkg 校验和与脱敏检查）
python3 -m unittest discover -s tests -p "test_*.py" -v

# 2. 构建标准 FreeBSD .pkg 安装包
python3 scripts/build-opnsense-pkg.py --version 3.1.1
```

## 目录结构

- `os-daed/`：OPNsense 原生 MVC 插件（菜单、ACL、模板、PF 钩子、rc.d、看门狗、newsyslog、lighttpd 反代与遥测助手）
- `freebsd-tun/`：FreeBSD TUN + 零拷贝 `smoltcp` + ARP MAC + PF `<daed_direct>` Rust 源码与单元测试
- `patches/freebsd-port.patch`：基于 `rust-daed` 上游基线的完整 FreeBSD 移植补丁集
- `scripts/build-opnsense-pkg.py`：跨平台标准 FreeBSD `.pkg` 打包工具
- `scripts/install-opnsense.sh`：兼容式 tar 解压安装脚本
- `tests/test_daed_helper.py`：PF 规则、在线热备与 `.pkg` 完整性回归测试套
- `.github/workflows/build-opnsense-pkg.yml`：CI 自动 lint、单测与 `.pkg` 干跑流水线
