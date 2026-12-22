# 3.11.0 单机 All-in-One 演进、受保护热升级与开源软件源指南

`os-daed 3.11.0` 面向两大核心场景完成架构升级：**单机 OPNsense 主路由无缝替代旁路 Linux `daed` 虚拟机（All-in-One）**，以及**面向通用开源用户的多语言、静态软件源与零失联在线热升级体验**。本版本继续保持纯 IPv4 透明接管与 PF 内核旁路边界，不改动宿主机原有 IPv6 策略。

---

## 一、内置 180 秒受保护热升级与一键回退（`safe-upgrade`）

在承载全网出口的单机 OPNsense 网关上，直接运行常规 `pkg add -f` 会触发全局 `webgui restart` 与 `filter reload`，一旦新包异常可能导致管理端失联。`3.11.0` 内置了独立的受保护升级引擎（`daed_upgrade.py`）：

1. **离线包严格预检**：校验 FreeBSD `.pkg` 归档中的 `+COMPACT_MANIFEST` / `+MANIFEST`，拒绝符号链接、路径穿越及任何敏感状态文件（`daed.db`、`secrets.json`），并逐文件核对 SHA-256 摘要。
2. **双保险现场归档**：试装前自动执行 `sqlite3.backup()` 在线数据库快照，并调用 `pkg create` 将当前正在运行的 `os-daed` 完整打包归档至 `/usr/local/etc/daed/backups/packages/`（保留最近 5 份历史安装包）。
3. **免全局震荡试装 + 独立超时守护**：
   - 先拉起脱离当前会话的 `daemon -f` 超时回滚守护进程（默认 180 秒）；
   - 使用 `pkg add -I -f` 仅替换插件与核心二进制、清理 Volt 模板缓存并单独重启 `daed`，不重启 OPNsense WebGUI、不清空系统全局 PF 状态表；
   - 轮询验证新核心控制通道 `productReady` 与 `daed` PF 锚点回读通过后进入待确认窗口；若启动或回读失败，当场自动回滚至原归档包。
4. **WebUI 与 CLI 双入口**：
   - **WebUI**：进入「服务 → Rust DAED → 体检与网卡 → 受保护升级与版本回退」，填入路由器本机暂存 `.pkg` 路径即可一键发起 180 秒受保护试装、确认留用，或随时一键无损回退至上一归档版本（完整保留当前 `daed.db` 节点、订阅与分流规则）。
   - **命令行**：
     ```sh
     # 发起 180 秒受保护试装（失败或超时未确认自动回滚）
     /usr/local/libexec/daed/daed-helper.py upgrade-trial <base64url_json>

     # 验证连通正常后确认留用
     /usr/local/libexec/daed/daed-helper.py upgrade-confirm <ticket_id>

     # 试装撤回，或日常一键回退到上一归档版本（保留当前 daed.db）
     /usr/local/libexec/daed/daed-helper.py upgrade-revert
     ```

---

## 二、Linux `daed` 平滑迁入与本机 Unbound DNS 协同检测

### 1. 从旁路 Linux `daed` 无损迁移至 OPNsense
从 Linux 旁路网关导出的 `.dae` 配置或 `.json` 备份通常带有 `eth0`、`ens18`、`br-lan`、`pppoe-wan` 等 Linux 接口名。迁入 OPNsense 只需四步：

1. 在内嵌控制台顶部点击「导入/导出」，直接导入原 Linux `daed` 的 `.json` 备份或 `.dae` 配置文件；
2. 切换到顶部「**通用设置**」标签页：插件会自动扫描 `daed.db`，一旦发现 Linux 网卡残留即自动弹出「**配置接口平滑迁移**」提示卡（也可随时点击底部「检测 Linux 配置迁移」按钮手动核验）；
3. 点击「**一键适配 OPNsense 接口**」：后端自动快照备份 `daed.db`，仅将 `global` 段中的 Linux 接口名替换为当前 OPNsense 勾选的受管接口与 `wan_interface: auto`，**所有节点、订阅、策略组、DNS 与路由规则 100% 原样保留**；
4. 在「接管范围」卡片中先将管理机加入排除名单，点击「预检并试运行」（60 秒自动回退保护），验证新连接正常后点击「确认保留」，即可平滑接管原旁路网关流量。

### 2. 本机 Unbound DNS 双向死锁环路检测
单机 All-in-One 模式下，OPNsense 本机 `Unbound DNS` 常与 `Rust DAED` 并存。「体检与网卡」新增第 9 项体检 **「本机 Unbound 协同」**（`daed_migrate.py`）：
- 自动只读解析 `/conf/config.xml`（兼容 `unboundplus` 与 `unbound` 节点）及 `daed.db` 当前选中的 DNS 上游；
- 若检测到 **DAED DNS 上游指向本机 Unbound 端口，同时 Unbound 又开启了指向本机地址的 Query Forwarding**，立即标黄告警提示双向转发环路风险；正常解耦或停用时显示绿色通过。

---

## 三、跨国弱网出站连接池自愈与上游 `rust-daed` 原生合流

针对 FreeBSD 默认 TCP 栈在跨国高丢包、突发零窗口或黑洞链路下 HTTP/2 多路复用连接容易“半死驻留”的问题，`3.11.0` 在 `crates/dae-resident-transport`（`patches/transport-resilience.patch`）实现了纯标准 RFC 9113 语义的快速摘除自愈（零非标扩展帧）：

- **`H2CarrierLease` 超时与连接级响应异常即时淘汰**：当 `open_request` 发生流容量就绪超时、请求门控等待超时，或 `H2CarrierResponseFuture` 捕获底层 I/O 错误、`GOAWAY`、`REFUSED_STREAM` / `ENHANCE_YOUR_CALM` 时，立即异步触发 `invalidate()` 将坏物理实例移出活跃槽并唤醒后续请求重建健康连接。
- **XHTTP H2 `xmux` 对称物理连接退役**：对齐 H3 连接池生命周期，为 XHTTP HTTP/2 的 `download`、`stream-one`、`stream-up` 与 `packet-up` 补齐 `open_xhttp_h2_request` 就绪超时退役、响应头连接级错误退役以及 `replace_xhttp_h2_packet_up_client` 切换前强制 `retire_physical()`，彻底杜绝异常重连时重复选回同一条半死物理连接。
- **上游 `rust-daed` 原生合流**：全部 `freebsd-tun/*.rs` 数据平面源码、`portable-base.patch`、`freebsd-port.patch`、`transport-resilience.patch` 及 WebUI 修复补丁已带 SHA-256 锁定清单集成至上游 `rust-daed`（`freebsd-opnsense-native` 分支，`scripts/prepare-freebsd-sources.py` + `scripts/build-freebsd-release.sh`），编译指令集统一固定为通用的 `-C target-cpu=x86-64-v2`。

---

## 四、中/英双语自适应界面（i18n）

外层 OPNsense 管理界面（`index.volt`）现已支持**简体中文 / English 双语自动适配**：
- 当 OPNsense 系统语言为简体中文（默认）时，100% 保持原版中文界面与术语；
- 当检测到 OPNsense 处于英文或非中文环境（如 `<html lang="en-US">` 或英文顶栏导航）时，外层 10 个标签页、服务控制栏、接管范围、Linux 配置迁移、通用设置表单、转发性能、受保护升级面板及 9 项体检自动切换为原生英文界面，亦支持通过 `window.setDaedHostLang('en-US' | 'zh-CN')` 动态切换。

---

## 五、静态 FreeBSD `pkg(8)` v2 软件源生成与订阅

`scripts/build-pkg-repo.py` 使用纯 Python 标准库在 Windows / Linux / FreeBSD 上跨平台生成符合 FreeBSD `pkg(8)` v2 规范的静态软件源（无需在构建机安装 FreeBSD `pkg repo` 工具）：

```sh
# 从构建产出的一个或多个 .pkg 生成静态软件源目录
python3 scripts/build-pkg-repo.py dist/os-daed-3.11.0.pkg \
    --out dist/pkg-repo \
    --base-url https://example.invalid/opnsense-daed
```

产出目录 `dist/pkg-repo/` 包含：
- `freebsd-15-amd64/{meta.conf, meta.pkg, packagesite.pkg, data.pkg, All/os-daed-3.11.0.pkg}`（POSIX 环境自动附加 `FreeBSD:15:amd64` 符号链接）；
- `os-daed.conf`（供 OPNsense 直接放入 `/usr/local/etc/pkg/repos/os-daed.conf` 的软件源配置模板）；
- `SHA256SUMS` 全文件校验清单。

将 `dist/pkg-repo/` 托管至任意静态服务器（GitHub Pages / Releases、Cloudflare Pages / R2 或内网 Nginx）后，OPNsense 终端即可标准订阅与查询：

```sh
fetch -o /usr/local/etc/pkg/repos/os-daed.conf https://example.invalid/opnsense-daed/os-daed.conf
pkg update -r os-daed
pkg install -r os-daed os-daed
```
