# 3.10.0 的 PF + TUN 队列与多路上传

## 数据路径

PF 继续处理来源范围和已确认的直连地址。其余流量进 FreeBSD TUN。TUN 的读取、TCP 状态和桥接连接由同一个线程持有，避免多个线程同时更新序号、窗口或连接生命周期。现有的 64 个分片按就绪位图和轮转游标调度。分片数与线程数是两个概念。

- **多路上传**　[主循环](../freebsd-tun/tcp_stack.rs)只统计最近有足够字节进展的连接。每轮完成桥接后统一分配下一次接收窗口，后遍历的分片也能获得相同的额度。活跃计数按时间轮过期，按 5 个 5.6 ms 的时间片跟踪近期进展。空闲连接不持续分走额度。小请求保留 16 KiB 起始接收额度。
- **接收窗口**　[smoltcp 修改](../patches/smoltcp-0.12-window.patch)控制后续可公布的空间，保留原有接收缓存来接纳已在途的数据。SYN 单独按未缩放窗口处理，窗口缩放、序号回绕、零窗口和重新开放都有测试。内核队列长度只是估算输入，无法保证每个包都有空位。小包、UDP、突然新增的发送方和在途数据都可能令估算失准。
- **读包和公平性**　一般每轮最多读 128 个包。瞬时积压或持续上传时最多 640 个包，读满常规批量后按 1.05 ms 软上限检查。扩大批量后每 32 个包检查一次耗时和待写队列，每 16 个包检查 UDP 回包。时间限制是软上限，不能抢占正在进行的系统调用。桥接事件、TCP 定时器和清理任务保持独立。
- **多核回包**　[写入路径](../freebsd-tun/tun_io.rs)在持续回包时才启用一个[回写线程](../freebsd-tun/tx_worker.rs)。复用同一 TUN 的描述符，按顺序交接 13 个可复用批次，每批最多 16 个包，保留每个数据报的地址族头和边界。池满后停止追加，主循环继续服务其他事件。临时阻塞会限时重试。线程无法启动或写入持续失败会记录并退回同步写入。线程退出前核对已完成和未完成的包。
- **等待策略**　[就绪队列](../freebsd-tun/events.rs)保留 kqueue 上的桥接通知。持续上传可以直接等待 TUN 和 kqueue 两个描述符，避免在 TUN 已有积压时反复注册全部 TCP 连接。kqueue 故障时使用完整 poll。备用路径读取前检查同一份下行可用空间，避免可读套接字在没有容量时反复唤醒。
- **保留范围**　使用 3.8.0 的 XHTTP 传输行为。3.9.0 的共享连接优选和 HTTP/2 补帧只留在[独立实验补丁](../patches/experimental-xhttp-3.9.patch)。3.10.0 不加载 RACK，不更改系统队列参数、网卡绑定、全局 TCP 参数或现有的 DNS、ChinaRoute、自动选路策略。

## 如何判断延迟来自哪里

| 查看位置 | 记录内容 | 需要同时查看 |
| --- | --- | --- |
| PF 到 TUN | `netstat -I daed0 -bdn` 链路行的 `Drop` | 这个方向由内核交给用户态，和 `Idrop` 分开统计 |
| TUN 到 PF | `Idrop`、写入失败、重试和回写队列峰值 | 队列满时等待属于背压，只有明确失败或接口丢包才算损失 |
| 读包压力 | kqueue 通知的包数、读满批次、主动让出次数 | 直接读取和 poll 无深度信息，采样峰值可能低于实际峰值 |
| 主循环 | 取到事件后单轮处理时间和超过等待期限的时长 | 两者分开记录，正常空闲睡眠不进入处理直方图 |
| 回包线程 | 一批从提交到开始处理、从开始写入到结束的时间 | 含重试和调度时间，任一阶段超过 5 ms 计一次慢批次 |
| 用户体验 | 并发 TCP、UDP 探针，HTTPS 首次和复用请求的首字节时间 | 分开看受管路径与 Linux 参照，结合重传、上游和实际出口 |

上表的最大值可能出现在不同时间，不能相加得出请求时延。回包线程的 CPU 时间按批次抽样并在退出时结算。主循环 CPU 单列。基准中转发 CPU 同时计算主线程和回包线程，进程 CPU 自身已包含工作线程，避免重复相加。每次核心重启会重置其内部统计，内核和接口计数按实际生命周期取差值。

## 构建与复测

从 `rust-daed` 上游提交 `95f1174c29d35631929e9b028378438957889dd8` 的干净副本开始。按 [3.8.0 的准备步骤](performance-3.8.0.md#构建与复测)提供 FreeBSD 15.1 sysroot、Rust 目标（`x86-64-v2`）、C/C++ 交叉编译器、LLD 和锁定的离线依赖。下列命令在 Rust 工作区根目录执行。`PLUGIN` 指向本插件目录，`CRATE` 指向锁定的 smoltcp 0.12.0 压缩包，`STAGE` 是新的私有构建目录。编译过程只使用移植补丁和窗口补丁。

```sh
git apply --check "$PLUGIN/patches/freebsd-port.patch"
git apply "$PLUGIN/patches/freebsd-port.patch"
dst=crates/dae-resident-dataplane/src/freebsd_tun
mkdir -p "$dst"
cp "$PLUGIN"/freebsd-tun/*.rs "$dst/"
test "$(find "$dst" -type f -name '*.rs' | wc -l)" -eq 14
WIN=$(python3 -I -B "$PLUGIN/scripts/prepare-smoltcp.py" "$CRATE" "$STAGE/window")
export DAE_DAEMON_VERSION="daed rust-native product 3.10.0 dae-core=95f1174c29d3+freebsd-queues profile=release target=x86_64-unknown-freebsd features=system-allocator"
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_STRIP=none
cargo build --locked --offline --release --target x86_64-unknown-freebsd \
  --config "$WIN" -p dae-daemon --bin daed --no-default-features \
  --features product-api,allocator-system
llvm-strip -o "$STAGE/daed-freebsd-amd64" target/x86_64-unknown-freebsd/release/daed
```

[准备脚本](../scripts/prepare-smoltcp.py)校验归档内容并在独立目录生成 Cargo 的路径覆盖配置。所有使用该 TUN 代码的 Rust 构建都要传入同一份 `--config "$WIN"`，这包括测试和基准程序。不要修改共享 Cargo 缓存或锁文件。打包前比对版本和核心摘要。相同输入下固定 `SOURCE_DATE_EPOCH=1797811200`，用 [插件打包脚本](../scripts/build-opnsense-pkg.py) 连续打包两次核对。

1. 运行 `python -I -B -m unittest discover -s tests` 与 [浏览器检查](../tests/console_browser.py)。在隔离 FreeBSD 中运行交叉编译的 dataplane 和 transport 库测试，单测构建添加 `--features test-boringssl-quic`。
2. 依照[回环复测](performance-3.8.0.md#回环复测)测试完整 poll 和 kqueue 的数据完整性、半关闭、连接复位、晚到写入、并发收发和大量空闲连接。强制 poll 只用于单独的测试副本。
3. 用[真实 PF + TUN 测试](../tests/guest/queue/README.md)在两个独立环境进行配对比较。旧版用原 3.8.0 的 TUN 和依赖。轮换接口与运行顺序，先核对字节和连接，再对比 CPU、丢包、重传与延迟。按[27 项量化指标](../tests/guest/queue/qualify_queue.py)检查两个环境。
4. 真实网络使用独立来源对照。固定目标地址和出口，核对 PF 路径证据，分开统计冷连接和同连接复用。完整留用条件按 [compare_windows.py](../tests/compare_windows.py) 复算。响应失败或证据不足不能算通过。

## 升级与回退

先在独立文件系统和包数据库内按 3.8.0、3.10.0、3.8.0 顺序验证，逐一核对文件、权限和摘要。正式试装前检查受管范围、维护路径、版本、实时健康、原包与备份，先演练超时保护。独立进程先启动再替换核心。试装阶段只重启 DAED，不运行常规安装阶段的全局刷新。保护程序在健康检查持续失败、验收失败或限时内未确认时恢复原包。确认后仍需复查进程、PF、策略、回包计数和维护路径。

## 2026-12-22 候选包记录

- 3.10.0 核心 SHA-256 为 `889bcc671e672fe30eae6b55dcb1bb431e858297bcfc1f1cb6e98e482e1b0c67`。两次独立打包得到相同的 `os-daed-3.10.0.pkg`，共 12,289,644 字节，SHA-256 为 `e7dd1d89bba0889602ef800ae3ce50a04f681f37195d3360b293d03d2c85cc7c`。
- 已核对 157 个打包文件。与 3.8.0 相比，只改动核心、管理助手、页面模板和版本信息。安装脚本和文件权限保持一致。
- 隔离虚拟机首次运行有两项 UDP / QUIC 测试失败。对齐目标机的套接字缓冲区并把测试程序放入内存盘后，数据面 600 项通过、5 项默认跳过，其中另跑 1 项通过。传输层 347 项通过。两处环境条件同时变化，无法单独确定首次失败的原因。
- 依机主要求暂停性能验收。未完成两个队列环境的正式配对、全部 27 项指标复算和同出口实网对照。现有探索样本、启动检查和用户试用均不能证明高延迟已消除。

## 2026-12-22 3.10.0（r7）调试、隔离验收与受保护试装记录

### 三项前置问题根因与修复
1. **热加载时 `daed_direct` 缺少原生接口地址且污染根表**
   - 根因：[pf_direct.rs](../freebsd-tun/pf_direct.rs) 启动/热加载时无锁覆盖 `/var/run/daed/pf_direct.table`，并直接对 anchor 与根表执行 `pfctl -T replace`，冲掉了插件合并的本机原生地址，且未读取 `DAED_EXTRA_DIRECT_CIDRS`。
   - 修复：改持与管理助手一致的 `policy.lock`（5s `flock`），原子写纯核心 `pf_direct.table`，合并 `DAED_PF_EXTRA_DIRECT`、`DAED_EXTRA_DIRECT_CIDRS` 与 `ifconfig -a` 原生地址，集合未变时跳过 `pfctl -T replace`，停止写根表，并补齐 [rc.d/daed](../os-daed/usr/local/etc/rc.d/daed) 与 [daed-watchdog.sh](../os-daed/usr/local/libexec/daed/daed-watchdog.sh) 的环境变量导出及 Rust/Python 单元测试。
2. **4 对实网对照摘要不一致**
   - 查实两侧网关当时实际出站节点不同，属正常出口不一致拦截，非采集器缺陷。
3. **首次隔离单测两项失败的 2×2 因子对照**
   - 分开切换 `sysctl` 与内存盘验证：`ingress_batch_preserves_zero_length_and_large_datagrams` 的唯一决定因子是 FreeBSD 默认 `net.inet.udp.maxdgram=9216`（调至 `57344` 后在只读镜像下 0.01–0.32s 通过）；`port_hopping_preserves_the_live_quic_connection_across_streams` 在两种介质下单独运行均正常通过。

### 队列配对优化与 1,248 轮验收（`qualify-r2b` → `qualify-r7`）
- **关键改动**：
  - [tun_io.rs](../freebsd-tun/tun_io.rs)：`reply()` 改为所有 UDP 回包一律独立直写 TUN（不混入 `tx_worker` 批量队列），既保严格 FIFO 顺序又避免被 208 帧 TCP 下载大包阻塞；同步更新 `#[cfg(test)]` 下 4 项 `tx_worker` 单元测试改由 TCP `transmit()` 路径驱动。
  - [tcp_stack.rs](../freebsd-tun/tcp_stack.rs)：保留 `BULK_PACKETS = 640 / 1050us` 与 `START_CREDIT = 16 KiB`，将 `upload()` 的 `25+` 路档收紧至 `896`。
- **正式队列配对结果（`wire` 720 轮 + `vnet` 528 轮）**：由 `qualify-r2b` 的 **20/27** 提升至 `qualify-r7` 的 **24/27**：
  - **`wire`（客户端进程分离，14/15 通过）**：`wire_udp`、`wire_client`、`wire_tcp_stall`、`wire_udp_p99`、`wire_udp_stall` 全部翻绿；全 15 个场景均加速（重负载中位 **-12.97%**，`both-64x1` **-76.27%**，`down-64x1` **-69.56%**，最差场景 **-0.17%**）；`wire_cpu` 通过（`heavy_worker: +2.69%`，`heavy_process: +7.33%`）；仅 360 轮中 1 轮 `mix-64x1` 残留 82 个 TUN 丢包（较 3.8.0 的 53,744 降 99.85%）。
  - **`vnet`（同进程环回，10/12 通过）**：三组对照消融证实关闭 `BULK_PACKETS=640` 会导致 32/64 路 CPU 反涨 20%–63%；`vnet_cpu`（`+34.56%`）中 `worker` 线程仅 `+3.44%`、`drain` 线程 `-0.13%`，多出耗时源于同进程客户端零丢包全速发包的内核态 CPU 被 `CLOCK_PROCESS_CPUTIME_ID` 计入进程总 CPU。

### 单测、打包、界面修复与受保护试装
- **单测与界面**：本地 Python 单测 **210/210**、`tests/console_browser.py` 明暗双主题 × 6 断点 × 8 视图全通过；隔离 FreeBSD 15.1 VM 中 `tununit310r7b` 的 `freebsd_tun::` **41/41** 项与 UDP 大包单测全通过。
- **OPNsense 侧边栏默认滚动修复**：定位 OPNsense 原生 `default.volt` 第 213 行 `$('html,aside').scrollTop(...)` 导致点击靠下菜单项时主页面被向下滚走并遮住 `.page-content-head`（`服务: Rust DAED v3.10.0`）；在 [index.volt](../os-daed/usr/local/opnsense/mvc/app/views/OPNsense/Daed/index.volt) 无锚点初始化时仅复位 `document.documentElement.scrollTop = 0`（保留 `<aside>` 居中滚动）。
- **最终产物与独立根演练**：核心 `daed-freebsd-amd64` SHA-256 为 `48fcdfa1d5912f667b4624948c21d069b59efe0792947c68d0e43fff8a8e9b76`；固定 `SOURCE_DATE_EPOCH=1797811200` 打包 `os-daed-3.10.0.pkg`（含上述界面修复，157 文件，12,288,752 字节，SHA-256 `96e21c8d9d64a627237a4aa2ffb65c3eab886f68c429a2e3ab8ebedbd4f02c94`）。独立临时根 `3.8.0 → 3.10.0 → 3.8.0` 演练通过。
- **受保护试装实证**：在独立 120s 自动回退看门狗保护下试装 3.10.0 并仅重启 DAED 成功，清掉 3.8.0 遗留根表后执行热加载，验证 `anchor daed_direct` 稳定保持 35 条原生地址且根表为 0，经隔离命名空间实测外网连通且原出口与维护路径均未受影响。待后续安排同出口窗口补采 208+208+8 大样本复算 `compare_windows.py`。
