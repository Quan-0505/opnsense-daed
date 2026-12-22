# 为什么显示 FreeBSD TUN

DAED 运行面板的两项信息来自核心。`Attach` 指接管流量的入口，`Link` 在 Linux 上描述跨网络命名空间的链路。FreeBSD 移植沿用这两个字段，第二项用于说明 PF 旁路。两个平台在此处展示的概念并不一一对应。

| 项目 | OPNsense / FreeBSD | Linux 原生 eBPF 版 |
| --- | --- | --- |
| Attach | `FreeBSD TUN`。PF 根据来源和目的地决定哪些 IP 包交给 `daed0` | `Tcx`。在网卡收发路径挂接 eBPF 程序 |
| Link | `PF Bypass`。命中旁路表的普通连接交给后续防火墙规则 | `Netkit`。成对的虚拟网络设备，用于连接两个网络命名空间 |
| 代理路径的成本 | 进入 TUN 的包需要用户态读写。当前 TCP 路径经过 smoltcp 和本机连接，UDP 由单独队列交给代理核心 | 挂接与部分包处理可以在内核完成。实际代理转发、传输协议和加密仍有用户态开销 |
| 运维重点 | 核对 PF 规则顺序、设备排除、TUN 和服务就绪状态。可以只释放插件锚点 | 核对内核功能、TCX 链接及 Netkit 接口。经过独立网关时还要检查路由和回程 |
| 高负载时优先观察 | 事件循环的单线程负载、队列、活跃流量和超时 | 程序挂接、各核负载、网卡队列和路由器到代理主机的链路 |

Linux 的 TCX 可以在 ingress / egress 位置挂接程序，Netkit 用于缩短网络命名空间之间的传递路径。具体接口和支持条件见 [eBPF 程序类型文档](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SCHED_CLS/) 和 [Cilium 对 Netkit 的说明](https://docs.cilium.io/en/stable/operations/performance/tuning/)。这份说明用于解释机制，不能当作 DAED 的实测吞吐。

FreeBSD 的 [tun(4)](https://man.freebsd.org/cgi/man.cgi?query=tun&sektion=4) 把虚拟接口连接到用户态程序。[pf.conf(5)](https://man.freebsd.org/cgi/man.cgi?query=pf.conf&sektion=5) 中的 `route-to` 可指定出口接口和下一跳。移植层在 [启动报告](../patches/freebsd-port.patch#L795) 里填写两个平台标签。切换这两个文字无法更换内核处理路径。

## cBPF 可以替换 TUN 吗

[三种收发方式的隔离实测](datapath-bench-3.9.0.md)覆盖固定流量、满载、直连与代理混合、突发积压和 TCP 多路传输，另有保留 PF 的接口替换对照。

单独使用 cBPF 不能完成当前 TUN 的工作。比较时需要把三项工作分开。

| 工作 | 现有实现 | 使用经典 BPF 的效果 |
| --- | --- | --- |
| 决定哪些流量交给 DAED | PF 选择来源、匹配地址表并将流量路由至 `daed0` | [bpf(4)](https://github.com/freebsd/freebsd-src/blob/main/share/man/man4/bpf.4) 中的接收过滤器决定监听程序能读到哪些包、读多少字节。单独打开监听不会改变原包路由 |
| 接收 IP 包和写回响应 | [tun(4)](https://github.com/freebsd/freebsd-src/blob/main/share/man/man4/tun.4) 提供双向接口 | [ng_bpf(4)](https://github.com/freebsd/freebsd-src/blob/main/share/man/man4/ng_bpf.4) 可将匹配和不匹配的包分别交给不同的 Netgraph 连接，仍需设计用户态收发、回程以及 PF 状态处理 |
| 统计或定位某类流量 | 现有规则计数器和核心指标，必要时限时抓包 | 可在采集前过滤包，减少不相关的复制和解析。抓包耗时无法预测代理吞吐 |

[Linux 版 DAE](https://github.com/daeuniverse/dae) 利用 eBPF 做内核分流，使直连流量绕过用户态代理。若要评估另一种 FreeBSD 实现，应单独对比直连和代理负载，并同时核对回程、DNS、TCP 与 UDP 正确性。只测过滤器每秒能匹配多少包，无法给出完整转发的性能差值。

另外两种 FreeBSD 机制各有侧重。[pfil(9)](https://github.com/freebsd/freebsd-src/blob/main/share/man/man9/pfil.9) 在网络栈中提供内核过滤挂点。[netmap(4)](https://github.com/freebsd/freebsd-src/blob/main/share/man/man4/netmap.4) 提供高速包收发，[OPNsense 的入侵防御](https://docs.opnsense.org/manual/ips.html) 可以选用。它们都不能直接加载 Linux DAE 的 TCX 程序。评估新路径时需同时保留策略网关、状态跟踪和维护通道。

## 新连接的处理顺序

1. 插件只匹配所选 LAN 接口和计算后的来源表。排除项从来源表扣除，未命中的设备继续按系统原有规则查找网关。
2. 启用 DNS 接管时，受管设备的普通 TCP / UDP 53 会先交给 TUN。此规则不覆盖使用 HTTPS 或 TLS 的加密 DNS。
3. 已启用[按访问速度选路](egress-3.7.0.md)时，受管 IPv4 对 `daed_fast4` 中地址的 TCP / UDP 443 新连接优先进入核心。核心再按完整域名、地址与目标分组复核选择。
4. 使用「统一国内 IPv4」时，其他受管 IPv4 TCP / UDP 流量查 `daed_route4`，未联动的安装使用 `daed_direct`。表内目标继续匹配系统防火墙策略。表外目标进入 `daed0`，由 DAED 决定出口。经过 TUN 的连接也可能最终直连。
5. 同时检查防火墙规则顺序和已建立的状态。命中的 `pass in quick` 结束匹配。配置访问控制或策略网关后，要用新连接复验。对目的地址增加旁路前缀会影响所有受管来源。

实现见 [来源与旁路编译](../os-daed/usr/local/libexec/daed/daed_policy.py) 和 [锚点回读](../os-daed/usr/local/libexec/daed/daed-helper.py)。`PF Bypass` 是实现名称，实际是否生效要检查锚点、表和代表性客户端请求。

## 为什么保留 ChinaIP_404 和 ChinaRoute

下表以把多个别名合并为一个网络组的配置为例。别名的成员由防火墙管理员维护。

| 对象 | 作用 |
| --- | --- |
| `ChinaIP_404` | 可选的 URL 表，用来补充系统 GeoIP 未包含的前缀。先查看网络组及其他防火墙规则是否引用它。 |
| `ChinaRoute` | 防火墙网络组，可汇总国内地址表和本地网络。插件只读已加载的成员，核对后提取 IPv4。 |
| `daed_direct` | 插件的基础直连表。兼容模式还会导入内置 GeoIP 中的国内地址。 |
| `daed_route4` | 统一模式下的 IPv4 旁路，经过归并和例外处理，包含必要的额外直连项。 |
| `daed_fast4` | 按访问速度选路时需要进一步判断的 IPv4 地址。只作用于受管的 443 新连接。 |

[ChinaRoute 单向同步](chinaroute-3.3.0.md)只统一国内 IPv4 判断。管理设备的排除按来源设置。禁用一个被引用的别名前，先检查所有依赖及变化预览。

## 多出口下的 DNS

客户端发往 53 端口的查询进入 TUN 后，核心仍要根据 DNS 规则选择上游。路由器自己能解析时，核心里复用的连接也可能还在使用备用线路的源地址。3.3.1 在下一次使用符合检查间隔的直连 UDP 连接时，核对系统当前选择的源地址。如果地址变了，新请求复用一条新连接，已有请求可以在旧连接上收尾。这个过程不会刷新 PF 状态或更改 ChinaRoute。

排查时先比较「路由器上游 DNS」和「DAED DNS 出口」，再从受管客户端分别查询国内和海外域名。两项的检查范围及回退条件见 [3.3.1 记录](dns-3.3.1.md)。

## 哪里可能出现瓶颈

[FreeBSD TUN 启动代码](../freebsd-tun/mod.rs) 打开设备并启动[包处理线程](../freebsd-tun/tcp_stack.rs)。使用 [kqueue](../freebsd-tun/events.rs) 合并就绪通知，失败时退回 poll。UDP 回包在等待期间可主动唤醒线程。3.8.0 将 TCP 四元组分到 64 个 smoltcp 套接字集合。每个集合有独立的桥接列表。收到数据或就绪通知后，线程按位图查找要检查的集合。TCP 计时器到期时可直接处理发包，空闲连接仍会定期检查。大流量传输期间分批处理 UDP 回包。TCP 环形缓冲区直接与本机套接字交换数据，[TUN 写入](../freebsd-tun/tun_io.rs) 复用缓冲，遇到短时背压时按顺序重试。

3.10.0 根据最近有流量的连接分配 TCP 窗口，在上传繁忙时允许扩大单轮读取量。连续回包由[独立回写线程](../freebsd-tun/tx_worker.rs)按顺序处理。单轮处理、事件等待超限、回包排队和批量写入分开记录。队列压力与网络时延需结合[双端测量](performance-3.10.0.md)判断。

3.9.0 的 XHTTP/2 连接优选和尾包补帧保留为[独立实验](performance-3.9.0.md)，本版核心没有引入这两个功能。

当前 TCP 上限为 2,048 条，空闲超时为 90 秒。限制只作用于进入 TUN 的 TCP 连接。超过容量的连接会计数，UDP 收发队列满、TUN 待写队列溢出或过久无法写入也会计数。体检页面可配合[性能实测](performance-3.8.0.md)确定是否需要排查线程 CPU、桥接、队列或实际出口。

## 如何解读面板的最低延迟

面板从有结果的节点延迟中取最小值。它不表示挂接开销，也不能说明指定应用当前选中了该节点。评价日常体验应结合真实连接的成功率、总耗时、DNS 和长连接稳定性。

估计两条链路的差异时，应固定同一客户端、目标、节点、传输设置和访问时间，交替采样，并同时观察吞吐、CPU、延迟分布和错误。若要进一步分离 TCX 或 TUN 本身的影响，还要控制核心版本、机器硬件和转发拓扑。参见[同条件对照和重传关联](performance-3.8.0.md)及[早期低负载抽样](validation-3.1.2.md)。
