# 在无外网的 FreeBSD 虚拟机上复测 PF 和 TUN

这套测试向真实 PF 和 TUN 发送有顺序号的合成流量，接收端按块核对字节。只在可丢弃的实验机使用。宿主机需要 Linux、KVM、Python 3.11 以上、`iproute2`、`genisoimage`、QEMU 和创建网络命名空间的权限。不要传入现网根目录、现网配置或含凭据的镜像。

| 模式 | 客户端到网关的路径 | 适合回答的问题 |
| --- | --- | --- |
| `vnet` | 同一台 FreeBSD 客体内的 VNET jail、三对轮换的 epair、PF、TUN、DAED、回环 TCP | 比较收发调度、内核队列、固定核和自由调度 |
| `wire` | 独立 Linux 网络命名空间内的 TCP 栈、私有 TAP、virtio、同一套 FreeBSD PF 和 TUN | 把流量生成移出客体，再检查单向、双向、突发和逐渐加入的连接 |

两种模式都不接触生产 PF、DNS、WAN 或代理节点。不要把这里的吞吐当作宽带速度，也不要把这一层的处理时间当作 HTTPS 首字节时间。

## 准备客体

使用与目标同版的 FreeBSD 15.1 amd64 只读光盘目录树。需要 4 个虚拟 CPU、1 GiB 内存、能使用 RSS 的内核、同版 `pf.ko` 和 `if_epair.ko`、`boot/cdboot` 及以 `load /boot/kernel/kernel` 加载内核的 `boot/loader.rc`。同时保留用户态基础工具、动态链接器、系统库、`libjail`、`pfctl`、`jail`、`jexec`、`netstat`、`arp`、`mount`、`route` 和 `ifconfig`。实验目录只使用本机可信的输入。

镜像内的 `/etc/daed-lab-only` 内容必须恰好为一行 `offline-vm-39`，含换行。启动后通过串口输出 `VM_READY39`，再进入标准输入可交互的 root shell。这两个标志沿用 3.9 的隔离镜像约定。启动脚本需要挂载 devfs 和临时可写的 `/tmp`、`/var`，创建 `/var/tmp`，设置 `lo0`，关闭终端回显。根目录必须保持 cd9660 只读。不得挂载宿主机磁盘。

[运行器](run_guest.py)复制目录树到一次性目录，注入计划表和二进制。它检查网络命名空间起初只有回环接口。[客体脚本](guest.sh)验证接口、内核参数和 RSS 分布后，才启动 [PF 测试驱动](queue_driver.c)。`wire` 模式只在这个新命名空间创建一张 TAP，禁用默认路由。网络命名空间随进程结束释放。

## 编译

先按项目文档准备好已移植的 Rust 工作区、目标 sysroot 和离线依赖。以下命令在该工作区中执行。将 `Q` 设为本目录的绝对路径，`OUT` 为新的暂存路径，`CC_BSD` 为已设置目标架构、sysroot 和 LLD 的 FreeBSD 编译器，`WIN` 指向私有 `window.toml`。基准版本使用独立源码树，保留它原先的依赖，去掉 `--config "$WIN"`。各组使用一致的编译器、CPU 目标和优化参数。

```sh
mkdir -p "$OUT/wire" "$OUT/vnet"
dst=crates/dae-resident-dataplane/src/bin
mkdir -p "$dst"
for mode in wire vnet; do
    def=
    if [ "$mode" = wire ]; then def=-DWIRE; fi
    "$CC_BSD" $def -O2 -std=gnu11 "$Q/queue_driver.c" -o "$OUT/$mode/control"
    "$CC_BSD" $def -O2 -fPIC -std=gnu11 -c "$Q/queue_adapter.c" -o "$OUT/$mode/adapter.o"
    cp "$Q/queue_$mode.rs" "$dst/"
    cargo rustc --locked --offline --target x86_64-unknown-freebsd --release \
        --config "$WIN" -p dae-resident-dataplane --no-default-features \
        --bin "queue_$mode" -- -C link-arg="$OUT/$mode/adapter.o" -C link-arg=-ljail
    llvm-strip -o "$OUT/$mode/new" "target/x86_64-unknown-freebsd/release/queue_$mode"
done
cc -O2 -c "$Q/linux_info.c" -o "$OUT/info.o"
rustc --edition 2024 -C opt-level=3 -C link-arg="$OUT/info.o" \
    -o "$OUT/wire/client" "$Q/queue_wire.rs"
```

把相同模式的其他被测二进制放在同一目录，名字用 2 至 25 个小写英文字母或数字。保留 `control` 和 `client` 给测试程序。

## 运行计划

每行依次填写二进制名、路径编号 0 至 2、CPU 编号、已建连接数、批量传输连接数、每条连接的字节数和负载类型。CPU 填 `-1` 表示自由调度，`0` 到 `3` 只固定测试进程的转发线程。单次最多 256 条连接和 64 路批量传输，每路为 64 KiB 的正整数倍且不超过 16 MiB。带短请求的测试要留至少一条连接。下面的例子可用于两种模式。

```text
new 0 -1 128 8 4194304 mix
new 1 -1 128 16 4194304 mix
new 2 -1 128 32 2097152 down
```

`vnet` 的 `up`、`down` 是纯传输，`mix`、`ping` 分别在上传、下载时加入短请求。`wire` 所有负载都有短请求。`mix` 上传，`down` 下载，`both` 按连接编号交替上传和下载，`burst` 在计时前预热 64 KiB，`ramp` 让第一批以外的连接稍后加入，`thin` 分成 512 字节的小块写入。每次比较应在同一个计划里交替版本顺序，轮换路径编号。保留每一轮，包括最慢的一轮。

```sh
unshare -n python3 -I -B "$Q/run_guest.py" wire "$IMAGE" "$OUT/wire" "$PLAN" "$OUT/run1"
python3 -I -B "$Q/verify_queue.py" wire "$OUT/run1/queue"
```

输出路径须事先不存在。运行器保存计划、串口输出、宿主调度采样和独立客户端数据。末尾缺少完整标记、负载和顺序不符、客体崩溃、重复计数或字节校验失败都不能通过。请使用不带 `-O` 的 Python 运行。

## 判读

- 完成时间统计每轮的最后一条批量传输，P95 和 P99 使用最近秩。样本少时高分位常等于最大值。短请求延迟合并同一版本和负载中的单次 RTT。96 字节 TCP 请求依次发送，72 字节 UDP 目标间隔为 2 毫秒。分别记录漏发时隙和排空期内未收到的回包。
- `worker_us_per_MiB` 衡量转发线程处理单位数据消耗的 CPU 时间。`process_us_per_MiB` 还含调用方线程，两个模式的负载生成位置不同，应在相同模式内对比。内核异步工作另外看内核计数。
- `drops` 是进入 TUN 读取队列时的丢弃，`idrops` 是反向注入的丢弃。`ip_handled`、`ip_queued`、`ip_drops` 按 CPU 汇总整个客体在测量期内的 IPv4 处理、入队和丢弃增量。它们无法直接定位到某条连接。
- `rex` 在 VNET 模式统计批量传输两端原生 FreeBSD TCP 套接字的重传，在 wire 模式统计 Linux 批量连接和短 TCP 连接的重传。两者均不含用户态 TCP 栈内部的重传。调度停顿、乱序或 ACK 延迟都可能与重传同时出现。
- 单轮处理直方图只记录转发线程被唤醒后的一轮工作。每次重启都会清零。汇总中的 `max_trial_batch_p99_bound_us` 是各轮 P99 上界中的最大值，不能当作所有轮次合并后的 P99。
- `wait_excess_us` 记录等待事件实际用时超出请求时长的最大值。正常空闲等待不计入超时。它可能包含线程调度和系统调用开销。
- `tx_queue_max_us` 从交出一批回包算到回写线程开始处理，`tx_write_max_us` 包含整批写入、阻塞重试及处理期间的调度。任一阶段超过 5 毫秒计一次 `tx_slow_groups`。三个最大值可能来自不同批次，不应相加推算端到端时延。

## 配对复测

把同一负载的两个版本相邻放进计划，轮换先后顺序。用 `python3 -I -B verify_queue.py wire out/queue --pair old new` 检查。每对必须来自同一份记录，接口、绑核、负载方向、并发数、总连接数和每路字节数都要相同。缺半对、重复导入同一份串口记录或标签不匹配会停止比较。

`baseline_first` 是基线先跑的次数。`elapsed_change_pct`、`worker_change_pct` 和 `process_change_pct` 先逐对计算相对变化，再取中位数。负值表示耗时或 CPU 开销下降。两边的 P95 分别取自各自的完整样本。

## 3.10.0 的复测计划和验收

在[生成和验收工具](qualify_queue.py)中固定 15 组 wire 和 11 组 vnet 负载。每组 24 对，两个版本各先跑 12 次，3 条接口路径各占 8 对，调度交给系统。两种客体各启动一次，单独生成完整记录。以下例子要求基准程序已经放在对应的只读输入目录。

```sh
python3 -I -B "$Q/qualify_queue.py" plan wire wire380 wire310 > "$OUT/wire.plan"
python3 -I -B "$Q/qualify_queue.py" plan vnet vnet380 vnet310 > "$OUT/vnet.plan"
unshare -n python3 -I -B "$Q/run_guest.py" wire "$IMAGE" "$OUT/wire" "$OUT/wire.plan" "$OUT/wire1"
unshare -n python3 -I -B "$Q/run_guest.py" vnet "$IMAGE" "$OUT/vnet" "$OUT/vnet.plan" "$OUT/vnet1"
python3 -I -B "$Q/qualify_queue.py" check \
  --wire "$OUT/wire1/queue" wire380 wire310 --vnet "$OUT/vnet1/queue" vnet380 vnet310
```

验收时用原始记录重新配对。检查字节、负载、顺序和覆盖范围后计 27 项指标。两种环境各检查以下 12 项。

- TUN 两个方向无丢包，内核网络调度队列无丢包，已发 UDP 探针全部收到。回包线程有实测传输，所有待写包已结算且无异常降级。可见 TCP 重传总数不高于对照版。
- 分别合并 TCP 和 UDP 短请求。各自的 P99 不超过 25 ms 且不高于对照版，最长单次低于 200 ms。另列未按时发出的探针数。
- 重点检查 16、32、64 路带短请求的上传。三个负载的配对耗时变化中位数须小于零，每档增加不超过 10%。三档 P95 耗时比的中位数不超过 1。转发线程合计和整个进程的 CPU 配对变化中位数均不超过 +10%。

wire 另查虚拟链路错误与丢包、接收队列和短请求重传，以及 TCP 超时次数。其他负载的变化和无法归因的慢样本仍须人工核查。完整 poll 备用路径另行对照。线上升级与留用还要通过单独的[验收流程](../../../docs/performance-3.10.0.md#升级与回退)。
