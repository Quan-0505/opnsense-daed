# 在隔离的 FreeBSD 虚拟机中复测

两项试验都要用一次性镜像。不要在网关或有生产配置的系统里运行。镜像不带订阅、用户数据库或真实网络。只在镜像内创建内容为 `offline-vm-39` 的 `/etc/daed-lab-only`。这里的 `198.18.0.0/24` 只用于模拟网络。

3.10.0 的 PF + TUN 多路收发和 Linux 独立客户端测试见[队列复测指南](queue/README.md)。以下 3.9.0 试验需使用对应归档。

## 真实 TUN

按照 [3.9.0 的构建说明](../../docs/performance-3.9.0.md#构建与复测)准备两个工作区，各自复制 [guest_tun.rs](guest_tun.rs) 到 `crates/dae-resident-dataplane/src/bin/guest_tun.rs`。同样的 Rust 工具链和编译选项下构建两个文件。

```sh
cargo build --release --locked --offline --target x86_64-unknown-freebsd \
  -p dae-resident-dataplane --bin guest_tun --no-default-features
```

启动无网卡、4 个 vCPU 的 FreeBSD 15.1 测试机，启用回环和 devfs。镜像加载器设置 `net.link.ifqmaxlen=1024`，启动后核对队列长度、`kern.hz=100` 和 `net.inet.tcp.functions_default=freebsd`。此参数只用于匹配测试环境。使用空闲的接口名和端点地址。

```sh
export DAED_TUN_NAME=vmtun39
ulimit -n 2048
/lab/guest38r 128 4 1048576 up
/lab/guest39r 128 4 1048576 up
```

四个参数分别表示总连接数、活跃连接数、每路字节数与方向。每轮交换先后次序，使用相同的请求大小。每个连接都要验证源和目的，接收端逐块检查序号与内容。所有数据验证后再关闭连接，避免上一轮的关闭计时器混入下一轮。

`T39` 行记录四个输入、传输用时和转发线程 CPU 时间（微秒）、轮数、TUN 收发包数、背压次数和事件机制。转发线程时间扣除建立连接之前的估计开销，包含退出时的最后一次统计。`RT39` 行记录活跃套接字观察到的 TCP 重传总数和单套接字最大值。还需查看系统 TCP 统计。客户端和转发线程共享虚拟 CPU，不能据此推算公网吞吐量。

要让[独立复核脚本](verify_tun.py)读取串口记录，在每次测试前输出 `TEST39 <从 0 开始的轮号> <before 或 new>`，随后写入程序输出的 `T39` 和 `RT39` 两行。新旧两版相邻成对，平衡先后次序。每次启动记录 `ifconfig -l` 和上述 sysctl 值。全部完成后写入 `netstat -s -p tcp` 的结果和 `END39-0`。保留完整输出。

默认按脚本中的 `CASES` 检查七种负载。独立复测用 `--confirm` 检查 `CONFIRM` 中的四种负载。以下文件名均为示例。

```sh
python3 -I -B /path/to/tests/guest/verify_tun.py --batch first.raw 24 --batch second.raw 48
python3 -I -B /path/to/tests/guest/verify_tun.py --confirm --batch a.raw 36 --batch b.raw 36
```

程序检查输入完整性、交替顺序、重复批次、单连接与全机重传数、计时器和背压。它以同轮耗时变化的中位数为主，另给出两版的独立分位数及按配对重抽的 95% 区间。单批 0 次重传时也要保留内核的零值计数。

## HTTP/2 尾包丢失

仅在独立的测试工作区把 [h2_tail.rs](h2_tail.rs) 追加到 `crates/dae-resident-transport/src/freebsd_link/tail.rs`，构建包含该用例的测试二进制。这个用例使用本地 H2 请求并直接控制试验组，绕开生产节点名单。单独运行，避免与使用进程级计数器的其他测试混在一起。

```sh
cargo test --release --locked --offline --no-run --target x86_64-unknown-freebsd \
  -p dae-resident-transport --lib --no-default-features --features test-boringssl-quic
```

使用自备的可信 FreeBSD 启动镜像 `lab.iso`。把测试程序放到镜像内的 `/lab/linkunit`，为串口配置命令解释器，启动镜像准备好后在串口输出 `VM_READY39`。镜像内需有 `ifconfig`、`ping`、`sysctl` 和 `sleep`。宿主机需要 Linux、KVM、QEMU、TAP 和 iproute2。每次在一个新建且只有回环的网络命名空间运行。命令从镜像所在目录执行。输出文件名不能重复。

```sh
unshare -n python3 -I -B /path/to/tests/guest/h2_relay.py trial 12 WWWWWWXWWWW
```

[中继程序](h2_relay.py) 将同一测试机里的 H2 客户端和回显服务通过隔离 TAP 相连。按三个端口分别在客户端一侧加入每方向 6、12、24 ms 延迟，回显服务一侧每方向另有 2 ms。每轮在同一档交替测试开关两种状态。每个请求都校验响应体一致。这个测试覆盖 H2 帧边界、TCP 重传与等待时间，未模拟公网、TLS 服务端或全部代理实现。

- `W` 正常发送。
- `X` 首次丢弃带唯一标记的短请求数据段。`H`、`M` 使用更长的请求。
- `D` 丢弃头两次带相同标记的发送，`R` 给第一次发送加 2 ms 延迟。
- `.raw` 保存串口输出，`.json` 仅记录模拟链路上的试验事件。核对 `END39-0`、H39 行数、实际注入的丢失数和 `H39CNT` 确认计数。限频跳过的请求同样计入分位数。

常规序列 `WWWWWWXWWWW` 可在宿主机使用 [verify_h2.py](verify_h2.py) 复核。参数为不含扩展名的路径前缀和轮数。示例在 `trial.raw` 和 `trial.json` 所在目录执行。

```sh
python3 -I -B /path/to/tests/guest/verify_h2.py trial 12
```

工具逐条匹配串口和中继记录，校验每个端口、连接、轮次与请求序号，检查正常和对照请求没有补帧、实际丢包与确认数量一致。输出统计包含限频跳过的样本。检查失败时退出，不写出部分结论。该工具只接受固定序列，其他故障模式应单独分析。

若虚拟光盘冷启动时只有第一条正常请求异常，保留首条样本，另建镜像或在镜像的启动脚本中于输出 `VM_READY39` 前预读 `cat /lab/linkunit >/dev/null`。保持测试程序、请求序列和延迟不变，独立比较首条和后续响应。

测试后恢复干净的移植补丁和源码，重新比对上游基线与应用补丁后的文件。发布核心禁止携带这些试验入口或强制补帧选项。
