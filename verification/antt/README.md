# 用 Rattle 项目的 AnTT 复核 ChinaRoute 和跨层决策

这套工具在受信任的 Linux 验证机上按需运行。网关在自动同步时核验 IPv4 地址，点开管理页的核验按钮时还会检查路由和跨层分流。审计页上的结果对应这次点击时的配置，离线证明只适用于取得证明时的快照。

本次采用 [Anthropic Rattle 仓库中的 AnTT](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt)。上游把它列为研究预览。`antt check` 检查声明，再用 `antt-core --kernel both` 让 `new` 和 `proved` 两个内核复核。允许 `nat` 原生扩展，信任范围包括该扩展和工具链。每批都使用新目录和独立缓存。任何缺证明、拒绝、跳过或反例意外通过都会使本次检查失败。

## 证明的对象

1. `proof_input.py` 只读 PF 的 ChinaRoute、正在使用的 IPv4 前缀文件、核心版本和唯一选中路由。前后核对数据是否变化。把 IPv4 网络转成左闭右开区间，把路由条件映射为匿名编号。输出含可还原的地址区间，只可在受控的本地环境中传递。
2. `generate.py` 给每一对连续区间生成 AnTT 声明。`src/Model.antt` 要求每一次拼接有序且相接或相交。被包含和重复的条目也保留，单独证明其上下界。`Same` 要求对任意自然数，两边成员关系可以双向推出。`union_equal` 给出并集保持等价的通用证明。各连续段分别检查，工作量随条目数增长。
3. `src/Policy.antt` 检查前序覆盖、从剩余集合继续匹配、按条件拆分，以及基础直连和保留例外组合的布尔等式。`Cases.antt` 由当前规则按原顺序生成。对每条规则给出一组抽象条件，检查第一条匹配的行号。对优先级提示还检查后面的规则在同一组条件下也命中。找不到所需的见证时停止，不能据此认定真实冲突。
4. `check.py` 从生成后的声明再清点两侧的每个区间及其重复次数，核对规则、重叠和定理编号。逐批用两个内核复查，通过后再核对原输入和证明文件的摘要。四个故意写错的例子分别模拟区间有洞、少一个地址、地址数不变但范围偏移，以及选错优先规则。只有指定声明因类型不匹配被拒绝才算识别成功。

**边界**　Python 负责读取、解析和生成证明输入。IP 解析器、规则解析器、PF、TUN、Rust 程序、GeoSite 数据以及整条真实网络路径不在形式化证明范围内。布尔见证表示一组抽象条件可以这样匹配，实际包能否产生这些条件仍取决于协议、地址、域名库和来源。`scripts/audit-chinaroute-live.py` 另外查询运行核心的边界地址。网络验收需要独立检查。

## 3.7.0 的选路与跨层回放

参见[跨层核验步骤](../../docs/crosslayer-3.5.0.md)和[动态选路的验收](../../docs/egress-3.7.0.md)。`cross.py` 的输入由 `scripts/audit-crosslayer-live.py --proof` 在受信任的管理机生成。用私有管道或受限文件传递。每次都在验证机上创建新的输出目录。

```sh
umask 077
nice -n 10 python3 -I -B -c 'import runpy,sys;sys.path.insert(0,"verify");runpy.run_path("verify/cross.py",run_name="__main__")' \
  receipt.json result-cross upstream target/release
```

当前回放格式为版本 6，每条记录有 20 个字段。旧版样本须重新采集。固定 14 个站点仅用于脱敏验收，实际自动选路独立于这份清单。每个应答地址生成一对 TCP 和 UDP 决策。脚本先检查站点、协议配对、总计、路由行号和各动作计数，拒绝缺记录、非公网应答和未复核的 DNS 拒绝或重定向。随后将完全相同的匹配向量与决定合并，每种分别复核请求、应答、路由的首条命中与 PF 路径。相同记录的出现次数由 Python 记账。

- `gate` 表示受管 IPv4 来源上，DNS 捕获、PF 旁路与进入核心的先后次序。排除来源返回 0，捕获 DNS 返回 1，PF 旁路返回 2，进入核心后的动作从 3 起编号。对被排除来源、捕获 DNS、普通旁路和普通入核分别证明一般性质，再查 16 种布尔输入。
- `selected` 复核受管 IPv4 443 的出口。新增字段分别给出候选分组的编号、当前规则是否精确命中该组、仅移除国内地址条件后是否确认该组。`directCached`、`aiCached`、`proxyCached` 通过旧缓存检查直连、AI 组和普通代理组。`neighbor` 与 `wrongGroup` 核对共享地址和不同分组。`block` 和 `noRescue` 分别验证阻断与未知地址的保护。
- 八个故意写错的声明都须在指定位置被拒绝。`badShared`、`badCached`、`badFallback`、`badGroup` 检查共享站点、旧缓存、默认路由和分组混用。另外四项检查 DNS 优先级、被排除来源、首条命中和旁路。
- 两个内核均复查 6 条一般性质、5 个例子、16 种输入组合和每种匹配向量的 4 个结果。测速和域名发现使用独立实测和模拟，证明范围仅到已经抽取的路由事实。
- `summary.json` 只在通过后生成。记录两个内核、工具和快照指纹、断言数量、反例与耗时。声明使用匹配向量和动作编号，来源是否属于受管集合由实机 PF 表与联网测试另行核实。模型不证明 DNS 服务器必然响应、所有域名都能识别或网络连接总能成功。

## 3.4.0 的地址与规则复验

构建前确认磁盘和内存余量。在私有 Linux 工作目录准备上游源码。下列命令使用 Bash 和已安装的 Rust nightly。仓库固定的工具链为 `nightly-2026-08-15`。本次复验实际使用验证机已有的 `rustc 1.100.0-nightly (0dfb098f3 2026-08-31)`。二进制摘要以每次生成的 `summary.json` 为准。

```sh
set -euo pipefail
umask 077
work="$PWD"
git clone --filter=blob:none --no-checkout https://github.com/anthropics/rattle.git upstream
git -C upstream sparse-checkout init --cone
git -C upstream sparse-checkout set antt/crates antt/docs antt/kernels antt/lib antt/third_party antt/tools
git -C upstream checkout --detach 3237c1496bb7566637d2bacf51c67d8c984d4e56
(
  cd upstream/antt
  export CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/target"
  export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_OPT_LEVEL=1
  export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=32 CARGO_PROFILE_RELEASE_LTO=off
  cargo +nightly --config 'profile.release.package.antt-elab.opt-level=0' \
    --config 'profile.release.package.antt-elab.codegen-units=512' \
    build --locked --release -j 1 -p antt -p antt-core
)
```

将本目录放入验证机的 `verify` 目录，保留 `src` 层级。在受信任的管理机上将 `proof_input.py` 暂存到网关私有目录。只在已核对两端身份并具备访问权的环境使用二进制安全管道。下例适用于 Bash。请将 `daed-gateway` 和 `daed-validator` 替换为网关和验证机的本地 SSH 别名。不要把标准输出打印到终端、转成文本后重新编码，或写入版本库。

```sh
# 在管理机上执行。变量指向仅管理员可读的现有私有目录
set -euo pipefail
: "${router_dir:?}" "${validator_dir:?}"
scp verification/antt/proof_input.py "daed-gateway:$router_dir/proof_input.py"
ssh -T daed-gateway "python3 -I -B $router_dir/proof_input.py" |
  ssh -T daed-validator "umask 077 && cd '$validator_dir' && set -C && cat > snapshot.json"
```

在验证机上的私有工作目录运行。输出路径须为新路径，已有证明保持不动。`check.py` 用 Python 3.10 及以上版本，推荐使用隔离模式显式加入受信任的脚本目录。

```sh
umask 077
nice -n 15 python3 -I -B -c 'import runpy,sys;sys.path.insert(0,"verify");runpy.run_path("verify/check.py",run_name="__main__")' \
  snapshot.json result upstream target/release
```

只对退出状态为 0 的运行读取 `result/summary.json`，同时核对 `input`、`repository`、`tool`、`model`、`runs_checked`、`negative` 和 `kernels`。输出摘要可用于内部交接。输入、生成的声明、缓存和详细日志只保存在私有目录，使用后清理。日后任一数据发生变化都要重新取得快照和证明。

另可在项目根目录运行 `python -B tests/test_antt_certificates.py`。这组本地测试只用合成数据检查输入、匿名化、漏项和篡改，完整证明仍需执行上述 AnTT 步骤。
