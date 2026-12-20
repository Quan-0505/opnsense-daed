# 实机核对

日常单元测试和打包都不需要 SSH。只有在获准管理的测试环境中运行以下命令。先核实网关和两台测试客户端的 SSH 身份、权限及实际接管范围。管理机应走独立维护路径。

在仓库根目录创建仅本机使用的 `.local/live-targets.json`，将下面的示例替换为本地配置。文件已经加入忽略列表。

```json
{
  "gateway": "daed-gateway",
  "clients": ["client-a", "client-b"],
  "legacy_gateway": "192.0.2.9"
}
```

`gateway` 和 `clients` 使用三个互不相同的本地 SSH 别名。用户名和密钥在 SSH 配置中指定。`legacy_gateway` 填写原策略网关的 IPv4 地址，供 HTTPS 复验排除旧路径。示例地址仅用于文档。文件缺失、格式错误或别名重复时会在 SSH 连接前退出。

## 只读检查

```sh
python3 -I -B tests/managed_discovery.py --live --inventory
```

仅连接网关，要求动态发现已开启，SSH 管理来源是唯一被明确排除的 IPv4 主机，并且不属于任何受管来源表。读取当前运行状态和有效选择，核对绑定、地址和 PF 表。此模式不发送 DNS 查询或测速。条件不满足时请检查配置和适用范围，无需为了通过检查而移除其他受保护设备。

## 主动检查

以下操作会产生真实流量。先检查各脚本中的公开站点和预期策略是否适用于目标网络。使用隔离账号或测试终端，避免把含地址、别名、域名和日志的原始结果上传到仓库。

| 命令 | 用途 |
| --- | --- |
| `python3 -I -B tests/managed_discovery.py --live` | 从两台受管设备查询固定公开站点，核对真实 DNS 发现和候选计数。 |
| `python3 -I -B tests/managed_paths.py --live` | 核对普通 DNS、TUN 计数、UDP 与 HTTP 回退。要求支持 HTTP/3 的 curl。 |
| `python3 -I -B scripts/check-egress-live.py --live` | 按地址验证 MiniMax 的 HTTPS 出口。`--system` 使用系统解析器，`--shared` 验证共享地址。 |
| `python3 -I -B scripts/audit-crosslayer-live.py --remote /root/daed-check/audit-crosslayer-live.py` | 先在网关私有目录放置同版本脚本。通过受管终端采集公开 DNS 应答，在网关复核跨层决策。 |

跨层脚本仅在显式指定 `--record` 时把汇总写入临时运行状态。`--proof` 只用于受控的私有管道，见 [AnTT 离线复验](../verification/antt/README.md)。`--full-answers` 不能与 `--record` 同用。
