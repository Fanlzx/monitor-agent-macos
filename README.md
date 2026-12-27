# monitor-agent (macOS + Linux)

> 基于上游 [`monitor-probe/agent`](https://github.com/monitor-probe/agent) **`v1.3.1`** 维护（完整保留上游 Git 历史），新增原生零子进程 `fork` 的 **macOS（Apple Silicon / Intel）** 支持，同时保持全部 Linux 能力与上游回归测试不变。
> **100% 协议兼容官方原版 [`monitor-probe/monitor`](https://github.com/monitor-probe/monitor) Hub，无需修改 Hub 服务端。**
>
> *Maintained directly on top of upstream `monitor-probe/agent` `v1.3.1` with full Git history preserved. Adds native zero-fork macOS (`aarch64` / `x86_64`) support and connects directly to an unmodified official `monitor-probe/monitor` Hub.*

[monitor](https://github.com/monitor-probe/monitor) 的跨平台监控 agent（支持 Linux 与 macOS）。采集本机指标，经 WebSocket 上报 hub。

单文件原生二进制，无运行时依赖，常驻内存数 MB。

---

## macOS 支持说明 / macOS Support

官方原版 Hub 的 `/install.sh` 与 `/agent/{arch}` 仅转发 Linux ELF 二进制并校验官方 Linux 公钥，因此 macOS 节点通过本仓库独立的 [`install-macos.sh`](./install-macos.sh) 从本仓库 GitHub Releases（`Fanlzx/monitor-agent-macos`）直接下载安装，再直连你的官方原版 Hub。

- **原生零 fork 采集**：全部 macOS 指标通过 XNU Mach / BSD 系统调用（`sysctlbyname`、`host_processor_info`、`host_statistics64`、`getfsstat`、`IFMIB_IFALLDATA`、`proc_listallpids` 等）直接读取，每轮上报零子进程开销
- **免 `sudo` 用户态托管**：通过 `launchd` LaunchAgent 安装到当前用户目录，凭据存放于 `0600` 权限的 `agent.env`，不写入全局可读的 `.plist`
- **默认零私钥安全校验**：下载时自动校验 Release 的 `sha256sums.txt`（`shasum -a 256`）以及 64-bit Mach-O magic（`cffaedfe`）与目标 CPU 架构（`arm64` / `x86_64`）；也支持 `--sha256`、`--pubkey`（可选 Ed25519 `.sig`）与 `--binary` 离线安装

### macOS 一键安装（免 `sudo`）

在官方 Hub 面板添加节点拿到 `token` 后，在 macOS 终端直接运行（**不要加 `sudo`**）：

```bash
curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- \
  --server https://your-hub --token <token>
```

使用官方 Hub 的批量注册密钥（调用官方通用接口 `POST /api/agent/register`）：

```bash
curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- \
  --server https://your-hub --register-key <key> --name "My Mac"
```

### macOS 常用管理命令

```bash
# 查看运行状态、配置摘要与最近日志
curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --status

# 原地升级（复用已有 ~/monitor-agent/agent.env 中的 Hub 地址与 token）
curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --upgrade

# 完整卸载 LaunchAgent 与 ~/monitor-agent/（默认保留日志并提示清理路径）
curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --uninstall

# 查看实时日志
tail -f ~/Library/Logs/monitor-agent.log

# 离线使用本地编译/下载的二进制安装（可选 --sha256 指定校验和）
./install-macos.sh --server https://your-hub --token <token> --binary ./monitor-agent-aarch64-apple-darwin
```

<details>
<summary><code>install-macos.sh</code> 部署路径与全部参数</summary>

| 路径 | 权限 | 说明 |
|---|---|---|
| `~/monitor-agent/monitor-agent` | `0755` | macOS 原生二进制 |
| `~/monitor-agent/agent.env` | `0600` | Hub 地址、Token 与启动选项 |
| `~/monitor-agent/run.sh` | `0755` | 绝对路径包装脚本（避免依赖 launchd 外部 `PATH`） |
| `~/Library/LaunchAgents/com.monitor.agent.plist` | `0644` | 用户态 LaunchAgent（`RunAtLoad`、`KeepAlive`、`ThrottleInterval=10`、`ProcessType=Background`） |
| `~/Library/Logs/monitor-agent.log` | — | 标准输出与错误日志 |

常用参数：

| 参数 | 说明 |
|---|---|
| `--server <url>` | Hub 地址，例如 `https://your-hub` |
| `--token <token>` | Hub 面板生成的节点 token |
| `--register-key <key>` | 批量注册密钥（兼容别名 `--register`），可配合 `--name <name>` |
| `--repo <owner/repo>` | GitHub Releases 仓库（默认 `Fanlzx/monitor-agent-macos`） |
| `--version <tag\|latest>` | 指定 Release tag 或 `latest`（默认 `latest`） |
| `--interval <secs>` | 上报间隔秒数，`1–3600`（默认保留旧配置或 `1`） |
| `--iface <list>` | 指定或排除统计流量的网卡，例如 `en0` 或 `-en1` |
| `--insecure` | 允许非回环地址使用明文 `http://` / `ws://` |
| `--binary <path>` | 从本地 Mach-O 二进制离线安装 |
| `--sha256 <hex>` | 显式校验 64 位 SHA-256 摘要（在线默认校验 `sha256sums.txt`） |
| `--pubkey <path_or_b64>` | 可选 Ed25519 公钥，额外校验 `.sig` 签名 |
| `--upgrade` / `--status` / `--uninstall` | 原地升级 / 状态检查 / 卸载 |

</details>

---

## 特性（上游核心能力）

- **Linux**：直接读 `/proc`、`/sys/class/net` 与 `statvfs`，不依赖 sysinfo；内存对齐 `free(1)` 的 used 列，磁盘对齐 `df(1)` 的 Used 列
- **macOS**：直接调用 XNU Mach / BSD API（`sysctlbyname`、`host_processor_info`、`host_statistics64`、`getfsstat`、`IFMIB_IFALLDATA`、`proc_listallpids`），零子进程 fork；内存口径对齐活动监视器，APFS 容器卷去重
- 无状态：不写运行期状态文件，不保存跨重启数据，流量累加由 hub 负责
- token 走 `Authorization` 头，不进反向代理的 access log
- 非回环地址默认拒绝明文 `ws://`

## Linux 安装（官方 Hub）

在 hub 的面板添加节点，复制生成的命令在目标 Linux 主机执行：

```bash
curl -fsSL https://your-hub/install.sh | sh -s -- --server https://your-hub --token <token>
```

安装脚本识别 systemd 与 OpenRC，二进制装到 `/opt/monitor/monitor-agent`，token 写入
`/opt/monitor/agent.env`（0600）——和 hub 同一个目录，那台机器上只有这一处要看。

## 手动运行

```bash
monitor-agent --server https://your-hub --token <token>
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `--server` | 必填 | hub 地址，也可用 `MONITOR_SERVER` |
| `--token` | 必填 | 节点 token，也可用 `MONITOR_TOKEN` |
| `--interval` | 1 | 上报间隔（秒），1–3600 |
| `--iface` | 空 | 流量统计的网卡，逗号分隔，也可用 `MONITOR_IFACE`；见下 |
| `--insecure` | 关闭 | 允许向远程非回环 hub 使用明文 `ws://`（仅用于无 TLS 的 `ip:port`） |

### 统计哪些网卡的流量

默认规则是同一份线上的字节只数一次：lo、容器与虚拟机网卡、隧道不计；bond、网桥、VLAN、macvlan
这类叠在别的网卡上的设备也不计，只计它们底下的那块（macOS 默认同样跳过 `lo0`、`utun*`、`awdl*`、`llw*`、`bridge*`、`anpi*` 等虚拟/点对点/隧道接口）。Linux 下除了按名字，还按内核给出的链路类型、`DEVTYPE`、`lower_*` 链接和所属网桥判断，改过名的隧道、网桥，以及挂在网桥上的虚拟机 tap（如 libvirt 的 `vnet0`）和容器 veth 同样认得出。PPPoE 只认 OpenWrt 的 `pppoe-wan`：pppd 拨号的 `ppp0` 默认照计，因为 LTE 拨号时它是唯一的链路，用 pppd 拨 PPPoE 的机器要用 `--iface` 指定。

转发流量的机器（软路由、桥接了软路由的宿主机）上，同一个包会经过两块真网卡，哪块面向运营商只有
使用者知道，这时用 `--iface`：

- `--iface eth1` 或 `--iface pppoe-wan`（macOS 如 `--iface en0`）：只统计列出的网卡，写全名时内置规则不再生效
- `--iface -eth0`（macOS 如 `--iface -en1`）：从本来会计入的网卡里去掉一块（如软路由的 LAN 口），`-` 开头的都是排除，排除优先于列出。
  一批机器都有一块同名的内网网卡时，一条批量命令就能在每台上去掉它
- 只认完整的网卡名，不支持通配

启动时打印一行 `counting traffic on: ...`，列出此刻计入的网卡。所计网卡的集合一旦变化（改了 `--iface`、
网卡增减或被重新归类），上报的 `boot_id` 也跟着变，hub 重新对基线，不会把新旧两组读数之差记成流量。

## 上报字段

`src/collect.rs` 中的 `Facts` 与 `Metrics` 两个 struct 直接序列化为线上 JSON，是字段的权威定义。

- **`Facts`** 连接时上报一次：主机名、系统、内核、架构、虚拟化类型、CPU 型号与核数、内存与磁盘总量、本机 IPv4 / IPv6（每族一个，公网地址优先；IPv6 不取临时地址和已废弃地址）
- **`Metrics`** 每 `--interval` 秒上报：CPU、负载、内存、swap、磁盘、网卡收发速率与内核累计计数器、TCP / UDP 连接数、进程数、运行时间

`net_rx_total` / `net_tx_total` 为所计网卡的内核 lifetime 计数器之和，原样上报；`boot_id` 取自
Linux `/proc/sys/kernel/random/boot_id`（macOS 取自 `kern.boottime` 启动时间戳），后接 `/` 与所计网卡集合的摘要，标明这两个读数在哪段区间内可以相减，
是 hub 判定计数器重新开始的唯一依据，**不要删**。`iface` 回报当前的 `--iface`，供面板显示与预填。

连接 hub 时逐个尝试解析出的地址，除最后一个外每个限 5 秒。网卡上只有内网 IPv4（NAT）时先连 hub 的
IPv4：NAT 的公网地址不在网卡上，hub 只有看到一条 IPv4 连接才知道它。

协议说明见文档站的[架构与协议](https://monitor-document.pages.dev/dev/architecture)。

## 构建与发布

工具链版本由 [`rust-toolchain.toml`](./rust-toolchain.toml) 锁定。

```bash
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets -- -D warnings
```

推送符合 `Cargo.toml` 版本号的 `v*` tag（如 `v1.3.1` 或 `v1.3.1-macos.1`）会触发 [`.github/workflows/release.yml`](./.github/workflows/release.yml)，自动构建并发布以下 4 个目标平台的产物及 `sha256sums.txt`（默认零私钥即可发布；如配置了 `AGENT_SIGNING_KEY` 或 `SIGNING_KEY` secret，则同步生成并验证 `.sig`）：

- `monitor-agent-aarch64-apple-darwin`
- `monitor-agent-x86_64-apple-darwin`
- `monitor-agent-x86_64-unknown-linux-musl`
- `monitor-agent-aarch64-unknown-linux-musl`
- `sha256sums.txt`

## 同步上游更新 / Syncing Upstream

本仓库已将官方仓库配置为 `upstream` remote（`https://github.com/monitor-probe/agent.git`），后续跟进官方更新只需：

```bash
git fetch upstream
git merge upstream/main

# 校验格式、lint、单测与安装脚本语法
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
bash -n install-macos.sh
```

若上游调整了 `Facts` / `Metrics` 协议字段，仅需同步更新 `src/collect_macos.rs` 即可保持双平台一致。

## 许可与致谢

MIT（详见 [`LICENSE`](./LICENSE) 与 [`NOTICE`](./NOTICE)）。
