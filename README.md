# monitor-agent-macos

基于官方 [`monitor-probe/agent`](https://github.com/monitor-probe/agent)（当前同步至 **`v1.3.1`**）持续同步维护的原生 **macOS** 探针，采用纯 Rust 编写，单文件无运行时依赖，通过 WebSocket 上报本机指标。

**100% 协议兼容官方原版 [`monitor-probe/monitor`](https://github.com/monitor-probe/monitor) Hub**——无需修改或自建 Hub，在官方面板添加节点后直接安装接入即可。

---

## 核心亮点

- **纯原生零 `fork` 采集**：全部指标直接通过 XNU Mach / BSD 系统调用读取（`sysctlbyname`、`host_processor_info`、`host_statistics64`、`getfsstat`、`IFMIB_IFALLDATA`、`proc_listallpids`），每轮采集不派生任何外部子进程，单轮耗时 `< 0.2 ms`，常驻内存仅数 MB
- **Apple Silicon & Intel 双架构**：Release 原生提供 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 两个二进制（最低支持 macOS 11.0+），安装脚本自动识别本机架构
- **精准的 macOS 系统指标**：
  - **CPU / 负载**：基于 `host_processor_info` 计算真实繁忙率（避开 `host_statistics` 32 位计数器溢出陷阱），配合 `getloadavg` 上报 1/5/15 分钟负载
  - **内存 / Swap**：对齐「活动监视器」口径，通过 `host_statistics64` 与 `vm.swapusage` 精准统计已用内存与交换分区
  - **APFS 磁盘**：基于 `getfsstat` 读取挂载点并按 APFS 容器自动去重，避免多卷重复叠加容量
  - **64 位网卡流量**：基于 `IFMIB_IFALLDATA` 读取 64 位收发计数器，默认过滤 `lo0`、`utun*`、`awdl*`、`llw*`、`bridge*`、`anpi*` 等虚拟/隧道接口；`boot_id` 由 `kern.boottime` 与所计网卡集合生成
  - **连接与进程**：原生统计 TCP/UDP 连接数与 `proc_listallpids` 进程数，并过滤 IPv6 临时/废弃地址
- **完整上游协议能力**：支持 `capabilities.sticky` 差分上报、NAT 场景 `/api/agent/echo` 出口探测、Hub 下发 TCP Ping 探测、Token 仅走 `Authorization` 请求头、非回环地址默认拒绝明文 `ws://`
- **免 `sudo` LaunchAgent 托管**：以当前用户权限运行，凭据单独保存在 `0600` 权限的 `~/monitor-agent/agent.env`（不写入 `.plist`），支持开机自启、异常拉起与升级失败自动回滚
- **下载安全校验**：在线安装默认校验 Release 的 `sha256sums.txt`（`shasum -a 256`）以及 64 位 Mach-O 魔数（`cffaedfe`）与目标 CPU 架构（`arm64` / `x86_64`）；同时支持显式 `--sha256`、可选 Ed25519 `.sig`（`--pubkey`）及 `--binary` 离线安装

---

## 快速安装（免 `sudo`）

> 请在普通用户终端执行，**不要加 `sudo`**。

### 1. 使用节点 Token 安装

在官方 Hub 面板新增节点获取 `token` 后运行（推荐通过环境变量 `MONITOR_TOKEN` 传入，避免凭据暴露在 Shell 历史与进程列表 `ps aux` 中）：

```bash
# 1) 交互读入 Token（不回显、不写入 Shell 历史与 ps aux）
printf 'MONITOR_TOKEN: '; IFS= read -r -s MONITOR_TOKEN; printf '\n'; export MONITOR_TOKEN

# 2) 执行安装并清除当前会话环境变量
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- \
  --server https://your-hub
unset MONITOR_TOKEN
```

> 亦支持通过 `--token <TOKEN>` 参数直接传入（不建议在多用户主机或共享终端中使用）。

### 2. 使用批量注册密钥安装（`MONITOR_REGISTER_KEY` / `--register-key`）

直接调用官方 Hub 的 `POST /api/agent/register` 接口自动注册节点并启动（批量注册密钥权限较高，强烈建议通过环境变量 `MONITOR_REGISTER_KEY` 传入）：

```bash
# 1) 交互读入批量注册密钥（不回显、不写入 Shell 历史与 ps aux）
printf 'MONITOR_REGISTER_KEY: '; IFS= read -r -s MONITOR_REGISTER_KEY; printf '\n'; export MONITOR_REGISTER_KEY

# 2) 执行安装并清除当前会话环境变量
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- \
  --server https://your-hub --name "My Mac"
unset MONITOR_REGISTER_KEY
```

> 亦支持通过 `--register-key <KEY>` 参数传入。

---

## 状态查看、升级、卸载与日志

```bash
# 查看 LaunchAgent 运行状态、配置摘要与最近日志
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --status

# 原地升级（自动复用 ~/monitor-agent/agent.env 中的 Hub 地址、Token 与参数）
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --upgrade

# 卸载 LaunchAgent 与 ~/monitor-agent/（默认保留日志并提示路径）
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- --uninstall

# 实时查看运行日志
tail -f ~/Library/Logs/monitor-agent.log
```

### 部署文件位置

| 路径 | 权限 | 说明 |
|---|---|---|
| `~/monitor-agent/monitor-agent` | `0755` | macOS 原生二进制 |
| `~/monitor-agent/agent.env` | `0600` | Hub 地址、Token 与启动参数 |
| `~/monitor-agent/run.sh` | `0755` | 绝对路径启动脚本（不依赖 `launchd` 默认 `PATH`） |
| `~/Library/LaunchAgents/com.monitor.agent.plist` | `0644` | 用户态 LaunchAgent 配置（`RunAtLoad` / `KeepAlive` / `ProcessType=Background`） |
| `~/Library/Logs/monitor-agent.log` | `0600` | 标准输出与错误日志 |

---

## 常用参数

### 核心运行参数（`install-macos.sh` 与手动运行 `monitor-agent` 通用）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--server <url>` | 必填 | Hub 地址，如 `https://your-hub`（也支持环境变量 `MONITOR_SERVER`） |
| `--token <token>` | 必填* | Hub 面板生成的节点 Token（推荐通过环境变量 `MONITOR_TOKEN` 传入，避免暴露在 Shell 历史与 `ps aux` 中） |
| `--interval <secs>` | `1` | 上报间隔秒数，范围 `1–3600` |
| `--iface <list>` | 自动 | 指定或排除统计流量的完整网卡名（逗号分隔，也支持 `MONITOR_IFACE`）：<br>• `--iface en0`：仅统计 `en0`<br>• `--iface -en1`：从默认统计集合中排除 `en1` |
| `--insecure` | 关闭 | 允许向非回环地址的远程 Hub 使用明文 `http://` / `ws://`（仅限无 TLS 的内网/IP 端口场景） |

> \*使用 `install-macos.sh` 时可用环境变量 `MONITOR_REGISTER_KEY` 或参数 `--register-key <key>`（可配合 `--name <name>`）替代 Token。

### 安装脚本扩展参数

| 参数 | 说明 |
|---|---|
| `--register-key <key>` | 批量注册密钥（兼容别名 `--register`，推荐通过环境变量 `MONITOR_REGISTER_KEY` 传入），配合 `--name <name>` 指定节点名 |
| `--version <tag\|latest>` | 指定安装的 Release tag，默认 `latest` |
| `--repo <owner/repo>` | 自定义 GitHub Releases 仓库，默认 `Fanlzx/monitor-agent-macos` |
| `--binary <path>` | 使用本地 macOS 二进制离线安装 |
| `--sha256 <hex>` | 显式校验 64 位 SHA-256 摘要（在线安装默认校验 Release 的 `sha256sums.txt`） |
| `--pubkey <path_or_b64>` | 可选 Ed25519 公钥，额外校验 `.sig` 签名 |
| `--status` / `--upgrade` / `--uninstall` | 查看状态 / 原地升级 / 卸载 |

### 手动前台运行

```bash
# 1) 交互读入 Token（避免凭据暴露在 Shell 历史与 ps aux 中）
printf 'MONITOR_TOKEN: '; IFS= read -r -s MONITOR_TOKEN; printf '\n'; export MONITOR_TOKEN

# 2) 前台启动
./monitor-agent --server https://your-hub --interval 1
unset MONITOR_TOKEN
```

启动时会打印 `counting traffic on: ...`，便于确认实际计入流量的网卡集合。

---

## 安全说明

- **零私钥模式的校验边界**：默认发布流程采用零私钥模式，`sha256sums.txt` 与二进制同源托管于 GitHub Releases，可防传输损坏及重定向降级，但**无法防御 GitHub 账号或 Release 资产被同源篡改**。
  - **构建溯源证明**：正式 Release 会通过 GitHub Build Provenance Attestation 为两个 macOS 二进制生成原生 SLSA 构建溯源证明，下载后可使用 `gh attestation verify <binary> --owner Fanlzx` 核验。
  - **高安全场景建议**：安装脚本与二进制均建议固定到具体 Release tag / commit SHA，并显式传入 `--sha256 <hex>`（或下载审计后使用 `--binary` 离线安装）；如需独立离线信任根，可自行配置受保护的 GitHub `environment` 与 Ed25519 签名私钥，并在安装时通过 `--pubkey` 强制校验 `.sig`。
- **凭据最小暴露**：优先使用环境变量 `MONITOR_TOKEN` / `MONITOR_REGISTER_KEY` 传递凭据，避免 Token 或批量注册密钥残留在 Shell 历史文件及 `ps aux` 进程参数中。
- **Hub 信任边界**：探针会按已连接 Hub 下发的 `ping.tasks` 执行 TCP 连通性探测且不对目标网段做额外隔离，**请仅连接可信的自建 Hub**，切勿接入不可信或公用第三方 Hub，以防被用于探测本机服务或内网端口。
- **TLS 校验说明**：二进制内置 `rustls` 与 `webpki-roots` 且不提供跳过 `wss://` 证书校验的开关，默认不信任 macOS 系统钥匙串中手动导入的企业自签 CA。

---

## 本地构建

工具链版本由 [`rust-toolchain.toml`](./rust-toolchain.toml) 锁定。

```bash
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets -- -D warnings
```

---

## 同步上游与致谢

### 上游同步机制

为确保能够持续、低成本跟进官方新特性与协议演进，本仓库**完整保留了上游 `monitor-probe/agent` 的 Git 历史以及源码内的 Linux/macOS 跨平台条件编译隔离**（CI 同时维护 Linux 端到端回归与 macOS 检查，对外 Release 仅发布 macOS 双架构二进制）。后续同步官方更新只需执行：

```bash
git fetch upstream
git merge upstream/main

cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
bash -n install-macos.sh
shellcheck install-macos.sh
```

### 致谢与许可

- 感谢 [`monitor-probe/agent`](https://github.com/monitor-probe/agent)（`@stqfdyr`）提供精炼高效的上游代码与官方监控协议；
- 感谢 [`plutolujh/monitor-macOS`](https://github.com/plutolujh/monitor-macOS)（`@plutolujh`）在 macOS `kern.boottime` `boot_id` 构造、LaunchAgent 用户态部署布局与 Darwin 打包约定上的设计参考。

本项目采用 **MIT License** 开源，详见 [`LICENSE`](./LICENSE) 与 [`NOTICE`](./NOTICE)。
