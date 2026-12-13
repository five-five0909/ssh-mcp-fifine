# ssh-mcp-fifine

跨平台 SSH MCP 服务（AsyncSSH + FastMCP）。所有服务器写在一个本地 `servers.json` 里，Claude Code、Codex、Cursor 等 Agent 共用同一份配置，密码和私钥由服务端读取，Agent 只需要说服务器名。

- 本服务可运行在 **Windows / Linux / macOS**（含 WSL）
- 远程目标支持 **Linux / macOS / 其他 POSIX / Windows OpenSSH**（PowerShell 与 cmd）
- 认证：明文密码、`password_env` 环境变量、私钥文件、内联私钥、ssh-agent，可叠加；支持跳板机链、ProxyCommand
- 两种运行方式：**stdio**（每个 Agent 各起一个进程）和 **HTTP 共享服务**（一个常驻进程，多个 Agent 连接，共享连接池、终端会话和隧道，强制令牌认证）

## 20 个工具

| 工具 | 作用 |
|---|---|
| `ssh_servers` | list / info / test / reload / disconnect |
| `ssh_exec` | 执行命令：cwd、env、sudo（自动填密码）、stdin、超时、PTY、输出首尾截断 |
| `ssh_batch` | 多台并行执行，目标可写 `group:x`、`tag:x`、`all` |
| `ssh_job` | 后台长任务 start / status（可等待）/ output / kill / list / remove，状态存远程，换 Agent 也能查 |
| `ssh_shell` | 持久交互终端（REPL、conda activate 等），支持 `until` 正则和特殊按键 |
| `ssh_file_read` | 按字节、按行、末尾 N 行读，带行号，二进制 base64 |
| `ssh_file_write` | SFTP 写入，原子替换、备份、权限、追加、仅创建、sudo 写 root 文件 |
| `ssh_file_edit` | old_string → new_string 精确替换，返回 diff，可 dry_run |
| `ssh_fs` | ls / stat / exists / realpath / find / mkdir / touch / rm / mv / cp / chmod / chown |
| `ssh_grep` | 远程递归搜索（rg → grep → Select-String） |
| `ssh_upload` / `ssh_download` | 文件或目录传输，排除规则，sha256 / 大小校验，进度上报 |
| `ssh_sync` | 目录增量同步（大小 + mtime），可删除多余文件、dry_run |
| `ssh_tunnel` | 本地 / 远程端口转发、SOCKS5 动态代理 |
| `ssh_sys` | snapshot / processes / kill / ports / disk / gpu |
| `ssh_service` | systemd（Linux）与 Windows 服务管理，status 附带日志 |
| `ssh_docker` | docker / podman 的 ps、logs、exec、inspect、启停等 |
| `ssh_log` | 文件（支持通配符与 .gz）/ journal / 容器日志的 tail 与搜索 |
| `ssh_audit` | 安全基线（SSH、防火墙、更新、账户等）与 TLS 证书到期检查 |
| `ssh_history` | 查询本机审计日志，记录所有 Agent 通过本服务做过的操作 |

命令**直接执行**，不做黑白名单拦截。唯一的保护是 `ssh_fs rm` 拒绝删除 `/`、盘符根和家目录本身。

## 安装

需要 Python ≥ 3.11 和 [uv](https://docs.astral.sh/uv/)。

```bash
# 直接从 GitHub 装成全局命令（Windows / macOS / Linux 通用）
uv tool install git+https://github.com/five-five0909/ssh-mcp-fifine

# 或者克隆后在项目目录内
git clone https://github.com/five-five0909/ssh-mcp-fifine
cd ssh-mcp-fifine && uv sync
uv run ssh-mcp-fifine --help
```

不想全局安装也可以用 `uvx --from git+https://github.com/five-five0909/ssh-mcp-fifine ssh-mcp-fifine ...` 直接运行，注册 MCP 时 `command` 写 `uvx`，`args` 写其余部分。

## 快速开始

```bash
ssh-mcp-fifine init                                   # 1. 生成 ~/.ssh-mcp/servers.json
# 2. 编辑 servers.json，填入你的服务器
ssh-mcp-fifine test                                   # 3. 测试连通性
ssh-mcp-fifine print-config --client claude           # 4. 打印注册命令，复制执行
```

## 配置文件

### 路径（注册 MCP 时可以指定）

优先级：`--config 路径` > 环境变量 `SSH_MCP_CONFIG` > 默认 `~/.ssh-mcp/servers.json`

| 系统 | 默认位置 |
|---|---|
| Linux / macOS | `~/.ssh-mcp/servers.json` |
| Windows | `C:\Users\<你>\.ssh-mcp\servers.json` |
| WSL | WSL 自己的 `~/.ssh-mcp/servers.json`（与 Windows 不是同一个家目录） |

**WSL 与 Windows 共用一份**：把 WSL 里的 `SSH_MCP_CONFIG` 指向 `/mnt/c/Users/<你>/.ssh-mcp/servers.json`。私钥路径不同时，`key` 可以写成 `{"windows": "C:/Users/me/.ssh/id_ed25519", "posix": "~/.ssh/id_ed25519"}`，或者直接用 `key_data` 内联私钥。

### 生成与检查

```bash
ssh-mcp-fifine init              # 生成示例配置，权限 600，自动生成随机 HTTP 令牌
ssh-mcp-fifine doctor            # 检查路径、权限、语法、私钥是否存在、令牌
ssh-mcp-fifine list              # 列出服务器（不显示密码）
ssh-mcp-fifine test              # 测试全部；也可 test web1 group:lab tag:gpu
```

### 格式

JSON，允许 `//` 注释和尾随逗号。文件修改后自动热加载；改错了会保留上一份有效配置，错误信息在 `ssh_servers list` 里给出。

```jsonc
{
  "version": 1,
  "defaults": { "port": 22, "known_hosts": "auto-update", "command_timeout": 600 },
  "servers": {
    "gpu1": {
      "host": "10.0.0.8", "username": "ubuntu",
      "password": "明文密码",
      "sudo_password": "sudo 密码",          // 不填则 sudo 用 -n，免密 sudo 才能成功
      "tags": ["gpu"], "description": "训练机"
    },
    "prod": {
      "host": "example.com", "username": "root",
      "key": "~/.ssh/id_ed25519", "passphrase": "私钥口令（可选）"
    },
    "inner": { "host": "192.168.0.5", "username": "app", "password": "...", "jump": "prod" },
    "win": { "host": "192.168.1.20", "username": "Administrator", "password": "...", "os": "windows" }
  },
  "groups": { "train": ["gpu1", "inner"] },
  "http": { "host": "127.0.0.1", "port": 8765, "path": "/mcp", "token": "init 自动生成" },
  "audit": { "enabled": true }      // 审计日志默认在配置文件同目录 audit.jsonl
}
```

服务器字段：

| 字段 | 说明 |
|---|---|
| `host` `port` `username` | 地址 |
| `password` / `password_env` | 明文密码 / 从环境变量读取 |
| `key` / `key_data` / `passphrase` | 私钥路径（可按平台写 dict）/ 内联私钥 / 口令 |
| `agent` | `true` 时同时使用 ssh-agent |
| `sudo_password` | sudo 密码，通过 stdin 传入，不会出现在命令行 |
| `jump` | 跳板机，填另一台服务器的名字，可多级 |
| `proxy_command` | 例如 `cloudflared access ssh --hostname %h` |
| `known_hosts` | `strict`（只认已记录的）/ `accept-new`（首次记录、之后变化即拒绝）/ `auto-update`（默认，首次记录；变化时自动更新记录并在 stderr 警告）/ `off`（不校验） |
| `os` / `shell` | 默认自动探测；Windows 目标可写 `"os": "windows"`，`shell` 可选 `powershell` / `cmd` |
| `encoding` | 远程输出编码，Windows 中文环境自动回退 gbk |
| `default_cwd` / `env` | 默认工作目录 / 环境变量 |
| `connect_timeout` `keepalive_interval` `command_timeout` `max_output` | 超时与输出上限 |
| `tags` `description` | 便于筛选和让 Agent 理解用途 |

主机指纹记在 `~/.ssh-mcp/known_hosts`，也会读取 `~/.ssh/known_hosts`。

所有输出和审计日志里，配置中出现过的密码、口令、sudo 密码、内联私钥和 HTTP 令牌都会被替换为 `***`。

## 注册到 Agent

`print-config` 会根据本机实际路径打印可以直接粘贴的配置：

```bash
ssh-mcp-fifine print-config --client claude      # Claude Code 命令
ssh-mcp-fifine print-config --client json        # Cursor / Claude Desktop / 其他 mcpServers JSON
ssh-mcp-fifine print-config --client codex       # Codex config.toml
ssh-mcp-fifine -c D:/cfg/servers.json print-config   # 带上自定义配置路径
```

stdio 示例：

```bash
claude mcp add --scope user ssh-mcp-fifine -- ssh-mcp-fifine --config ~/.ssh-mcp/servers.json
```

```json
{ "mcpServers": { "ssh-mcp-fifine": {
    "command": "ssh-mcp-fifine",
    "args": ["--config", "C:/Users/me/.ssh-mcp/servers.json"] } } }
```

```toml
[mcp_servers.ssh-mcp-fifine]
command = "ssh-mcp-fifine"
args = ["--config", "/home/me/.ssh-mcp/servers.json"]
```

不想写 `--config` 时，在 `env` 中设置 `SSH_MCP_CONFIG` 也可以。

## HTTP 共享服务模式

一个常驻进程服务所有 Agent：连接只建立一次，`ssh_shell` 会话和 `ssh_tunnel` 隧道在 Agent 之间共享，也不会随某个 Agent 会话结束而关闭。

```bash
ssh-mcp-fifine serve --transport http            # 默认 127.0.0.1:8765/mcp
ssh-mcp-fifine serve -t http --port 9000 --token xxx
```

- **必须有令牌**：取自 `--token`、环境变量 `SSH_MCP_TOKEN` 或配置 `http.token`，都没有时拒绝启动。客户端需要带 `Authorization: Bearer <token>` 请求头。
- 默认只监听 127.0.0.1。改成 `0.0.0.0` 会提示风险，请配合防火墙使用。
- 客户端配置：`ssh-mcp-fifine print-config --client claude --mode http`（加 `--show-token` 显示令牌）。

开机自启需要自己配置，本工具不会自动安装任何服务。参考做法：

- **Linux（systemd 用户服务）** `~/.config/systemd/user/ssh-mcp-fifine.service`：
  ```ini
  [Service]
  ExecStart=%h/.local/bin/ssh-mcp-fifine serve --transport http
  Restart=on-failure
  [Install]
  WantedBy=default.target
  ```
  然后 `systemctl --user enable --now ssh-mcp-fifine`
- **macOS**：launchd plist（`~/Library/LaunchAgents/`），`ProgramArguments` 填同样的命令
- **Windows**：任务计划程序，触发器选“登录时”，操作为 `ssh-mcp-fifine.exe serve --transport http`

## 安全提示

- `servers.json` 含明文密码。POSIX 下请保持 `chmod 600`（`init` 默认如此，`doctor` 会检查）；Windows 下放在自己的用户目录。
- 不要把 `servers.json`、`audit.jsonl` 提交到仓库（`.gitignore` 已排除）。
- 命令不做任何拦截（包括 `rm` 根目录/家目录），默认超时 600 秒、`command_timeout: 0` 为不限时。Agent 能做的事等同于配置里那个账号能做的事。生产机建议使用权限受限的账号。

## 测试情况

已在 Linux（WSL2）上用两台 OpenSSH 容器做过端到端测试：一台用密钥登录并作跳板机，另一台用密码登录且只能经跳板机访问。20 个工具共 96 项检查全部通过，覆盖 sudo 密码注入、密码打码、后台任务、交互终端、文件读写与编辑、上传下载同步、端口转发、日志、基线和 TLS 等。另外验证了 stdio 和 HTTP 两种传输方式，HTTP 不带令牌或令牌错误时返回 401。

**尚未实测**：Windows / macOS 作为远程目标（PowerShell 脚本、CIM 进程创建、`C:/` SFTP 路径、macOS 的 vm_stat 和 stat 差异），本服务运行在原生 Windows 和 macOS 上的情况，以及 systemd 和 docker 的实际操作（测试容器里没有这两样）。
