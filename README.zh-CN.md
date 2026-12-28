# agy-sw

[English](README.md)

在同一台电脑上保存多个 Antigravity CLI 登录，切换账号时无需退出登录。这个独立工具只使用 Python 3.10+ 标准库，切换过程完全离线。只有 `agy-sw update` 会联网访问 GitHub Releases。交互登录由 Google 官方的 `agy` 完成。

## 安装

从仓库安装时任选一条命令。在本地源码目录也可以运行 `python -m pip install .`。

```sh
pipx install git+https://github.com/AfonsoZhang/agy-sw.git
uv tool install git+https://github.com/AfonsoZhang/agy-sw.git
```

Linux、WSL 和 macOS 可以直接下载单文件版本，请确保目标目录在 PATH 中。

```sh
mkdir -p ~/.local/bin && curl -fL https://github.com/AfonsoZhang/agy-sw/releases/latest/download/agy-sw -o ~/.local/bin/agy-sw && chmod 755 ~/.local/bin/agy-sw
```

发布页提供 `SHA256SUMS.txt`。Windows 下载后可用 `py -3 agy-sw` 运行。安装 Python 包后也可通过 `python -m agy_sw` 启动。

## 快速开始

先在 agy 登录个人账号，关闭正在运行的 agy 会话，再执行以下命令。

```sh
agy-sw save personal
agy-sw login work --no-switch
agy-sw ls
agy-sw use work
agy -c
```

在隔离的 agy 会话中完成登录后正常退出。每次切换后用 `agy -c` 重新启动，否则旧进程可能继续使用或写回旧令牌。共享账号时切勿用 `/logout` 切换，它可能使其他会话的凭据失效。

| 命令 | 功能 |
|---|---|
| `agy-sw`、`ls`、`list` | 列出快照，星号表示当前账号 |
| `current` | 显示当前账号 |
| `save [alias]`、`add [alias]` | 保存当前凭据。重新登录时，若邮箱非空且邮箱、认证方式和项目均相同，自动替换旧快照，默认保留原别名 |
| `protect [--dry-run]` | 预览、迁移或复核保存在系统凭据库里的快照 |
| `dedup [--dry-run]` | 合并已有的重复账号。加上 `--dry-run` 可预览将保留和移除的账号 ID |
| `update [--check]` | 检查新版本。省略 `--check` 时，单文件版按发布页的 `SHA256SUMS.txt` 校验后更新，包安装版显示升级命令 |
| `login [alias] [--no-switch]` | 交互登录并导入账号，指定选项可保持原账号 |
| `use TARGET`、`switch TARGET`、`agy-sw ALIAS` | 按别名、账号 ID 或唯一邮箱切换 |
| `s`、`-`、`toggle` | 两个账号间切换，更多账号时返回上一个 |
| `alias TARGET NAME` | 设置别名 |
| `rm TARGET`、`remove TARGET` | 删除快照，保留当前登录 |
| `doctor` | 检查凭据、存储目录权限和 agy 进程 |
| `version`、`--version`、`-V` | 查看版本 |

`ls`、`current`、`doctor`、`dedup`、`protect` 和 `update` 支持 `--json`，各命令支持 `--help`。

## 存储与安全

| 平台 | 系统凭据后端 |
|---|---|
| Linux / WSL | 有会话 D-Bus 和 `secret-tool` 时使用 Secret Service，无桌面环境可使用文件 |
| macOS | 通过 `security` 访问钥匙串的通用密码，兼容 base64 和旧版十六进制编码 |
| Windows | 使用 Windows 凭据管理器的 `gemini:antigravity` 通用凭据，保存原始 UTF-8 字节 |

工具优先读取系统凭据，其次读取 `~/.gemini/antigravity-cli/antigravity-oauth-token`。读取时会同步当前账号刷新后的令牌，登录和切换前会备份尚未登记的账号。macOS 和 Windows 上超长凭据会先压缩 JSON，仍超限时清理旧系统凭据并回退到文件。GCP 项目和区域随账号切换。

### 保护已保存的账号

默认的文件快照含**明文刷新令牌**。从 0.3.0 起可以手动开启保护。升级不会自动迁移已有快照。迁移前请用 `agy-sw --version` 确认版本并退出 agy。若旧账号别名恰好是 `protect`，请先用 `agy-sw alias TARGET NEW_NAME` 改名。

```sh
agy-sw protect --dry-run --json
agy-sw protect --json
agy-sw protect --json
agy-sw doctor --json
```

预览会检查快照和系统凭据库的可访问性。第一次执行迁移，会在 `agy-sw.snapshot.v1` 下写入独立条目，逐字节读回验证，再原子替换登记表。只有与新条目一致的旧文件才会移除。第二次运行会复核全部快照，成功时 `migrated` 为 0。空目录也可在第一次保存前启用。`doctor` 的 `snapshot_storage` 显示存储方式，`snapshot_cleanup_pending` 显示是否有待清理记录。

本地登记表保留邮箱、别名、项目、账号 ID 和随机引用。后续保存、刷新与去重沿用同一存储方式。长凭据会分段存放，单个快照最多接受 98,272 字节。保护能力来自系统凭据库，Base64 只用于传输。请保留同一系统用户和凭据库的访问权，仅凭登记表无法在另一台机器上恢复登录。

- 写入或验证阶段失败，登记表切换前仍可保留旧文件。恢复凭据库访问后，重新运行 `agy-sw protect`。待清理期间会阻止常规操作，保留 `snapshot-pending.json` 供恢复使用。
- 登记表切换后若清理中断，重试会核对新条目，再处理遗留副本。异常、多余或已变化的文件会保留，需单独核查。文件移除不会清除历史备份，也无法保证磁盘上的旧内容不可恢复。
- 已迁移的目录请只用支持 `protect` 的新版客户端。旧客户端可能重新写入明文。系统凭据库不可用时，已保护的快照不会回退到文件。目录仍应保密。POSIX 权限为目录 0700、文件 0600，Windows 继承用户目录 ACL。

保护范围限于已保存的快照。agy 自身的当前登录文件与回退逻辑保持原样。JWT 声明只用于本地识别账号，未经签名验证。工具不会联网查询配额，也不会修改安装 ID。

各平台接口可参阅 [Secret Service](https://manpages.debian.org/unstable/libsecret-tools/secret-tool.1.en.html)、[macOS 钥匙串](https://developer.apple.com/documentation/security/keychain-services) 和 [Windows 凭据管理器](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw)。

`AGY_SW_HOME` 指定快照目录，默认取 `$XDG_CONFIG_HOME/agy-sw` 或 `~/.config/agy-sw`；Windows 优先取 `%APPDATA%\agy-sw`。`AGY_SW_AGY_DIR` 指定 agy 的凭据目录，`AGY_SW_AGY_BIN` 指定登录程序。`AGY_SW_SKIP_PROC_CHECK=1` 跳过进程检查。`AGY_SW_NO_KEYRING=1` 禁用系统凭据库，已保护的快照会暂时不可用，独立运行的 agy 仍可能读取系统凭据。macOS 和 Windows 的隔离登录需要访问系统凭据，以便在取消登录或指定 `--no-switch` 时恢复原值。

### 测试

`python -m unittest discover -s tests -v` 使用合成账号。Linux 可另跑 `python3 scripts/check_secret_service.py`，依赖 `dbus-run-session`、`gdbus`、`gnome-keyring-daemon` 和 `secret-tool`。脚本新建临时用户目录与私有会话总线，核对服务进程后，跨进程验证单文件版的迁移、切换和清理。
