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
| `dedup [--dry-run]` | 合并已有的重复账号。加上 `--dry-run` 可预览将保留和移除的账号 ID |
| `update [--check]` | 检查新版本。省略 `--check` 时，单文件版按发布页的 `SHA256SUMS.txt` 校验后更新，包安装版显示升级命令 |
| `login [alias] [--no-switch]` | 交互登录并导入账号，指定选项可保持原账号 |
| `use TARGET`、`switch TARGET`、`agy-sw ALIAS` | 按别名、账号 ID 或唯一邮箱切换 |
| `s`、`-`、`toggle` | 两个账号间切换，更多账号时返回上一个 |
| `alias TARGET NAME` | 设置别名 |
| `rm TARGET`、`remove TARGET` | 删除快照，保留当前登录 |
| `doctor` | 检查凭据、存储目录权限和 agy 进程 |
| `version`、`--version`、`-V` | 查看版本 |

`ls`、`current`、`doctor`、`dedup` 和 `update` 支持 `--json`，各命令支持 `--help`。

## 存储与安全

| 平台 | 系统凭据后端 |
|---|---|
| Linux / WSL | 有会话 D-Bus 和 `secret-tool` 时使用 Secret Service，无桌面环境可使用文件 |
| macOS | 通过 `security` 访问钥匙串的通用密码，兼容 base64 和旧版十六进制编码 |
| Windows | 使用 Windows 凭据管理器的 `gemini:antigravity` 通用凭据，保存原始 UTF-8 字节 |

工具优先读取系统凭据，其次读取 `~/.gemini/antigravity-cli/antigravity-oauth-token`。读取时会同步当前账号刷新后的令牌，登录和切换前会备份尚未登记的账号。macOS 和 Windows 上超长凭据会先压缩 JSON，仍超限时清理旧系统凭据并回退到文件。GCP 项目和区域随账号切换。

**快照含明文刷新令牌。** 请勿放入共享目录或他人可访问的备份。POSIX 上私有目录权限为 0700，文件为 0600；Windows 继承用户目录 ACL。JWT 声明仅用于本地识别账号，未经签名验证。工具不会联网查询配额，也不会修改安装 ID。

`AGY_SW_HOME` 指定快照目录，默认取 `$XDG_CONFIG_HOME/agy-sw` 或 `~/.config/agy-sw`；Windows 优先取 `%APPDATA%\agy-sw`。`AGY_SW_AGY_DIR` 指定 agy 的凭据目录，`AGY_SW_AGY_BIN` 指定登录程序。`AGY_SW_SKIP_PROC_CHECK=1` 跳过进程检查。`AGY_SW_NO_KEYRING=1` 让切换工具只访问文件，独立运行的 agy 仍可能读取系统凭据。macOS 和 Windows 的隔离登录需要访问系统凭据，以便在取消登录或指定 `--no-switch` 时恢复原值。
