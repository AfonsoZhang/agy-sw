# agy-sw

[简体中文](README.zh-CN.md)

Keep multiple Antigravity CLI logins on one computer and switch without signing out.
`agy-sw` is an independent, auditable Python 3.10+ tool with zero runtime dependencies.
All switching commands work offline. Only `agy-sw update` contacts GitHub Releases. Interactive sign-in runs Google's official `agy` client.

## Install

Install from the repository with either command, or use `python -m pip install .` from a checkout.

```sh
pipx install git+https://github.com/AfonsoZhang/agy-sw.git
uv tool install git+https://github.com/AfonsoZhang/agy-sw.git
```

For a single Python file on macOS, Linux or WSL, download the release asset into a directory on your PATH.

```sh
mkdir -p ~/.local/bin && curl -fL https://github.com/AfonsoZhang/agy-sw/releases/latest/download/agy-sw -o ~/.local/bin/agy-sw && chmod 755 ~/.local/bin/agy-sw
```

Releases include `SHA256SUMS.txt`. On Windows, run the downloaded file with `py -3 agy-sw`.
A package installation also supports `python -m agy_sw`.

## Quick start

Close running agy sessions. After signing in once in agy, run:

```sh
agy-sw save personal
agy-sw login work --no-switch
agy-sw ls
agy-sw use work
agy -c
```

During `login`, complete sign-in and exit the isolated agy session normally. After each switch, restart agy with `agy -c`. A running process can retain or rewrite the previous token. On shared accounts, never use `/logout` to switch. It can invalidate credentials other sessions depend on.

| Command | Effect |
|---|---|
| `agy-sw`, `ls`, `list` | List snapshots. An asterisk marks the active identity. |
| `current` | Identify the live account. |
| `save [alias]`, `add [alias]` | Save the live account. A re-login with the same non-empty email, auth method and project replaces the old snapshot and keeps its alias by default. |
| `protect [--dry-run]` | Preview, migrate or verify saved snapshots in the OS keyring. |
| `dedup [--dry-run]` | Merge existing duplicates. Preview the kept and removed account IDs with `--dry-run`. |
| `update [--check]` | Check for a release. Omit `--check` to install a standalone update verified against `SHA256SUMS.txt`, or show upgrade commands for a package install. |
| `login [alias] [--no-switch]` | Sign in interactively and import the result. The flag keeps the current login active. |
| `use TARGET`, `switch TARGET`, `agy-sw ALIAS` | Select an alias, account ID or unique email. Use the ID for ambiguous emails. |
| `s`, `-`, `toggle` | Switch to the other account, or the previous one with three or more. |
| `alias TARGET NAME` | Rename a snapshot. |
| `rm TARGET`, `remove TARGET` | Remove the snapshot and keep the live login. |
| `doctor` | Inspect backend, credential identities, store mode and running processes. |
| `version`, `--version`, `-V` | Print the installed version. |

Append `--json` to `ls`, `current`, `doctor`, `dedup`, `protect` or `update`. Each command has `--help`.

## Credential storage

| Platform | Backend for gemini / antigravity |
|---|---|
| Linux / WSL | Secret Service through `secret-tool` with a session D-Bus. Headless installations use the token file. |
| macOS | Keychain generic password via `security`. Reads legacy hex and base64 encodings. |
| Windows | Generic Windows credential named `gemini:antigravity`, containing raw UTF-8. |

The live file is `~/.gemini/antigravity-cli/antigravity-oauth-token`. A valid keyring entry takes precedence. Reads sync a refreshed credential into its saved snapshot. Switching and login back up an unregistered active account first. On macOS and Windows, oversized credentials are compacted. If still too large, the stale keyring entry is cleared and agy can read the file. GCP project and location follow the selected account.

### Protect saved snapshots

By default, saved files contain **plaintext refresh tokens**. Version 0.3.0 adds optional protection. Upgrading alone leaves your snapshots in place. Check `agy-sw --version` and close agy before migrating. If you used `protect` as an alias, rename it with `agy-sw alias TARGET NEW_NAME` first.

```sh
agy-sw protect --dry-run --json
agy-sw protect --json
agy-sw protect --json
agy-sw doctor --json
```

The preview checks the account files and keyring access without migrating. The first real run writes new entries under `agy-sw.snapshot.v1`, reads back every byte, then atomically replaces the registry. Only verified, unchanged originals are removed. A second run verifies saved entries and reports `migrated: 0`. An empty store can opt in before its first save. `doctor` reports `snapshot_storage` and `snapshot_cleanup_pending`.

The registry keeps email, project, alias, account ID and random references. New saves, refreshes and duplicate merges use this storage until the store is retired. Large values use multiple entries, up to 98,272 bytes of input per saved account. The OS credential store provides protection. Base64 only transports the bytes. Keep the registry private and retain access to the same OS profile and keyring. A copy of the registry alone cannot restore a login.

- If writing or verification fails before the registry change, the originals remain authoritative. Restore keyring access and retry `agy-sw protect`. A pending cleanup blocks normal commands. Leave `snapshot-pending.json` in place until the retry succeeds.
- After the registry change, retries verify the new entries and finish removing stale copies. Unexpected, mismatched or changed files are preserved for manual inspection. Normal deletion does not erase old backups or guarantee secure erasure on disk.
- Use a client with `protect` support for this store. Older clients may write plaintext again. Disabling the keyring cannot switch protected snapshots back to file mode. Keep the store out of shared folders. POSIX directories and files use modes 0700 and 0600. Windows relies on inherited profile ACLs.

This option covers saved accounts only. The live agy token file and its platform fallback remain unchanged. JWT claims are unverified local identity hints. Switching preserves the installation ID and never queries quota endpoints.

Platform references include [Secret Service](https://manpages.debian.org/unstable/libsecret-tools/secret-tool.1.en.html), [Keychain Services](https://developer.apple.com/documentation/security/keychain-services), and [Windows credentials](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw).

| Environment variable | Purpose |
|---|---|
| `AGY_SW_HOME` | Override the store (default `$XDG_CONFIG_HOME/agy-sw`, otherwise `~/.config/agy-sw`; Windows prefers `%APPDATA%\agy-sw`). |
| `AGY_SW_AGY_DIR` | Override the live agy directory. |
| `AGY_SW_AGY_BIN` | Select the official agy executable for login. |
| `AGY_SW_NO_KEYRING=1` | Disable keyring access. Protected snapshots will be unavailable. A separate agy process can still prefer its OS keyring. |
| `AGY_SW_SKIP_PROC_CHECK=1` | Skip the running-process check. |

Isolated login on macOS and Windows needs keyring access to restore the original entry on cancellation or `--no-switch`. External programs can modify credentials independently of the switcher's lock.

## Develop

Run `python -m unittest discover -s tests -v` and `ruff check src tests scripts`. Build the single-file edition with `python scripts/build_standalone.py`.

On Linux, `python3 scripts/check_secret_service.py` also exercises the standalone build across processes with synthetic credentials. It requires `dbus-run-session`, `gdbus`, `gnome-keyring-daemon` and `secret-tool`. The script uses a temporary home and a private session bus, verifies the service owner, then checks migration, switching and cleanup.
