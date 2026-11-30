# Security

Report vulnerabilities privately to the maintainer through the repository's GitHub security advisory channel when available. Keep tokens, snapshot files, keyring dumps and settings out of reports and public issues. Reproduce problems with synthetic credentials.

Snapshots and the live fallback file contain reusable plaintext OAuth credentials. Anyone able to read them can impersonate the account. Store them under a private OS account, restrict backup access, and revoke exposed credentials through the account provider.

The switcher performs local filesystem and OS keyring operations. Interactive login launches the executable selected by PATH or AGY_SW_AGY_BIN under the current user's privileges. Use a trusted executable and finish other agy sessions before switching. An interrupted OS process or external credential writer can leave the live file and keyring out of sync. Inspect identities with agy-sw doctor before resuming.
