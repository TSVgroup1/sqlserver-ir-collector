# SQL Server incident response collector

A free, read-only PowerShell script that collects the forensic evidence an investigator needs from a Microsoft SQL Server: who logged in, what ran, what changed, and what was backed up or exported.

Built by the [TSV Group](https://tsvgroup.co) incident response team.

| | |
|---|---|
| Script | `Collect-SqlServerDfir.ps1` |
| Version | 1.0 (2026-11-24) |
| SHA-256 | `f13f577d2160f08ba387a67a89c33336ae1386355e4dc940c5de34e2b1cff8d5` |
| Runs on | SQL Server 2012 and later on Windows (on-premises or cloud VMs). The query pack also runs on Amazon RDS for SQL Server. |

## What it collects

1. **A read-only forensic query pack** run against every local instance: plan cache and Query Store (what ran), the default trace (logins, schema and permission changes), logins and role members, recently created or changed objects, Agent jobs, backup and restore history, current sessions and connections, error logs, `system_health` and SQL Audit files.
2. **The SQL Server log folder:** `ERRORLOG*`, `SQLAGENT*`, default trace `log_*.trc` and `system_health*.xel`.
3. **Windows event logs:** Application, System and Security.
4. **One ZIP with a SHA-256 manifest**, plus the ZIP's own hash.

## Safety

- Read-only. Nothing changes in SQL Server or Windows.
- Output goes to a new folder in the current directory. Nothing is sent anywhere.

## How to run

1. Copy `Collect-SqlServerDfir.ps1` to the SQL Server machine and check the hash:
   ```powershell
   Get-FileHash .\Collect-SqlServerDfir.ps1
   ```
2. Open PowerShell **as Administrator**, as a Windows account that is `sysadmin` in SQL Server, and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Collect-SqlServerDfir.ps1
   ```
   Optional: `-Server "HOST\INSTANCE"` to collect one instance only. The default is every local instance.
3. **Run it before restarting SQL Server or the machine.** The plan cache, sessions and part of the trace data live in memory.

If `sqlcmd.exe` is not installed, the script stops and tells you. The query pack is embedded at the end of the script: copy it into SSMS and use *Results to File*.

## What to look at first

- Failed then successful logins from one source, and new logins or `sysadmin` grants.
- `xp_cmdshell`, `sp_configure`, CLR, `OPENROWSET` and linked-server activity.
- Backups to unusual paths or URLs, and large `SELECT` statements in the plan cache: that is what exfiltration looks like on a database.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
