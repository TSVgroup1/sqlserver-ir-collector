<#
=============================================================================
 SQL Server forensic collection - READ-ONLY            Incident Response Team
 v1.0, 24 Nov 2026

 Run ON THE SQL SERVER MACHINE, in an elevated PowerShell ("Run as administrator"),
 as a Windows account that is sysadmin on SQL Server:
     powershell -ExecutionPolicy Bypass -File .\Collect-SqlServerDfir.ps1
 Optional: -Server "HOST\INSTANCE"  (default: every local instance)

 What it does (changes nothing on the server or in SQL Server):
   1. Runs the read-only forensic query pack against each local instance
      (plan cache, Query Store, default trace, logins, recent objects,
      jobs, backups, sessions, error logs, system_health, audit files).
   2. Copies the SQL Server log folder files (ERRORLOG*, SQLAGENT*, default
      trace log_*.trc, system_health*.xel).
   3. Exports the Windows Application, System and Security event logs.
   4. Packs everything into one ZIP with SHA-256 hashes.
 IMPORTANT: run it BEFORE restarting SQL Server or the machine.
=============================================================================
#>
param([string]$Server = '')

function Main {
    $ErrorActionPreference = 'Continue'
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'WARNING: not running as administrator - log files and the Security log may be skipped.' -ForegroundColor Yellow }

    $sqlcmd = Get-Command sqlcmd.exe -ErrorAction SilentlyContinue
    if (-not $sqlcmd) {
        Write-Host 'ERROR: sqlcmd.exe not found. Run mssql_dfir_queries.sql in SSMS instead (Query > Results To > Results to File).' -ForegroundColor Red
        return
    }

    $instances = @()
    if ($Server) { $instances = @($Server) }
    else {
        $reg = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
        if (Test-Path $reg) {
            foreach ($n in (Get-Item $reg).Property) {
                if ($n -eq 'MSSQLSERVER') { $instances += 'localhost' } else { $instances += "localhost\$n" }
            }
        }
        if ($instances.Count -eq 0) { $instances = @('localhost') }
    }

    $ts  = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $out = Join-Path (Get-Location) ("sql_dfir_{0}_{1}" -f $env:COMPUTERNAME, $ts)
    Write-Host ''
    Write-Host "Computer:  $env:COMPUTERNAME"
    Write-Host "Instances: $($instances -join ', ')"
    Write-Host "Output:    $out.zip   (read-only collection; nothing is changed)"
    $ans = Read-Host 'Continue? [y/N]'
    if ($ans -notmatch '^(y|yes)$') { Write-Host 'Cancelled. Nothing was written.'; return }

    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $log = Join-Path $out '_collection.log'
    function Say($m) { $line = "[{0}] {1}" -f (Get-Date).ToUniversalTime().ToString('HH:mm:ssZ'), $m; Write-Host $line; Add-Content -Path $log -Value $line }

    $sqlFile = Join-Path $out 'mssql_dfir_queries.sql'
    Set-Content -Path $sqlFile -Value $script:QueryPack -Encoding UTF8
    Say "Start on $env:COMPUTERNAME as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    foreach ($inst in $instances) {
        $tag = ($inst -replace '[\\/:]', '_')
        Say "Query pack on $inst"
        & $sqlcmd.Source -S $inst -E -l 30 -i $sqlFile -o (Join-Path $out "queries_$tag.txt") -W -s '|' -w 65535 2>&1 | Out-Null

        $elf = & $sqlcmd.Source -S $inst -E -l 30 -h -1 -W -Q "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('ErrorLogFileName') AS nvarchar(512))" 2>$null |
               Where-Object { $_ -and $_.Trim() } | Select-Object -First 1
        if ($elf) {
            $logDir = Split-Path $elf.Trim() -Parent
            $dest = Join-Path $out "sqllogs_$tag"
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            Say "Copying SQL log files from $logDir"
            Get-ChildItem -Path $logDir -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^(ERRORLOG(\.\d+)?|SQLAGENT\.(OUT|\d+)|log_\d+\.trc|system_health_.*\.xel)$' } |
                ForEach-Object {
                    try { Copy-Item -Path $_.FullName -Destination $dest -ErrorAction Stop }
                    catch { Say "  could not copy $($_.Exception.Message)" }
                }
        } else { Say "  could not read the error-log location of $inst" }
    }

    Say 'Exporting Windows event logs (Application, System, Security)'
    foreach ($ev in 'Application','System','Security') {
        & wevtutil.exe epl $ev (Join-Path $out "$ev.evtx") 2>&1 | Out-Null
    }

    Say 'Hashing and packing'
    Get-ChildItem -Path $out -File -Recurse | Get-FileHash -Algorithm SHA256 |
        ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(), $_.Path.Substring($out.Length + 1) } |
        Set-Content -Path (Join-Path $out 'SHA256SUMS.txt')
    Compress-Archive -Path $out -DestinationPath "$out.zip" -Force
    $h = (Get-FileHash "$out.zip" -Algorithm SHA256).Hash.ToLower()
    Set-Content -Path "$out.zip.sha256" -Value "$h  $(Split-Path "$out.zip" -Leaf)"
    Write-Host ''
    Write-Host "Done. Please upload $out.zip and $out.zip.sha256 to your incident response team." -ForegroundColor Green
    Write-Host "SHA-256: $h"
}

$script:QueryPack = @'
/* =============================================================================
   SQL Server forensic query pack - READ-ONLY            Incident Response Team
   v1.0, 24 Nov 2026. Works on SQL Server 2012+ (EC2/on-prem) and Amazon RDS for SQL Server.
   Run as a sysadmin login (or the RDS master user). Changes nothing: SELECT /
   DMV / log-reader calls only. Each section is independent; a section that is
   not supported on this version prints an error line and the pack continues.
   Run with sqlcmd (recommended):
     sqlcmd -S <server> -E -i mssql_dfir_queries.sql -o mssql_dfir_<server>.txt -W -s "|" -w 65535
   or in SSMS: Query > Results To > Results to File, then execute.
   IMPORTANT: run BEFORE any SQL Server restart, failover, DBCC FREEPROCCACHE,
   or restore - the plan cache and DMVs are cleared by those.
   ============================================================================= */
SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;
GO
PRINT '=== 00 server info (DMV times below are SERVER LOCAL time; compare local_now with utc_now) ===';
BEGIN TRY
SELECT @@SERVERNAME AS server_name, CAST(SERVERPROPERTY('MachineName') AS nvarchar(128)) AS machine,
       CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)) AS version, CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS edition,
       CAST(SERVERPROPERTY('ErrorLogFileName') AS nvarchar(512)) AS errorlog_file,
       i.sqlserver_start_time, GETDATE() AS local_now, GETUTCDATE() AS utc_now, SUSER_SNAME() AS collected_by
FROM sys.dm_os_sys_info i;
END TRY BEGIN CATCH PRINT 'ERR 00: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 01 plan cache: statements executed in the last 14 days (newest first) ===';
BEGIN TRY
SELECT TOP 20000 qs.creation_time, qs.last_execution_time, qs.execution_count, qs.total_rows, qs.last_rows, qs.max_rows,
       qs.total_logical_reads, qs.total_elapsed_time/1000 AS total_elapsed_ms, DB_NAME(st.dbid) AS db_name,
       OBJECT_NAME(st.objectid, st.dbid) AS object_name,
       REPLACE(REPLACE(REPLACE(SUBSTRING(st.text, (qs.statement_start_offset/2)+1,
         ((CASE qs.statement_end_offset WHEN -1 THEN DATALENGTH(st.text) ELSE qs.statement_end_offset END - qs.statement_start_offset)/2)+1),
         CHAR(13),' '),CHAR(10),' '),'|','/') AS statement_text
FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) st
WHERE qs.last_execution_time >= DATEADD(day,-14,GETDATE())
ORDER BY qs.last_execution_time DESC;
END TRY BEGIN CATCH PRINT 'ERR 01: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 02 plan cache: statements that returned the most rows (data export candidates) ===';
BEGIN TRY
SELECT TOP 500 qs.creation_time, qs.last_execution_time, qs.execution_count, qs.total_rows, qs.max_rows, DB_NAME(st.dbid) AS db_name,
       REPLACE(REPLACE(REPLACE(LEFT(st.text,4000),CHAR(13),' '),CHAR(10),' '),'|','/') AS batch_text
FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) st
ORDER BY qs.total_rows DESC;
END TRY BEGIN CATCH PRINT 'ERR 02: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 03 plan cache: stored procedures and triggers executed ===';
BEGIN TRY
SELECT TOP 2000 DB_NAME(ps.database_id) AS db_name, OBJECT_NAME(ps.object_id, ps.database_id) AS proc_name, ps.type_desc,
       ps.cached_time, ps.last_execution_time, ps.execution_count, ps.total_logical_reads
FROM sys.dm_exec_procedure_stats ps ORDER BY ps.last_execution_time DESC;
END TRY BEGIN CATCH PRINT 'ERR 03: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 04 Query Store (per database, last 14 days; times are UTC) ===';
BEGIN TRY
DECLARE @db sysname, @sql nvarchar(max);
DECLARE c CURSOR LOCAL FAST_FORWARD FOR
  SELECT name FROM sys.databases WHERE state = 0 AND database_id > 4 AND is_query_store_on = 1;
OPEN c; FETCH NEXT FROM c INTO @db;
WHILE @@FETCH_STATUS = 0
BEGIN
  PRINT '--- Query Store: ' + @db;
  SET @sql = N'USE ' + QUOTENAME(@db) + N';
  SELECT TOP 20000 DB_NAME() AS db_name, q.query_id, rsi.start_time AS interval_start_utc, rs.first_execution_time, rs.last_execution_time,
         rs.count_executions, rs.avg_rowcount, rs.max_rowcount, rs.avg_logical_io_reads,
         REPLACE(REPLACE(REPLACE(qt.query_sql_text,CHAR(13),'' ''),CHAR(10),'' ''),''|'',''/'') AS query_sql_text
  FROM sys.query_store_query_text qt
  JOIN sys.query_store_query q ON q.query_text_id = qt.query_text_id
  JOIN sys.query_store_plan p ON p.query_id = q.query_id
  JOIN sys.query_store_runtime_stats rs ON rs.plan_id = p.plan_id
  JOIN sys.query_store_runtime_stats_interval rsi ON rsi.runtime_stats_interval_id = rs.runtime_stats_interval_id
  WHERE rs.last_execution_time >= DATEADD(day,-14,SYSUTCDATETIME())
  ORDER BY rs.last_execution_time DESC;';
  BEGIN TRY EXEC (@sql); END TRY BEGIN CATCH PRINT 'ERR 04 ' + @db + ': ' + ERROR_MESSAGE(); END CATCH
  FETCH NEXT FROM c INTO @db;
END
CLOSE c; DEALLOCATE c;
SELECT name AS db_name, is_query_store_on FROM sys.databases ORDER BY name;
END TRY BEGIN CATCH PRINT 'ERR 04: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 05 default trace (all rollover files): logins, object create/alter/drop, permission and role changes ===';
BEGIN TRY
DECLARE @p nvarchar(520);
SELECT @p = path FROM sys.traces WHERE is_default = 1;
IF @p IS NULL PRINT 'default trace is disabled';
ELSE
BEGIN
  SET @p = REVERSE(SUBSTRING(REVERSE(@p), CHARINDEX(CHAR(92), REVERSE(@p)), 520)) + N'log.trc';
  SELECT t.StartTime, te.name AS event_name, t.LoginName, t.HostName, t.ApplicationName, t.ClientProcessID, t.SPID,
         t.DatabaseName, t.ObjectName, t.ObjectType, t.TargetLoginName, t.TargetUserName, t.RoleName, t.Success, t.Error,
         REPLACE(REPLACE(REPLACE(CAST(t.TextData AS nvarchar(4000)),CHAR(13),' '),CHAR(10),' '),'|','/') AS text_data
  FROM sys.fn_trace_gettable(@p, DEFAULT) t
  JOIN sys.trace_events te ON te.trace_event_id = t.EventClass
  WHERE te.name NOT IN (N'Hash Warning', N'Sort Warnings', N'Missing Join Predicate', N'Missing Column Statistics')
  ORDER BY t.StartTime;
END
END TRY BEGIN CATCH PRINT 'ERR 05: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 06 server logins (created/changed, disabled, password set time, bad-password info) ===';
BEGIN TRY
SELECT sp.name, sp.type_desc, sp.is_disabled, sp.create_date, sp.modify_date, sp.default_database_name,
       LOGINPROPERTY(sp.name,'PasswordLastSetTime') AS password_last_set, LOGINPROPERTY(sp.name,'BadPasswordCount') AS bad_pw_count,
       LOGINPROPERTY(sp.name,'BadPasswordTime') AS bad_pw_time, LOGINPROPERTY(sp.name,'IsLocked') AS is_locked,
       IS_SRVROLEMEMBER('sysadmin', sp.name) AS is_sysadmin
FROM sys.server_principals sp WHERE sp.type IN ('S','U','G','E','X') ORDER BY sp.modify_date DESC;
SELECT r.name AS server_role, m.name AS member FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id ORDER BY 1,2;
SELECT pr.name AS grantee, pe.permission_name, pe.state_desc, pe.class_desc FROM sys.server_permissions pe
JOIN sys.server_principals pr ON pr.principal_id = pe.grantee_principal_id
WHERE pe.permission_name IN ('CONTROL SERVER','IMPERSONATE','ALTER ANY LOGIN','ALTER TRACE','VIEW SERVER STATE','ADMINISTER BULK OPERATIONS','ALTER ANY LINKED SERVER','EXTERNAL ACCESS ASSEMBLY','UNSAFE ASSEMBLY');
END TRY BEGIN CATCH PRINT 'ERR 06: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 07 per database: users, role members, objects created or changed in the last 60 days ===';
BEGIN TRY
DECLARE @db sysname, @sql nvarchar(max);
DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.databases WHERE state = 0 ORDER BY name;
OPEN c; FETCH NEXT FROM c INTO @db;
WHILE @@FETCH_STATUS = 0
BEGIN
  PRINT '--- database: ' + @db;
  SET @sql = N'USE ' + QUOTENAME(@db) + N';
  SELECT DB_NAME() AS db_name, dp.name AS db_user, dp.type_desc, dp.create_date, dp.modify_date, SUSER_SNAME(dp.sid) AS login_name
  FROM sys.database_principals dp WHERE dp.type IN (''S'',''U'',''G'',''E'',''X'') ORDER BY dp.modify_date DESC;
  SELECT DB_NAME() AS db_name, r.name AS db_role, m.name AS member FROM sys.database_role_members rm
  JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id JOIN sys.database_principals m ON m.principal_id = rm.member_principal_id;
  SELECT DB_NAME() AS db_name, s.name AS schema_name, o.name AS object_name, o.type_desc, o.create_date, o.modify_date
  FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
  WHERE o.is_ms_shipped = 0 AND (o.create_date >= DATEADD(day,-60,GETDATE()) OR o.modify_date >= DATEADD(day,-60,GETDATE()))
  ORDER BY o.modify_date DESC;
  SELECT DB_NAME() AS db_name, a.name AS clr_assembly, a.permission_set_desc, a.create_date, a.modify_date FROM sys.assemblies a WHERE a.is_user_defined = 1;';
  BEGIN TRY EXEC (@sql); END TRY BEGIN CATCH PRINT 'ERR 07 ' + @db + ': ' + ERROR_MESSAGE(); END CATCH
  FETCH NEXT FROM c INTO @db;
END
CLOSE c; DEALLOCATE c;
END TRY BEGIN CATCH PRINT 'ERR 07: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 08 security-relevant configuration, server triggers, audits, linked servers, credentials ===';
BEGIN TRY
SELECT name, value_in_use FROM sys.configurations
WHERE name IN ('xp_cmdshell','clr enabled','clr strict security','Ole Automation Procedures','Ad Hoc Distributed Queries',
               'remote access','external scripts enabled','show advanced options','default trace enabled','c2 audit mode','common criteria compliance enabled');
SELECT name, type_desc, create_date, modify_date, is_disabled FROM sys.server_triggers;
SELECT a.name, a.type_desc, a.is_state_enabled, a.create_date, a.modify_date, f.log_file_path FROM sys.server_audits a LEFT JOIN sys.server_file_audits f ON f.audit_id = a.audit_id;
SELECT s.name, s.product, s.provider, s.data_source, s.is_linked, s.modify_date FROM sys.servers s WHERE s.server_id > 0;
SELECT s.name AS linked_server, l.uses_self_credential, l.remote_name, SUSER_SNAME(p.sid) AS local_login FROM sys.linked_logins l JOIN sys.servers s ON s.server_id = l.server_id LEFT JOIN sys.server_principals p ON p.principal_id = l.local_principal_id;
SELECT name, credential_identity, create_date, modify_date FROM sys.credentials;
END TRY BEGIN CATCH PRINT 'ERR 08: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 09 SQL Agent jobs and job history (last 30 days) ===';
BEGIN TRY
SELECT j.name AS job_name, j.enabled, j.date_created, j.date_modified, SUSER_SNAME(j.owner_sid) AS owner, s.step_id, s.subsystem,
       REPLACE(REPLACE(REPLACE(LEFT(s.command,4000),CHAR(13),' '),CHAR(10),' '),'|','/') AS command
FROM msdb.dbo.sysjobs j LEFT JOIN msdb.dbo.sysjobsteps s ON s.job_id = j.job_id ORDER BY j.date_modified DESC, s.step_id;
SELECT TOP 5000 j.name AS job_name, h.step_id, h.run_date, h.run_time, h.run_status,
       REPLACE(REPLACE(LEFT(h.message,1000),CHAR(13),' '),CHAR(10),' ') AS message
FROM msdb.dbo.sysjobhistory h JOIN msdb.dbo.sysjobs j ON j.job_id = h.job_id
WHERE h.run_date >= CONVERT(int, CONVERT(char(8), DATEADD(day,-30,GETDATE()), 112)) ORDER BY h.run_date DESC, h.run_time DESC;
END TRY BEGIN CATCH PRINT 'ERR 09: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 10 backups and restores (last 60 days) - a backup to an unusual path or URL can be data theft ===';
BEGIN TRY
SELECT bs.database_name, bs.type, bs.backup_start_date, bs.backup_finish_date, bs.user_name, bs.machine_name,
       CAST(bs.backup_size/1048576.0 AS decimal(18,1)) AS size_mb, bmf.physical_device_name, bmf.device_type
FROM msdb.dbo.backupset bs JOIN msdb.dbo.backupmediafamily bmf ON bmf.media_set_id = bs.media_set_id
WHERE bs.backup_start_date >= DATEADD(day,-60,GETDATE()) ORDER BY bs.backup_start_date DESC;
SELECT rh.destination_database_name, rh.restore_date, rh.user_name, rh.restore_type FROM msdb.dbo.restorehistory rh
WHERE rh.restore_date >= DATEADD(day,-60,GETDATE()) ORDER BY rh.restore_date DESC;
END TRY BEGIN CATCH PRINT 'ERR 10: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 10b Amazon RDS only: native backup / restore task history (backup to S3) ===';
BEGIN TRY
IF OBJECT_ID('msdb.dbo.rds_task_status') IS NOT NULL EXEC msdb.dbo.rds_task_status;
ELSE PRINT 'not RDS - skipped';
END TRY BEGIN CATCH PRINT 'ERR 10b: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 11 current sessions and connections ===';
BEGIN TRY
SELECT s.session_id, s.login_time, s.login_name, s.original_login_name, s.host_name, s.program_name, s.client_interface_name,
       c.client_net_address, c.client_tcp_port, c.local_tcp_port, c.auth_scheme, c.connect_time,
       s.last_request_start_time, s.last_request_end_time, s.reads, s.writes, s.logical_reads, s.row_count, s.status, DB_NAME(s.database_id) AS db_name
FROM sys.dm_exec_sessions s LEFT JOIN sys.dm_exec_connections c ON c.session_id = s.session_id
WHERE s.is_user_process = 1 ORDER BY s.login_time;
END TRY BEGIN CATCH PRINT 'ERR 11: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 12 connectivity and security-error ring buffers (recent failed connections / auth errors) ===';
BEGIN TRY
DECLARE @ticks bigint; SELECT @ticks = ms_ticks FROM sys.dm_os_sys_info;
SELECT rb.ring_buffer_type, DATEADD(ms, -1 * (@ticks - rb.timestamp), GETDATE()) AS event_time_local,
       REPLACE(REPLACE(CAST(rb.record AS nvarchar(max)),CHAR(13),' '),CHAR(10),' ') AS record_xml
FROM sys.dm_os_ring_buffers rb
WHERE rb.ring_buffer_type IN ('RING_BUFFER_CONNECTIVITY','RING_BUFFER_SECURITY_ERROR') ORDER BY rb.timestamp;
END TRY BEGIN CATCH PRINT 'ERR 12: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 13 SQL Server error logs (current + 6 archives): login lines, then all of the current log ===';
BEGIN TRY
DECLARE @i int = 0;
CREATE TABLE #el (log_date datetime, process_info nvarchar(64), txt nvarchar(max));
WHILE @i <= 6
BEGIN
  BEGIN TRY
    IF OBJECT_ID('rdsadmin.dbo.rds_read_error_log') IS NOT NULL
      INSERT #el EXEC rdsadmin.dbo.rds_read_error_log @index = @i, @type = 1;
    ELSE
      INSERT #el EXEC sys.xp_readerrorlog @i, 1;
  END TRY BEGIN CATCH PRINT 'errorlog ' + CAST(@i AS varchar(3)) + ': ' + ERROR_MESSAGE(); END CATCH
  SET @i += 1;
END
SELECT log_date, process_info, REPLACE(REPLACE(txt,CHAR(13),' '),CHAR(10),' ') AS txt FROM #el
WHERE txt LIKE '%Login%' OR txt LIKE '%xp_cmdshell%' OR txt LIKE '%configuration option%' OR txt LIKE '%BACKUP%' OR txt LIKE '%error%'
ORDER BY log_date;
DROP TABLE #el;
END TRY BEGIN CATCH PRINT 'ERR 13: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 14 system_health extended-event session: errors, connectivity and security errors (last 14 days) ===';
BEGIN TRY
DECLARE @xel nvarchar(520) = NULL;
SELECT @xel = CAST(t.target_data AS xml).value('(EventFileTarget/File/@name)[1]','nvarchar(520)')
FROM sys.dm_xe_session_targets t JOIN sys.dm_xe_sessions s ON s.address = t.event_session_address
WHERE s.name = 'system_health' AND t.target_name = 'event_file';
IF @xel IS NULL PRINT 'system_health file target not found';
ELSE
BEGIN
  SET @xel = REVERSE(SUBSTRING(REVERSE(@xel), CHARINDEX(CHAR(92), REVERSE(@xel)), 520)) + N'system_health*.xel';
  SELECT x.object_name AS event_name,
         CAST(x.event_data AS xml).value('(event/@timestamp)[1]','datetime2') AS event_time_utc,
         REPLACE(REPLACE(LEFT(CAST(x.event_data AS nvarchar(max)),4000),CHAR(13),' '),CHAR(10),' ') AS event_xml
  FROM sys.fn_xe_file_target_read_file(@xel, NULL, NULL, NULL) x
  WHERE x.object_name IN ('error_reported','connectivity_ring_buffer_recorded','security_error_ring_buffer_recorded')
    AND CAST(x.event_data AS xml).value('(event/@timestamp)[1]','datetime2') >= DATEADD(day,-14,SYSUTCDATETIME())
  ORDER BY event_time_utc;
END
END TRY BEGIN CATCH PRINT 'ERR 14: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== 15 SQL Server Audit files, if an audit to file exists (last 14 days) ===';
BEGIN TRY
DECLARE @ap nvarchar(520);
SELECT TOP 1 @ap = f.log_file_path FROM sys.server_file_audits f JOIN sys.server_audits a ON a.audit_id = f.audit_id WHERE a.is_state_enabled = 1;
IF @ap IS NULL PRINT 'no enabled file audit';
ELSE
  SELECT TOP 200000 event_time, action_id, succeeded, server_principal_name, database_name, object_name, client_ip, application_name,
         REPLACE(REPLACE(REPLACE(LEFT(statement,4000),CHAR(13),' '),CHAR(10),' '),'|','/') AS statement
  FROM sys.fn_get_audit_file(@ap + N'*.sqlaudit', DEFAULT, DEFAULT)
  WHERE event_time >= DATEADD(day,-14,SYSUTCDATETIME()) ORDER BY event_time;
END TRY BEGIN CATCH PRINT 'ERR 15: ' + ERROR_MESSAGE(); END CATCH
GO
PRINT '=== END of SQL Server forensic query pack ===';
GO
'@

if ($MyInvocation.InvocationName -ne '.') { Main }
