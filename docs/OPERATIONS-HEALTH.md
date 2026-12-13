# Operational storage and failure health

## Native database backups

The online SQLite backup pins a consistent read snapshot while copying, then releases the live WAL read transaction before validating the separate copy. It writes to a temporary file, compares the complete SQLite schema, checks integrity of account/policy tables when present, verifies the complete page extent, converts only the backup to self-contained DELETE journal mode, fsyncs it, and atomically replaces the daily destination. Failed copies do not replace a completed backup. Five readable successful UTC daily versions are retained; a retry reuses an already completed daily version. Unrelated files, symlinks, malformed files and empty legacy artifacts are excluded from pruning.

Before copying, the job requires spare space for the temporary snapshot plus a safety margin. The optional service drop-in caps total cgroup memory, including charged file cache, at 256 MiB and CPU at half of one CPU, with lower scheduling priority and finite execution limits. A temporary copy can coexist with the five retained backups until publication succeeds.

Routine validation does **not** scan every traffic/evidence row. This avoids an expensive full database scan after every daily copy. For deeper verification, run `PRAGMA quick_check` against a backed-up database separately during a maintenance window. Schema/policy checks, SQLite snapshot consistency and a full application restore test are different assurances. Native-database backups do not include credentials, the behavioral database or a complete host restore image. Backups remain unencrypted.

## Optional local health

`operational_health.py` is a bounded Linux probe. It opens the native database read-only without initializing schemas or changing scoring. It checks the native application service, ingestion/enrichment status, generation age and combined-list SHA256, free space, backup service failure and last nonempty backup age. At most 512 existing time-index rows are sampled for an informational age of qualifying native evidence.

Input-flow health uses one timestamp-only, size-one query for **normalized source alerts**, including nonqualifying activity, over at most two UTC daily index partitions. It uses the collector's existing read-only account and pinned-CA TLS policy, with a one-second server search limit, bounded connection/read waits and a 64 KiB response bound. No IPs or log bodies are requested. Partial, failed, oversized or missing responses cannot be reported as healthy. No model or public enrichment-provider calls are made. The default source-log silence threshold is fifteen minutes; adapt it for sources that are legitimately quiet. This is not complete per-source coverage.

A successful query or a fresh EDL file alone does not prove fresh input. Conversely, a quiet period with no recent qualifying threat is not an ingestion failure if normalized logs are still arriving. The native health example checks `edl-manager.service`; adapt that unit probe for another service manager before enabling it.

The optional service/timer examples in `deploy/` are not enabled by default. Adapt accounts, paths and thresholds before installation. They write `/run/edl-manager-health/status.json`. An existing Zabbix active agent can collect this once a minute with `vfs.file.contents[/run/edl-manager-health/status.json]`. Numeric dependent fields include `db_ok`, `application_ok`, `publication_ok`, `ingest_ok`, `worker_ok`, `source_data_ok`, `backup_ok`, `disk_ok`, `source_alert_age_seconds` and `checked_at_unix`. Alert after three failing observations, and if the probe stops updating for five minutes. Configure an explicit recipient and recovery messages in your own notification system; no server, recipient or credential is bundled.

## Derived generations and transport

`deploy/preview_retention.py` preserves five newest disposable generations, all symlink-pinned generations and a ten-minute in-flight safety window. Unknown files, hardlinks, subdirectories and symlinks are not deleted. The five-minute housekeeping example is optional; the grace window can temporarily retain more than five generations. No native source evidence is pruned by this helper.

The helper supports explicitly configured `EDL_RETENTION_ROOT` and `EDL_RETENTION_RUNTIME` paths on a separate EDL publisher. Its `publication_ok` checks a generation-bound manifest and checksum. A stable origin generation can legitimately be old when its validated fingerprint is unchanged; do not interpret that age alone as a failed transfer.

Optional `transport_health.py` monitors the existing validated publisher receipt independently: a successful check within five minutes and a source generation within fifteen minutes. This detects a stalled delivery hop without creating duplicate copies for identical list content. It emits `/run/edl-transport-health/status.json`; monitor that file independently with the active agent.

## Protection and rollback

Existing published blocks remain served if collection fails, as checked with isolated fixtures. Normal expiry, whitelist and crawler rules still apply. No score, AI threshold, license restriction or firewall policy is changed. Manager cannot score new activity it never receives; direct-source failover is a separate ingestion feature and is not introduced here.

Rollback by restoring the prior backup/helper scripts and disabling the added health timers and monitoring items/actions. Disabling monitoring does not change EDL publication. Expired backup files cannot be restored by rolling code back.
