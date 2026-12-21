# 本地运行结果摘录

以下为本次验收的终端输出节选。场景、限制及复现步骤见 [TESTS.md](TESTS.md)。PostgreSQL 测试中主动关闭数据库，预期写入进程停止，再验证重新启动后的持久化数据。独立采集测试中刻意撤销了第一路凭据。

## Rust 单元与集成测试

```text
test result: ok. 117 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 12.62s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.24s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.05s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.14s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.18s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.73s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.39s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Chrome 完整套件和查询调整后专项

```text
18 passed (2.5m)
5 passed (58.9s)
```

## 既有工具

```text
25 tools, all request/response schemas valid, mandatory argument rejection OK
SSH, SFTP chroot, symlink refusal, approved targets, history, simulated Docker, Compose & async PostgreSQL backup verification OK
Concurrent replay, host isolation, queued cancellation, UTF-8 paging, nonzero exit and metrics OK
Restart without Web session: running unknown, queued cancelled, no re-execution
```

## 授权与轮换

```text
Default monitor, owner-only changes, version check, live tags, terminal/action restrictions OK
Cross-restart handover, unattended SSH, expiry, disable/enable, revoke, pending cleanup OK
Priority, queued token withdrawal, idempotency across overlap, no plaintext in audit or key tables OK
```

## 限流和超时

```text
Expired key denied, approval timeout, minimum default, 121st request limited; other keys unaffected
30 s SSH channel timeout, unknown outcome, same ID not executed twice
User commands: 1 independent collection attempts: 1
```

## 客户端协议

```text
Per-key scope, Actions, OpenAI Responses/Chat Completions and Gemini native round trips OK
Legacy and current MCP, malformed JSON, Origin and header checks OK
Owner-only activity, per-key and cursor filters, denied attempts and redaction OK
Local stdio bridge, mixed protocol modes, no token echoes OK
Cached snapshot before SSH, failed refresh preservation, historical vs missing, scoped fleet OK
Wait for approval and owner-only execution result OK
Default approval, duplicate submission, second approval, cross-key isolation and refusal OK
Direct OpenAI function request completed exactly once via loopback SSH
Live PTY, explicit AI opt-in, Gemini tool send, shared terminal result and control off OK
Turbo approval isolation, recheck, expiry, disable, exactly-once behavior, terminal grant rotation OK
Revoke cancelled pending request and completed result was encrypted at rest
Vault lock terminates Turbo, new unlock cannot revive expired grant OK
Issuer, restart, host reassignment and revocation across transports OK
```

## 工作空间与接口合同

```text
Workspace OpenAPI 3.1 covers 32 operations on 25 paths. 17 examples, schema references and route parity passed.
Verified 48 audit records
Web and key isolation, invite replay, dynamic scope, two-person approval, conflict and rollback OK
Team SSH delegation after logout and restart, disabled key, unknown completion without replay OK
Encrypted restore to new data directory, original credentials, service grant and key OK
Validated 37 distinct endpoint/status combinations against live loopback HTTP.
```

## 独立队列与失败暂停

```text
6 concurrent submissions, two tenant queues, failure stops batch before host 2, independent success OK
Topology confirmed shared target, cursor reset, delete/tombstone and edge cleanup OK
Incident creates exactly one pending plan after restart, no implicit execution or replay OK
```

## 服务授权

```text
Separate per-key grants, administrator recheck, manual lock and logout OK
Database-only grant checked a simulated existing instance, shell denied
Fresh process without Web login, idempotent request replay, 48 KiB UTF-8 and stderr OK
Key file checks, approved job, lock, rotate, revoke and audit OK
```

## 云账户离线测试

```text
cloud30 loopback OK — lifecycle, encryption, service grants, lock, restart, tenant scope, audit, DNS advisories
```

## 采集状态

```text
SSH failure, incomplete sample, one incident, automatic recovery after 3.6s, APFS and devfs OK
Docker capability/status codes, missing stats and Web/API parity OK
Cached capability and freshness survive process restart
```

## SSH 恢复

```text
Native sampling latency ms 1716.44
Native sample through SSH Darwin 27.4.0 arm64 excludes devfs, Docker missing, interval 10 s
Automatic SSH recovery and incident resolution after 13.48 s
Locked: cache readable, forced SSH denied
```

## 样本和聚合范围

```text
4320 dense samples, 48 aggregate buckets, fixture KiB 25505
30 loopback reads, error count 0, p50/p95/p99 ms 11.83 19.21 20.8
Time boundaries, exact stats, nulls, cursor target binding, aggregate survival after raw expiration OK
```

## PostgreSQL 迁移和主动断开故障演练

```text
PostgreSQL 19.0
SQLite import and overwrite safeguards OK
2.4.0 PostgreSQL v16 fixture upgraded to v22, SSO link migrated on first unlock OK
Committed writes, second writer rejection, crash recovery, deletes OK
2026-12-21T04:20:40.010925Z ERROR aegis_ssh::db::postgres: PostgreSQL unavailable or commit failed. Discarding working copy
Error: PostgreSQL writer unavailable. Restart to rebuild working data
PostgreSQL v17 to v22 with original client keys and operation records OK
Connection loss stopped writer and restart restored committed state OK
Fleet and host history 24h/7d/14d/30d, 31-day exclusion, tiny containers and host filters OK
Fleet and host history 24h/7d/14d/30d, 31-day exclusion, tiny containers and host filters OK
PostgreSQL v18 to v22, archive persistence and recovery after raw-data expiry OK
PostgreSQL v19 to v22, pre-login agent ingestion, target edit and persistent revocation OK
PostgreSQL v20 to v22, metric rollups, cursor, host policies, locked reads and previous keys OK
PostgreSQL v21 to v22 workspace projection, restart, audit replay OK
Fresh PostgreSQL restore from custom archive, relation counts, login, policies and rollups OK
```

## 镜像服务测试与独立监控

```text
Local nonroot image, protected volume, healthcheck, logout, restart, locked 423, delegated SSH and replay OK
SSH checked target, stdin delivery, duplicate prevention and staged activation OK
Failed replacement kept old agent, revocation cancelled in-flight activation OK
Healthy 3.0.0
Unlocked fresh cumulative sample counts [2, 2, 1]
Direct and one-hop CLI, missing/wrong jump rejection, duplicate rejection, probe and activation OK
Locked fresh cumulative sample counts [3, 3, 2]
Logged out fresh cumulative sample counts [4, 4, 3]
Healthy 3.0.0
After restart without login fresh cumulative sample counts [6, 6, 5]
After revocation fresh cumulative sample counts [8, 7]
Revoked credential rejected, other hosts continued, 30-day history OK
```

## 两版 SQLite 冷备回退

```text
2.8.1 -> 3.0.0 (v22) -> raw expiry -> restart v22 -> cold rollback login, session and raw samples OK
2.9.0 -> 3.0.0 (v22) -> raw expiry -> restart v22 -> cold rollback login, session and raw samples OK
```

## 本机镜像基准

```text
50 rounds, four sequential GETs per round, median 3.26 ms, p95 4.60 ms
2.9.0 13.84MiB / 256MiB · 0.00% after scenario
50 rounds, four sequential GETs per round, median 3.68 ms, p95 6.08 ms
3.0.0 4.91MiB / 256MiB · 0.00% after scenario
```
