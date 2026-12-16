# Layer 6 lane I1 (request path) — torture map

Tests: `tests/layer6-i1/request-path.test.ts` (suffix `l6i1`). Lane D's own IP tests (`tests/layer6-d/ip-allowlist.test.ts`) now also run on real addresses.

| # | Item | Status | Where / what is missing |
|---|---|---|---|
| 4 | Tier re-check after a downgrade | IMPLEMENTED (I1 part) | `#4 tier re-check`: a console session with a live step-up drops from TIER3_POST to TIER2_DRAFT after ROLE_UPDATE, then to TIER1_READ after USER_ROLE_CHANGE. An unchanged OWNER keeps TIER3_POST. The CI `pg_proc` gate and `WORKER` isolation are still open (lane B / phase 2). |
| 31 | X-Forwarded-For spoof + DB IP enforcement | IMPLEMENTED | `#31 ...`: a spoofed header from an untrusted peer is ignored (403). Behind the trusted proxy, the rightmost untrusted hop is judged. REST and MCP ENFORCE: an allowed address passes and any other gets 403 IP_BLOCKED. The 6-arg path and an in-process caller with no address are refused under ENFORCE. |
| 32 | Self-lockout + bypass grant | PARTIAL | IMPLEMENTED: CONSOLE ENFORCE works over HTTP with the real address. The self-lockout guard still refuses a lock-out (409). Deactivating the actor's own row is refused. An outside login gets 403. A pending bypass grant does not admit. MISSING: the usable window (now + 24 h, for 2 h). The server forces the times, and an ENABLE ALWAYS trigger refuses an update, so a test cannot reach the window without a clock seam. |
| 33 | Gateway telemetry survives the rollback | IMPLEMENTED (gateway part) | `#33 ... 404` and `#33 ... 429`: each is one security_events row (CROSS_TENANT_PROBE HIGH / RATE_LIMIT_HIT WARN) on its own connection. It has an ip_hash and never the address. An unauthenticated 404 or 401 records nothing (no tenant). |
| — | Drain after requests / timer | IMPLEMENTED | `events staged by a request are drained ...`: the coalesced drain runs after a committed request, and the timer drains a commit made outside the gateway. |
