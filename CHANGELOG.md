# Changelog


## [0.3.0] - 2026-12-24

- RFC-001 (v2) 3-layer room memory (`room_memories_v3`, L1/L2/L3, `POST /v1/memories/extract` with PII-scan enforcement HTTP 422, `POST /v1/memories/recall-room` zero-leak HTTP 202 and single-use JCS proof release).
- Synced `schemas/contracts/contracts.lock.json` with RFC-001 (v2) `v0.3.0` wire schemas (base `0.2.2` contracts unchanged).

## [0.2.2] - 2026-12-22
- Initial public Apache-2.0 release of `memseal` under `Sysruna`.
- Added `/ready` (`/readyz`) readiness probe, FastMCP-style MCP tool `annotations`, and benchmarked hardening upgrades.
