# memseal

> **Korean-native, pre-memory PII-gated, bi-temporal hierarchical memory engine with fact superseding, provenance ACL, and v0.2.2 revocation receipts.**

[![CI](https://github.com/Sysruna/memseal/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/memseal/actions/workflows/ci.yml)
[![Contracts](https://github.com/Sysruna/memseal/actions/workflows/contracts.yml/badge.svg)](https://github.com/Sysruna/memseal/actions/workflows/contracts.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Key Capabilities

- **Pre-Memory PII & Financial Gate**: replaces Korean RRN, payment cards, bank accounts, secrets, and raw financial figures with `{{vault:pii_*}}` handles before any `0600` SQLite WAL write.
- **Bi-Temporal Fact Superseding (`factKey` + `supersedesId`)**: automatically closes prior active `(entity, fact_key)` intervals when facts change while preserving historical recall via `includeHistorical: true`.
- **Korean-Native Alias & Temporal Resolution**: Hangul Jamo + honorific/surname clustering (`김민지` ↔ `민지` ↔ `김민지 팀장님`) and relative-date normalization (`내일`, `모레`, `다음 주 화요일`).
- **`<500`-Token Core Memory & Social ACL**: bounded prompt prefix plus `private` / `busy_free_only` / `friends` / `group:<id>` visibility enforcement.
- **Cryptographic `forget` (`v0.2.2`)**: overwrites & deletes entries and emits a `v0.2.2` `revocation` receipt.

## Architecture & Ecosystem Boundaries

- **Identity & Sessions**: [`Sysruna/ufq-id`](https://github.com/Sysruna/ufq-id)
- **Persistent Secrets**: [`Sysruna/safedok`](https://github.com/Sysruna/safedok)
- **Policy & Delegation**: [`Sysruna/rolemd`](https://github.com/Sysruna/rolemd) · [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd)
- **1-Tap HITL & Ephemeral OTP**: [`Sysruna/knokup`](https://github.com/Sysruna/knokup)
- **1-Shot Handoff & Docking**: [`Sysruna/syncdok`](https://github.com/Sysruna/syncdok)
- **MSA Orchestrator**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon)

## Benchmarked OSS Patterns

- **`getzep/graphiti` (`Apache-2.0`)**: inspired bi-temporal edge invalidation (`valid_until` closing + `supersedesId` linking) when entity facts evolve.
- **`letta-ai/letta` (`Apache-2.0`)**: inspired strict `<500`-token Core Memory separated from archival recall.
- **`PrefectHQ/fastmcp` (`Apache-2.0`)**: inspired MCP tool `annotations` and SQLite-checked `/ready` probes.

## Quickstart & Verification

```bash
python3 -m py_compile memseal/*.py tests/*.py
PYTHONPATH=. python3 -m unittest discover -s tests -v
python3 tools/verify_contracts.py
python3 -m memseal.cli serve --host 127.0.0.1 --port 8796
```

## License

Licensed under the [Apache License 2.0](LICENSE).

## RFC-001 (v2) Compatibility (`v0.3.0`)

RFC-001 (v2) 3-layer room memory (`room_memories_v3`, L1/L2/L3, `POST /v1/memories/extract` with PII-scan enforcement HTTP 422, `POST /v1/memories/recall-room` zero-leak HTTP 202 and single-use JCS proof release).

---

Homepage: https://www.sysruna.com
