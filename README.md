<p align="center">
  <img src="./assets/banner.svg" alt="memseal — Bi-Temporal Hierarchical Memory Engine" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/memseal/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/memseal/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/memseal/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/Release-v0.3.0-6366f1?style=flat-square" alt="Release v0.3.0" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/memseal"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fmemseal-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# memseal

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/memseal)

> **Global-first, pre-memory PII-gated (with pluggable regional compliance packs, e.g., Korean PII), bi-temporal hierarchical memory engine with fact superseding, provenance ACL, and v0.2.2 revocation receipts.**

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

---

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
