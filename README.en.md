# dev-verify-core

[![CI](https://github.com/ryu-daehyun82/dev-verify-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ryu-daehyun82/dev-verify-core/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[한국어](README.md) | **English**

A local Python core connecting development snapshots, requirements, frozen oracle tests,
verification plans, runtime evidence and approval. It provides SQLite and content-addressed
storage, Python AST analysis, scoped retrieval, Logic IR simulation, a pytest runner,
a CLI and a FastAPI boundary. It is independent of other projects and of `dev-verify-cli`.

## Why use it?

A passing model can hide a faulty runtime adapter, and a report for older files can be
mistaken for current evidence. This core binds plans, oracles, candidates and policies to
hashes. Missing evidence produces HOLD; violations produce FAIL. Decision rationales and
later observed outcomes remain separate records.

## Installation

Python 3.11 or later and SQLite with FTS5 support. From the repository root:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -e ".[dev]"
```

Runtime dependencies are Pydantic, FastAPI and Uvicorn. Runtime verification also needs
pytest and the candidate's test dependencies. Default analysis, retrieval and simulation
do not require an external model API.

## Quick start

```bash
python -m dev_verify_core.cli --help
mkdir -p out
python -m dev_verify_core.cli init-db out/verify.db
python -m dev_verify_core.cli demo-payment
```

The payment demo shows a duplicate-effect counterexample, an adapter that passes its model
but fails the actual oracle, and a valid candidate progressing through runtime verification,
approval and baseline promotion. It uses a local payment stub and a demonstration principal;
it does not call a payment provider or an external coding CLI.

For source analysis, keep the database and CAS outside the candidate directory. See
`python -m dev_verify_core.cli snapshot --help` and
`python -m dev_verify_core.cli rag-search --help` for paths and required scope arguments.

## Implemented capabilities

- Snapshots and understanding: file hashes and parse states, Python symbols/calls/imports,
  a FastAPI route adapter, unresolved edges and impact slices. Static inference and runtime
  observations are represented separately.
- Risk and plans: deterministic risk floors, preservation of mandatory checks, frozen
  oracles, invalidation after observed risk escalation, allowed paths and test-weakening checks.
- Verification: deterministic bounded Logic IR simulation/exploration, actual pytest/JUnit
  execution, model/runtime effect comparison, PREFLIGHT and RUNTIME PASS/FAIL/HOLD decisions.
- Storage and approval: append-only ledgers, idempotency, budgets, lease epochs, outbox/inbox,
  hash-bound approvals, compare-and-swap baseline promotion and project access checks.
- Retrieval and context: SQL-scoped exact, graph and FTS5 retrieval with optional supplied
  vectors; rank fusion, conflict preservation, secret-pattern scanning and token-budgeted
  context packs. No embedding generation model is bundled.
- Engineering decisions: revisioned rationales and applicability with separate observed outcomes.
- Adapters: `LocalPatchAdapter`, optional `CodexCLIAdapter`, capability probing and a FastAPI
  app built through `dev_verify_core.api.create_app(db_path, cas_root)`.

HTTP writes require `Idempotency-Key` and trusted `X-Principal-Id` / `X-Principal-Roles`
headers. A deployment must authenticate callers and replace these headers at a trusted
proxy. Body fields such as reviewer/actor and repository content do not grant authority.

## Structure

| Path under `dev_verify_core/` | Purpose |
|---|---|
| `service.py`, `api.py`, `cli.py` | Service workflow and public boundaries |
| `models.py`, `canonical.py` | Domain models, strict JSON, paths and hashing |
| `storage.py`, `schema_sqlite.sql` | SQLite schema, ledger, CAS and idempotency |
| `understanding.py`, `rag.py` | Static graphs, retrieval and context packs |
| `risk_and_plan.py`, `patch_guard.py`, `gate.py` | Risk, plans, patches, approval and state |
| `logic_ir.py`, `runner.py` | Simulation, adapters and test execution |

`examples/payment_fixture/` contains the payment scenario and independent oracle tests.
`tests/` contains regression tests; [ARCHITECTURE.md](docs/ARCHITECTURE.md) maps AC01–28.

## Tests and results

```bash
python -m pytest -q
```

On 2026-12-12, Python 3.11.17: **231 passed**. Coverage includes
storage, state, approval, scoped retrieval, AST analysis, patch inspection, Logic IR,
API/CLI behavior and the payment flow. HTTP tests use an in-process TestClient.
CI targets Python 3.11–3.14; other versions and GitHub Actions were not verified locally.

## Limitations

Static Python analysis cannot resolve every dynamic call. Logic IR supports a bounded
subset; unsupported semantics and exhausted bounds do not establish correctness.
Copied workspaces are not OS security sandboxes. CLI principals and HTTP headers alone
are not authentication. Users with direct write access to SQLite/CAS remain outside the
trust boundary. Tool availability does not prove permission or a running service.
Local payment stubs and mocked coding CLI tests do not establish external provider
integration, production readiness or measured performance. The payment demo assumes
an editable installation of the source checkout with its examples present.

## Related Projects

| Repository | Role |
|---|---|
| [`dev-verify-cli`](https://github.com/ryu-daehyun82/dev-verify-cli) | Standalone Python stdlib CLI binding candidates, frozen oracles and approvals in SQLite |
| [`aica-orchestrator`](https://github.com/ryu-daehyun82/aica-orchestrator) | AI execution governance kernel with signed permits, bounded budgets and guarded runners |
| [`llm-safety-guard`](https://github.com/ryu-daehyun82/llm-safety-guard) | Multi-layer LLM safety guards, constitution policy engine, WriteGate and Context Trust Gate |
| [`hallucination-cure`](https://github.com/ryu-daehyun82/hallucination-cure) | Evidence-bound three-valued (`TRUE` / `FALSE` / `UNKNOWN`) verification gate |

## License

[MIT](LICENSE). Copyright (c) 2026 dany.
