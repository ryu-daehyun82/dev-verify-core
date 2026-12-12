-- =============================================================================
-- AI 프로젝트 개발·수정·검증 통합 플랫폼 SQLite 3.45+ 물리 스키마 (v1.0)
-- 기준 문서: v1.1 판별융합 상세설계서 + v1.2 보완 패키지
-- 주의: Tier A (MVP Core) -> Tier B (확장 레이어) 순으로 순환 FK 없이 정렬됨
-- =============================================================================

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;

-- =============================================================================
-- TIER A. MVP CORE (18개 핵심 테이블: 프로젝트·스냅샷·의도·위험·게이트·승인·원장)
-- =============================================================================

CREATE TABLE IF NOT EXISTS projects (
    project_id            TEXT PRIMARY KEY,
    security_domain_id    TEXT NOT NULL,
    tenant_id             TEXT NOT NULL DEFAULT 'local',
    owner_principal_id    TEXT NOT NULL,
    name                  TEXT NOT NULL,
    canonical_repo_root   TEXT NOT NULL UNIQUE,
    allowed_base_refs_json TEXT NOT NULL DEFAULT '["main"]',
    allowed_profiles_json TEXT NOT NULL DEFAULT '["offline-analysis","isolated-coding","isolated-test"]',
    default_egress_mode   TEXT NOT NULL DEFAULT 'DENY' CHECK (default_egress_mode IN ('DENY', 'ALLOWLIST')),
    policy_ref            TEXT NOT NULL,
    authz_epoch           INTEGER NOT NULL DEFAULT 1 CHECK (authz_epoch >= 1),
    registry_version      INTEGER NOT NULL DEFAULT 1 CHECK (registry_version >= 1),
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id           TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    base_commit_oid       TEXT NOT NULL,
    dirty_overlay_hash    TEXT,
    exclusion_policy_hash TEXT NOT NULL,
    dependency_lock_hash  TEXT NOT NULL,
    env_digest            TEXT NOT NULL,
    snapshot_hash         TEXT NOT NULL,
    inventory_status      TEXT NOT NULL CHECK (inventory_status IN ('LISTED', 'PARTIAL', 'FAILED')),
    total_files           INTEGER NOT NULL DEFAULT 0 CHECK (total_files >= 0),
    created_event_seq     INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (project_id, snapshot_hash)
);

CREATE TABLE IF NOT EXISTS snapshot_files (
    snapshot_file_id      TEXT PRIMARY KEY,
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    relative_path_nfc     TEXT NOT NULL,
    content_hash          TEXT NOT NULL,
    byte_size             INTEGER NOT NULL CHECK (byte_size >= 0),
    language              TEXT,
    parse_status          TEXT NOT NULL CHECK (parse_status IN (
        'SUPPORTED_PARSED', 'PARTIAL', 'TEXT_ONLY', 'EXCLUDED', 'ERROR'
    )),
    exclude_reason        TEXT,
    data_classification   INTEGER NOT NULL DEFAULT 0 CHECK (data_classification BETWEEN 0 AND 3),
    UNIQUE (snapshot_id, relative_path_nfc)
);

CREATE TABLE IF NOT EXISTS requirements (
    requirement_pk        TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    requirement_id        TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    layer                 TEXT NOT NULL DEFAULT 'L2' CHECK (layer IN ('L0', 'L1', 'L2', 'L3', 'L4')),
    title                 TEXT NOT NULL,
    observable_spec_json  TEXT NOT NULL,
    forbidden_effects_json TEXT NOT NULL DEFAULT '[]',
    authority_status      TEXT NOT NULL CHECK (authority_status IN ('DECLARED', 'APPROVED', 'DEPRECATED')),
    approved_by           TEXT,
    approved_at           TEXT,
    created_event_seq     INTEGER NOT NULL DEFAULT 0,
    UNIQUE (project_id, requirement_id, revision)
);

CREATE TABLE IF NOT EXISTS development_profiles (
    profile_id            TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    project_id            TEXT REFERENCES projects(project_id) ON DELETE RESTRICT, -- NULL이면 전역 프로필
    owner_ref             TEXT NOT NULL,
    scope                 TEXT NOT NULL CHECK (scope IN ('GLOBAL', 'PROJECT', 'MODULE')),
    goals_json            TEXT NOT NULL,
    priorities_json       TEXT NOT NULL,
    heuristics_json       TEXT NOT NULL,
    stop_rules_json       TEXT NOT NULL,
    escalation_rules_json TEXT NOT NULL,
    review_status         TEXT NOT NULL CHECK (review_status IN ('DRAFT', 'ACCEPTED', 'SUPERSEDED', 'RETIRED')),
    supersedes_revision   INTEGER,
    profile_hash          TEXT NOT NULL,
    effective_from        TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (profile_id, revision)
);

CREATE TABLE IF NOT EXISTS change_intents (
    change_id             TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    baseline_snapshot_id  TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    change_types_json     TEXT NOT NULL, -- ["NEW_FEATURE","BUG_FIX","REFACTOR","CONTRACT_CHANGE","DEPENDENCY_CHANGE"]
    requirement_refs_json TEXT NOT NULL,
    preserved_contracts_json TEXT NOT NULL,
    intended_deltas_json  TEXT NOT NULL,
    known_defect_ids_json TEXT NOT NULL DEFAULT '[]',
    allowed_paths_json    TEXT NOT NULL,
    forbidden_paths_json  TEXT NOT NULL DEFAULT '[]',
    forbidden_effects_json TEXT NOT NULL DEFAULT '[]',
    assumptions_json      TEXT NOT NULL DEFAULT '[]',
    unresolved_items_json TEXT NOT NULL DEFAULT '[]',
    profile_id            TEXT NOT NULL,
    profile_revision      INTEGER NOT NULL,
    risk_policy_version   TEXT NOT NULL,
    epistemic_status      TEXT NOT NULL CHECK (epistemic_status IN ('INFERRED', 'DECLARED', 'CONFIRMED')),
    intent_hash           TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (change_id, revision),
    FOREIGN KEY (profile_id, profile_revision) REFERENCES development_profiles(profile_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    assessment_id         TEXT PRIMARY KEY,
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    snapshot_hash         TEXT NOT NULL,
    assessment_phase      TEXT NOT NULL CHECK (assessment_phase IN ('PREFLIGHT', 'POST_DIFF')),
    risk_class            TEXT NOT NULL CHECK (risk_class IN ('R0', 'R1', 'R2', 'R3', 'R4')),
    dimensions_json       TEXT NOT NULL,
    escalation_reasons_json TEXT NOT NULL DEFAULT '[]',
    blocking_unresolved_json TEXT NOT NULL DEFAULT '[]',
    policy_hash           TEXT NOT NULL,
    assessor_kind         TEXT NOT NULL CHECK (assessor_kind IN ('DETERMINISTIC', 'HYBRID_LLM', 'HUMAN')),
    review_status         TEXT NOT NULL CHECK (review_status IN ('DRAFT', 'CONFIRMED', 'OVERRIDDEN')),
    assessment_hash       TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS oracle_bundles (
    oracle_bundle_id      TEXT PRIMARY KEY,
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    bundle_revision       INTEGER NOT NULL CHECK (bundle_revision >= 1),
    requirements_hash     TEXT NOT NULL,
    invariants_json       TEXT NOT NULL,
    forbidden_effects_json TEXT NOT NULL,
    normalization_policy_json TEXT NOT NULL,
    frozen_status         TEXT NOT NULL CHECK (frozen_status IN ('DRAFT', 'FROZEN', 'INVALIDATED')),
    frozen_by             TEXT,
    frozen_at             TEXT,
    oracle_hash           TEXT NOT NULL,
    UNIQUE (oracle_bundle_id, bundle_revision),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS verification_plans (
    plan_id               TEXT PRIMARY KEY,
    plan_revision         INTEGER NOT NULL CHECK (plan_revision >= 1),
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    risk_assessment_id    TEXT NOT NULL REFERENCES risk_assessments(assessment_id) ON DELETE RESTRICT,
    oracle_bundle_id      TEXT NOT NULL REFERENCES oracle_bundles(oracle_bundle_id) ON DELETE RESTRICT,
    required_stages_json  TEXT NOT NULL,
    not_applicable_stages_json TEXT NOT NULL DEFAULT '{}',
    excluded_scopes_json  TEXT NOT NULL DEFAULT '[]',
    analysis_bounds_json  TEXT NOT NULL,
    budget_limit_micro_usd INTEGER NOT NULL CHECK (budget_limit_micro_usd >= 0),
    policy_hash           TEXT NOT NULL,
    plan_hash             TEXT NOT NULL,
    frozen_status         TEXT NOT NULL CHECK (frozen_status IN ('ACTIVE', 'SUPERSEDED', 'INVALIDATED')),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS obligations (
    obligation_id         TEXT PRIMARY KEY,
    plan_id               TEXT NOT NULL REFERENCES verification_plans(plan_id) ON DELETE RESTRICT,
    requirement_id        TEXT NOT NULL,
    gate_type             TEXT NOT NULL CHECK (gate_type IN ('PREFLIGHT', 'RUNTIME')),
    check_type            TEXT NOT NULL,
    required              INTEGER NOT NULL DEFAULT 1 CHECK (required IN (0, 1)),
    applicable            INTEGER NOT NULL DEFAULT 1 CHECK (applicable IN (0, 1)),
    na_reason             TEXT,
    oracle_ref            TEXT NOT NULL,
    expected_evidence_kind TEXT NOT NULL CHECK (expected_evidence_kind IN ('STATIC', 'SIMULATED', 'ACTUAL')),
    allowed_collector     TEXT NOT NULL,
    freshness_rule        TEXT NOT NULL DEFAULT 'EXACT_MANIFEST'
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id                TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    active_plan_id        TEXT REFERENCES verification_plans(plan_id) ON DELETE RESTRICT,
    job_state             TEXT NOT NULL CHECK (job_state IN (
        'SNAPSHOTTED', 'ANALYZING', 'DESIGNING', 'PREFLIGHT', 'IMPLEMENTING',
        'DIFF_RECLASSIFYING', 'VERIFYING', 'APPROVAL_PENDING', 'APPROVED',
        'BASELINED', 'REWORK', 'WAITING', 'CANCEL_REQUESTED', 'CANCELLED', 'FAILED'
    )),
    candidate_quarantined INTEGER NOT NULL DEFAULT 0 CHECK (candidate_quarantined IN (0, 1)),
    egress_mode           TEXT NOT NULL DEFAULT 'DENY' CHECK (egress_mode IN ('DENY', 'ALLOWLIST')),
    authz_snapshot_hash   TEXT NOT NULL,
    budget_limit_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (budget_limit_micro_usd >= 0),
    reserved_micro_usd    INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
    spent_micro_usd       INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    cancel_epoch          INTEGER NOT NULL DEFAULT 0 CHECK (cancel_epoch >= 0),
    state_version         INTEGER NOT NULL DEFAULT 1 CHECK (state_version >= 1),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    idempotency_key       TEXT NOT NULL,
    request_identity_hash TEXT NOT NULL,
    resolved_manifest_hash TEXT NOT NULL,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    status                TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'TOMBSTONE_EXPIRED')),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    expires_at            TEXT NOT NULL,
    PRIMARY KEY (project_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS steps (
    step_id               TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    step_name             TEXT NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN (
        'ANALYZER', 'DESIGNER', 'VERIFIER_FREEZE', 'CODER', 'VERIFIER_RUN', 'APPROVER'
    )),
    manifest_hash         TEXT NOT NULL,
    step_status           TEXT NOT NULL CHECK (step_status IN (
        'CREATED', 'QUEUED', 'WAITING_RESOURCE', 'RUNNING', 'WAITING_INTERACTION',
        'SUCCEEDED', 'FAILED', 'BLOCKED', 'CANCEL_REQUESTED', 'CANCELLED', 'UNKNOWN_OUTCOME'
    )),
    lease_owner           TEXT,
    lease_epoch           INTEGER NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    lease_expires_at      TEXT,
    last_attempt_id       TEXT,
    output_refs_json      TEXT NOT NULL DEFAULT '[]',
    state_version         INTEGER NOT NULL DEFAULT 1 CHECK (state_version >= 1),
    UNIQUE (job_id, step_name, manifest_hash)
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id            TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    step_id               TEXT NOT NULL REFERENCES steps(step_id) ON DELETE RESTRICT,
    attempt_no            INTEGER NOT NULL CHECK (attempt_no >= 1),
    lease_epoch           INTEGER NOT NULL CHECK (lease_epoch >= 1),
    execution_status      TEXT NOT NULL CHECK (execution_status IN (
        'PLANNED', 'RESERVED', 'SENT', 'RUNNING', 'RETURNED', 'FAILED', 'CANCELLED', 'UNKNOWN_OUTCOME'
    )),
    quality_status        TEXT NOT NULL DEFAULT 'NOT_EVALUATED' CHECK (quality_status IN (
        'NOT_EVALUATED', 'CANDIDATE_VALIDATED', 'PASSED', 'FAILED', 'INCONCLUSIVE'
    )),
    reconciliation_state  TEXT NOT NULL DEFAULT 'NONE' CHECK (reconciliation_state IN ('NONE', 'REQUIRED', 'RESOLVED')),
    reconciliation_receipt TEXT,
    dispatch_key          TEXT NOT NULL UNIQUE,
    adapter_id            TEXT NOT NULL,
    started_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at           TEXT,
    UNIQUE (step_id, attempt_no)
);

CREATE TABLE IF NOT EXISTS run_manifests (
    manifest_hash         TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    gate_type             TEXT NOT NULL CHECK (gate_type IN ('PREFLIGHT', 'RUNTIME')),
    snapshot_hash         TEXT NOT NULL,
    candidate_model_hash  TEXT,
    candidate_tree_hash   TEXT,
    verification_plan_hash TEXT NOT NULL,
    oracle_hash           TEXT NOT NULL,
    scenario_set_hash     TEXT NOT NULL,
    toolchain_digest      TEXT NOT NULL,
    env_digest            TEXT NOT NULL,
    policy_hash           TEXT NOT NULL,
    profile_revision      INTEGER NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK (gate_type != 'RUNTIME' OR candidate_tree_hash IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS artifact_blobs (
    content_hash          TEXT PRIMARY KEY,
    storage_rel_path      TEXT NOT NULL UNIQUE,
    byte_size             INTEGER NOT NULL CHECK (byte_size >= 0),
    media_type            TEXT NOT NULL DEFAULT 'application/octet-stream',
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS artifact_occurrences (
    occurrence_id         TEXT PRIMARY KEY,
    blob_hash             TEXT NOT NULL REFERENCES artifact_blobs(content_hash) ON DELETE RESTRICT,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    attempt_id            TEXT REFERENCES attempts(attempt_id) ON DELETE RESTRICT,
    manifest_hash         TEXT REFERENCES run_manifests(manifest_hash) ON DELETE RESTRICT,
    artifact_kind         TEXT NOT NULL,
    producer_id           TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,
    data_classification   INTEGER NOT NULL DEFAULT 0 CHECK (data_classification BETWEEN 0 AND 3),
    egress_allowed_mask   INTEGER NOT NULL DEFAULT 0, -- 0=외부전송 금지
    status                TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DELETED_REDACT')),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (project_id, job_id, producer_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id        TEXT PRIMARY KEY,
    manifest_hash         TEXT NOT NULL REFERENCES run_manifests(manifest_hash) ON DELETE RESTRICT,
    obligation_id         TEXT NOT NULL REFERENCES obligations(obligation_id) ON DELETE RESTRICT,
    attempt_id            TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE RESTRICT,
    collector_id          TEXT NOT NULL,
    evidence_kind         TEXT NOT NULL CHECK (evidence_kind IN ('STATIC', 'SIMULATED', 'ACTUAL')),
    execution_status      TEXT NOT NULL CHECK (execution_status IN (
        'COMPLETED', 'ERROR', 'TIMED_OUT', 'CANCELLED'
    )),
    collected_count       INTEGER NOT NULL DEFAULT 0 CHECK (collected_count >= 0),
    executed_count        INTEGER NOT NULL DEFAULT 0 CHECK (executed_count >= 0),
    skipped_required_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_required_count >= 0),
    subcheck_failures     INTEGER NOT NULL DEFAULT 0 CHECK (subcheck_failures >= 0),
    requirement_violated  INTEGER NOT NULL DEFAULT 0 CHECK (requirement_violated IN (0, 1)),
    unexpected_effects_count INTEGER NOT NULL DEFAULT 0 CHECK (unexpected_effects_count >= 0),
    regression_detected   INTEGER NOT NULL DEFAULT 0 CHECK (regression_detected IN (0, 1)),
    bounds_exceeded       INTEGER NOT NULL DEFAULT 0 CHECK (bounds_exceeded IN (0, 1)),
    unsupported_semantics INTEGER NOT NULL DEFAULT 0 CHECK (unsupported_semantics IN (0, 1)),
    evidence_occurrence_id TEXT REFERENCES artifact_occurrences(occurrence_id) ON DELETE RESTRICT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS gate_decisions (
    decision_id           TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    manifest_hash         TEXT NOT NULL REFERENCES run_manifests(manifest_hash) ON DELETE RESTRICT,
    plan_id               TEXT NOT NULL REFERENCES verification_plans(plan_id) ON DELETE RESTRICT,
    gate_type             TEXT NOT NULL CHECK (gate_type IN ('PREFLIGHT', 'RUNTIME')),
    decision              TEXT NOT NULL CHECK (decision IN ('PASS', 'FAIL', 'HOLD')),
    violated_properties_json TEXT NOT NULL DEFAULT '[]',
    missing_evidence_json TEXT NOT NULL DEFAULT '[]',
    reason_codes_json     TEXT NOT NULL DEFAULT '[]',
    evidence_set_hash     TEXT NOT NULL,
    policy_hash           TEXT NOT NULL,
    decided_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id           TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    decision_id           TEXT NOT NULL REFERENCES gate_decisions(decision_id) ON DELETE RESTRICT,
    candidate_tree_hash   TEXT NOT NULL,
    verification_plan_hash TEXT NOT NULL,
    oracle_hash           TEXT NOT NULL,
    evidence_set_hash     TEXT NOT NULL,
    policy_hash           TEXT NOT NULL,
    approver_principal_id TEXT NOT NULL,
    approval_scope        TEXT NOT NULL CHECK (approval_scope IN ('BASELINE_PROMOTION', 'WAIVER')),
    status                TEXT NOT NULL DEFAULT 'VALID' CHECK (status IN ('VALID', 'INVALIDATED', 'CONSUMED')),
    invalidation_reason   TEXT,
    approved_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS baselines (
    baseline_scope        TEXT PRIMARY KEY, -- 예: "proj-1:main"
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    baseline_version      INTEGER NOT NULL CHECK (baseline_version >= 1),
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    candidate_tree_hash   TEXT NOT NULL,
    approval_id           TEXT NOT NULL REFERENCES approvals(approval_id) ON DELETE RESTRICT,
    promoted_by           TEXT NOT NULL,
    promoted_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS event_ledger (
    event_seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    job_id                TEXT REFERENCES jobs(job_id) ON DELETE RESTRICT,
    entity_type           TEXT NOT NULL,
    entity_id             TEXT NOT NULL,
    event_type            TEXT NOT NULL,
    actor_id              TEXT NOT NULL,
    payload_json          TEXT NOT NULL,
    payload_hash          TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- =============================================================================
-- TIER B. DURABILITY · GRAPH · LOGIC/SCENARIO · DECISION · REUSE · RAG 레이어
-- =============================================================================

CREATE TABLE IF NOT EXISTS budget_reservations (
    reservation_id        TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    attempt_id            TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE RESTRICT,
    reserved_micro_usd    INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    actual_micro_usd      INTEGER CHECK (actual_micro_usd >= 0),
    status                TEXT NOT NULL CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED')),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    settled_at            TEXT
);

CREATE TABLE IF NOT EXISTS effect_journal (
    effect_id             TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    attempt_id            TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE RESTRICT,
    effect_kind           TEXT NOT NULL,
    logical_key           TEXT NOT NULL,
    payload_hash          TEXT NOT NULL,
    ordering_group        TEXT,
    effect_status         TEXT NOT NULL CHECK (effect_status IN (
        'INTENT', 'ACK', 'TIMEOUT', 'REJECTED', 'UNKNOWN', 'RECONCILED_OK', 'RECONCILED_FAIL'
    )),
    external_receipt      TEXT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (job_id, effect_kind, logical_key)
);

CREATE TABLE IF NOT EXISTS outbox_messages (
    outbox_id             TEXT PRIMARY KEY,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    topic                 TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL UNIQUE,
    payload_json          TEXT NOT NULL,
    delivery_status       TEXT NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING', 'DISPATCHED', 'DEAD_LETTER')),
    attempts              INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS inbox_events (
    consumer_id           TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,
    received_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (consumer_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS graph_nodes (
    node_id               TEXT PRIMARY KEY,
    logical_id            TEXT NOT NULL,
    revision_id           TEXT NOT NULL,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    kind                  TEXT NOT NULL CHECK (kind IN (
        'project','requirement','capability','use_case','component','endpoint',
        'schema','table','symbol','effect_site','test','run','evidence','decision'
    )),
    layer                 TEXT NOT NULL CHECK (layer IN ('L0','L1','L2','L3','L4','L5','L6','L7')),
    name                  TEXT NOT NULL,
    relative_path_nfc     TEXT,
    start_line            INTEGER,
    end_line              INTEGER,
    tombstoned            INTEGER NOT NULL DEFAULT 0 CHECK (tombstoned IN (0, 1))
);

CREATE TABLE IF NOT EXISTS graph_edges (
    edge_id               TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    valid_snapshot_id     TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    from_id               TEXT NOT NULL REFERENCES graph_nodes(node_id) ON DELETE RESTRICT,
    to_id                 TEXT NOT NULL REFERENCES graph_nodes(node_id) ON DELETE RESTRICT,
    relation              TEXT NOT NULL CHECK (relation IN (
        'implements','calls','reads','writes','emits','consumes',
        'depends_on','verifies','observed_in','derived_from','contradicts'
    )),
    resolution_kind       TEXT NOT NULL CHECK (resolution_kind IN (
        'STATIC_RESOLVED','STATIC_POSSIBLE','RUNTIME_OBSERVED','INFERRED','UNRESOLVED'
    )),
    tombstoned            INTEGER NOT NULL DEFAULT 0 CHECK (tombstoned IN (0, 1))
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id              TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    subject_ref           TEXT NOT NULL,
    predicate             TEXT NOT NULL,
    object_ref_or_value   TEXT NOT NULL,
    epistemic_status      TEXT NOT NULL CHECK (epistemic_status IN (
        'CONFIRMED','DECLARED','INFERRED','CONFLICT','UNKNOWN'
    )),
    freshness             TEXT NOT NULL DEFAULT 'FRESH' CHECK (freshness IN ('FRESH','STALE','INVALIDATED')),
    extractor_version     TEXT NOT NULL,
    created_event_seq     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS gaps (
    gap_id                TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    snapshot_id           TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    required_ref          TEXT NOT NULL,
    observed_ref          TEXT,
    kind                  TEXT NOT NULL,
    severity              TEXT NOT NULL CHECK (severity IN ('BLOCKING_UNRESOLVED','NON_BLOCKING_UNRESOLVED','CONFLICT')),
    resolution_status     TEXT NOT NULL DEFAULT 'OPEN' CHECK (resolution_status IN ('OPEN','WAIVED','RESOLVED'))
);

CREATE TABLE IF NOT EXISTS scope_waivers (
    waiver_id             TEXT PRIMARY KEY,
    gap_id                TEXT NOT NULL REFERENCES gaps(gap_id) ON DELETE RESTRICT,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    expires_snapshot_id   TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    reason                TEXT NOT NULL,
    signed_by             TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS logic_models (
    model_id              TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    change_id             TEXT NOT NULL,
    change_revision       INTEGER NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN ('BASELINE','CANDIDATE','NEW')),
    logic_ir_json         TEXT NOT NULL,
    logic_ir_hash         TEXT NOT NULL,
    ir_semantics_version  TEXT NOT NULL,
    bounds_json           TEXT NOT NULL,
    unsupported_features_json TEXT NOT NULL DEFAULT '[]',
    review_status         TEXT NOT NULL CHECK (review_status IN ('INFERRED','APPROVED','REJECTED')),
    PRIMARY KEY (model_id, revision),
    FOREIGN KEY (change_id, change_revision) REFERENCES change_intents(change_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS scenarios (
    scenario_id           TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    requirement_ids_json  TEXT NOT NULL,
    axis                  TEXT NOT NULL CHECK (axis IN (
        'NORMAL','EXCEPTION','BOUNDARY','COMPOSITE','CONCURRENCY','TIME','FAULT','AUTHZ'
    )),
    commands_json         TEXT NOT NULL,
    fault_plan_json       TEXT NOT NULL DEFAULT '{}',
    expected_observations_json TEXT NOT NULL,
    oracle_hash           TEXT NOT NULL,
    required              INTEGER NOT NULL DEFAULT 1 CHECK (required IN (0, 1)),
    PRIMARY KEY (scenario_id, revision)
);

CREATE TABLE IF NOT EXISTS engineering_decisions (
    engineering_decision_id TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    change_id             TEXT,
    snapshot_id           TEXT REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    problem               TEXT NOT NULL,
    selected_option       TEXT NOT NULL,
    rationale             TEXT NOT NULL,
    rejected_options_json TEXT NOT NULL,
    tradeoffs_json        TEXT NOT NULL,
    applicability_json    TEXT NOT NULL,
    invalidation_triggers_json TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('PROPOSED','ACCEPTED','REJECTED','SUPERSEDED','RETIRED')),
    supersedes_revision   INTEGER,
    decision_hash         TEXT NOT NULL,
    created_event_seq     INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (engineering_decision_id, revision)
);

CREATE TABLE IF NOT EXISTS decision_outcomes (
    outcome_id            TEXT PRIMARY KEY,
    engineering_decision_id TEXT NOT NULL,
    decision_revision     INTEGER NOT NULL,
    job_id                TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    outcome_status        TEXT NOT NULL CHECK (outcome_status IN (
        'OBSERVED_SUPPORT','OBSERVED_CONTRADICTION','INCONCLUSIVE'
    )),
    evidence_occurrence_id TEXT REFERENCES artifact_occurrences(occurrence_id) ON DELETE RESTRICT,
    notes                 TEXT NOT NULL,
    recorded_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (engineering_decision_id, decision_revision)
        REFERENCES engineering_decisions(engineering_decision_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS reuse_assets (
    asset_id              TEXT NOT NULL,
    revision              INTEGER NOT NULL CHECK (revision >= 1),
    source_project_id     TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    asset_kind            TEXT NOT NULL CHECK (asset_kind IN (
        'PARSER_ADAPTER','LOGIC_MODEL','SCENARIO_ORACLE','DOMAIN_CONTRACT',
        'ENGINEERING_DECISION','FAILURE_PATTERN','IMPLEMENTATION_RECIPE'
    )),
    artifact_hash         TEXT NOT NULL,
    capability_summary    TEXT NOT NULL,
    applicability_json    TEXT NOT NULL,
    supported_versions_json TEXT NOT NULL,
    known_failures_json   TEXT NOT NULL DEFAULT '[]',
    lifecycle_status      TEXT NOT NULL CHECK (lifecycle_status IN ('ACTIVE','DEPRECATED','RETIRED')),
    created_event_seq     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, revision)
);

CREATE TABLE IF NOT EXISTS reuse_applications (
    application_id        TEXT PRIMARY KEY,
    asset_id              TEXT NOT NULL,
    asset_revision        INTEGER NOT NULL,
    target_project_id     TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    target_job_id         TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    compatibility_passed  INTEGER NOT NULL CHECK (compatibility_passed IN (0, 1)),
    rejection_reason      TEXT,
    applied_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (asset_id, asset_revision) REFERENCES reuse_assets(asset_id, revision) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS deletion_events (
    deletion_event_id     TEXT PRIMARY KEY,
    target_table          TEXT NOT NULL,
    target_pk             TEXT NOT NULL,
    reason                TEXT NOT NULL,
    actor_id              TEXT NOT NULL,
    deleted_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- =============================================================================
-- RAG 코퍼스 · 한국어/코드 혼합 FTS5 · 비동기 색인 Outbox
-- =============================================================================

CREATE TABLE IF NOT EXISTS rag_chunks (
    chunk_seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id              TEXT NOT NULL UNIQUE,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    snapshot_id           TEXT REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    corpus_kind           TEXT NOT NULL CHECK (corpus_kind IN (
        'CODE_SYMBOL','DOC_CONTRACT','GRAPH_CLAIM_GAP','ENGINEERING_DECISION',
        'REUSE_ASSET','FAILURE_PATTERN'
    )),
    authority_tier        INTEGER NOT NULL CHECK (authority_tier BETWEEN 1 AND 5),
    epistemic_status      TEXT NOT NULL CHECK (epistemic_status IN (
        'CONFIRMED','DECLARED','INFERRED','CONFLICT','UNKNOWN'
    )),
    source_ref            TEXT NOT NULL, -- logical_id 또는 relative_path_nfc
    symbol_name           TEXT NOT NULL DEFAULT '',
    relative_path_nfc     TEXT NOT NULL DEFAULT '',
    title_or_req_id       TEXT NOT NULL DEFAULT '',
    body_text             TEXT NOT NULL,
    search_tokens         TEXT NOT NULL, -- 전처리된 영문식별자 분해 + 한국어 2-gram 토큰
    content_hash          TEXT NOT NULL,
    chunker_version       TEXT NOT NULL,
    tokenizer_version     TEXT NOT NULL,
    data_classification   INTEGER NOT NULL DEFAULT 0 CHECK (data_classification BETWEEN 0 AND 3),
    egress_allowed_mask   INTEGER NOT NULL DEFAULT 0,
    has_contradiction     INTEGER NOT NULL DEFAULT 0 CHECK (has_contradiction IN (0, 1)),
    created_event_seq     INTEGER NOT NULL DEFAULT 0,
    tombstone_at          TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5 (
    symbol_name,
    relative_path_nfc,
    title_or_req_id,
    search_tokens,
    content='rag_chunks',
    content_rowid='chunk_seq',
    tokenize='unicode61 remove_diacritics 0'
);

CREATE TRIGGER IF NOT EXISTS rag_chunks_ai AFTER INSERT ON rag_chunks BEGIN
    INSERT INTO rag_chunks_fts(rowid, symbol_name, relative_path_nfc, title_or_req_id, search_tokens)
    VALUES (new.chunk_seq, new.symbol_name, new.relative_path_nfc, new.title_or_req_id, new.search_tokens);
END;

CREATE TRIGGER IF NOT EXISTS rag_chunks_ad AFTER DELETE ON rag_chunks BEGIN
    INSERT INTO rag_chunks_fts(rag_chunks_fts, rowid, symbol_name, relative_path_nfc, title_or_req_id, search_tokens)
    VALUES ('delete', old.chunk_seq, old.symbol_name, old.relative_path_nfc, old.title_or_req_id, old.search_tokens);
END;

CREATE TRIGGER IF NOT EXISTS rag_chunks_au AFTER UPDATE ON rag_chunks BEGIN
    INSERT INTO rag_chunks_fts(rag_chunks_fts, rowid, symbol_name, relative_path_nfc, title_or_req_id, search_tokens)
    VALUES ('delete', old.chunk_seq, old.symbol_name, old.relative_path_nfc, old.title_or_req_id, old.search_tokens);
    INSERT INTO rag_chunks_fts(rowid, symbol_name, relative_path_nfc, title_or_req_id, search_tokens)
    VALUES (new.chunk_seq, new.symbol_name, new.relative_path_nfc, new.title_or_req_id, new.search_tokens);
END;

CREATE TABLE IF NOT EXISTS rag_index_outbox (
    index_job_id          TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    snapshot_id           TEXT REFERENCES snapshots(snapshot_id) ON DELETE RESTRICT,
    chunk_id              TEXT NOT NULL,
    op_kind               TEXT NOT NULL CHECK (op_kind IN ('UPSERT','TOMBSTONE')),
    status                TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','DONE','FAILED')),
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS rag_chunk_embeddings (
    chunk_seq             INTEGER PRIMARY KEY REFERENCES rag_chunks(chunk_seq) ON DELETE CASCADE,
    embed_model_digest    TEXT NOT NULL,
    vector_dim            INTEGER NOT NULL CHECK (vector_dim > 0),
    embedding_blob        BLOB NOT NULL
);

-- =============================================================================
-- APPEND-ONLY 불변 트리거 (AC28 · 감사 원장 보호)
-- =============================================================================

CREATE TRIGGER IF NOT EXISTS prevent_event_ledger_update BEFORE UPDATE ON event_ledger BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_EVENT_LEDGER_UPDATE_FORBIDDEN');
END;
CREATE TRIGGER IF NOT EXISTS prevent_event_ledger_delete BEFORE DELETE ON event_ledger BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_EVENT_LEDGER_DELETE_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS prevent_engineering_decision_update BEFORE UPDATE ON engineering_decisions BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_DECISION_UPDATE_FORBIDDEN');
END;
CREATE TRIGGER IF NOT EXISTS prevent_engineering_decision_delete BEFORE DELETE ON engineering_decisions BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_DECISION_DELETE_FORBIDDEN');
END;

-- =============================================================================
-- 조회 · 조인 핵심 인덱스
-- =============================================================================

CREATE INDEX IF NOT EXISTS idx_snapshots_proj_seq ON snapshots(project_id, created_event_seq);
CREATE INDEX IF NOT EXISTS idx_jobs_proj_state ON jobs(project_id, job_state);
CREATE INDEX IF NOT EXISTS idx_steps_job_status ON steps(job_id, step_status);
CREATE INDEX IF NOT EXISTS idx_graph_edges_from ON graph_edges(project_id, valid_snapshot_id, from_id, tombstoned);
CREATE INDEX IF NOT EXISTS idx_graph_edges_to ON graph_edges(project_id, valid_snapshot_id, to_id, tombstoned);
CREATE INDEX IF NOT EXISTS idx_claims_proj_status ON claims(project_id, snapshot_id, epistemic_status, freshness);
CREATE INDEX IF NOT EXISTS idx_occurrences_acl ON artifact_occurrences(blob_hash, project_id, status);
CREATE INDEX IF NOT EXISTS idx_ledger_job_seq ON event_ledger(job_id, event_seq);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_filter ON rag_chunks(
    project_id, snapshot_id, corpus_kind, data_classification, created_event_seq, tombstone_at
);
CREATE INDEX IF NOT EXISTS idx_rag_outbox_pending ON rag_index_outbox(status, created_at);
