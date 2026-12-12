from __future__ import annotations

from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .canonical import sha256_canonical


class JobState(str, Enum):
    SNAPSHOTTED = "SNAPSHOTTED"
    ANALYZING = "ANALYZING"
    DESIGNING = "DESIGNING"
    PREFLIGHT = "PREFLIGHT"
    IMPLEMENTING = "IMPLEMENTING"
    DIFF_RECLASSIFYING = "DIFF_RECLASSIFYING"
    VERIFYING = "VERIFYING"
    APPROVAL_PENDING = "APPROVAL_PENDING"
    APPROVED = "APPROVED"
    BASELINED = "BASELINED"
    REWORK = "REWORK"
    WAITING = "WAITING"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


class AttemptExecution(str, Enum):
    PLANNED = "PLANNED"
    RESERVED = "RESERVED"
    SENT = "SENT"
    RUNNING = "RUNNING"
    RETURNED = "RETURNED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNKNOWN_OUTCOME = "UNKNOWN_OUTCOME"


class AttemptQuality(str, Enum):
    NOT_EVALUATED = "NOT_EVALUATED"
    CANDIDATE_VALIDATED = "CANDIDATE_VALIDATED"
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


class RiskClass(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"


RISK_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3, "R4": 4}


class EpistemicStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    DECLARED = "DECLARED"
    INFERRED = "INFERRED"
    CONFLICT = "CONFLICT"
    UNKNOWN = "UNKNOWN"


class GateDecisionType(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    HOLD = "HOLD"


class ReasonCode(str, Enum):
    REQUIREMENT_VIOLATION = "REQUIREMENT_VIOLATION"
    UNEXPECTED_EFFECT = "UNEXPECTED_EFFECT"
    REGRESSION_DETECTED = "REGRESSION_DETECTED"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    NO_REQUIRED_CHECKS_EXECUTED = "NO_REQUIRED_CHECKS_EXECUTED"
    REQUIRED_CHECK_SKIPPED = "REQUIRED_CHECK_SKIPPED"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    EXECUTION_INCOMPLETE = "EXECUTION_INCOMPLETE"
    ORACLE_UNFROZEN = "ORACLE_UNFROZEN"
    UNSUPPORTED_SEMANTICS = "UNSUPPORTED_SEMANTICS"
    IMPACT_INCOMPLETE = "IMPACT_INCOMPLETE"
    PATH_NOT_OBSERVED = "PATH_NOT_OBSERVED"
    UNAPPROVED_NA = "UNAPPROVED_NA"
    MISSING_REQUIRED_OBLIGATION = "MISSING_REQUIRED_OBLIGATION"
    POST_DIFF_REQUIRES_BLIND_ORACLE_FREEZE = "POST_DIFF_REQUIRES_BLIND_ORACLE_FREEZE"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    STALE_LEASE_EPOCH = "STALE_LEASE_EPOCH"
    CAS_CONFLICT = "CAS_CONFLICT"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    EXTERNAL_DISALLOWED = "EXTERNAL_DISALLOWED"
    DIMENSION_MISMATCH = "DIMENSION_MISMATCH"
    MISSING_EXACT_SOURCE = "MISSING_EXACT_SOURCE"


GateType = Literal["PREFLIGHT", "RUNTIME"]
EvidenceKind = Literal["STATIC", "SIMULATED", "ACTUAL"]


class DomainModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ObligationModel(DomainModel):
    obligation_id: str
    plan_id: str = ""
    requirement_id: str = ""
    gate_type: GateType
    check_type: str = ""
    required: bool = True
    applicable: bool = True
    na_reason: str | None = None
    oracle_ref: str = ""
    expected_evidence_kind: EvidenceKind = "ACTUAL"
    allowed_collector: str
    freshness_rule: str = "EXACT_MANIFEST"


class ObservationModel(DomainModel):
    observation_id: str = Field(default_factory=lambda: str(uuid4()))
    obligation_id: str
    run_manifest_hash: str
    attempt_id: str = ""
    collector_id: str
    evidence_kind: EvidenceKind = "ACTUAL"
    execution_status: Literal["COMPLETED", "ERROR", "TIMED_OUT", "CANCELLED"] = "COMPLETED"
    collected_count: int = Field(default=0, ge=0, strict=True)
    executed_count: int = Field(default=0, ge=0, strict=True)
    skipped_required_count: int = Field(default=0, ge=0, strict=True)
    subcheck_failures: int = Field(default=0, ge=0, strict=True)
    requirement_violated: bool = False
    unexpected_effects_count: int = Field(default=0, ge=0, strict=True)
    regression_detected: bool = False
    bounds_exceeded: bool = False
    unsupported_semantics: bool = False
    evidence_occurrence_id: str | None = None


class RunManifestModel(DomainModel):
    manifest_hash: str = ""
    job_id: str
    gate_type: GateType
    snapshot_hash: str = ""
    candidate_model_hash: str | None = None
    candidate_tree_hash: str | None = None
    verification_plan_hash: str
    oracle_hash: str = ""
    scenario_set_hash: str = ""
    toolchain_digest: str = ""
    env_digest: str = ""
    policy_hash: str
    profile_revision: int = Field(default=1, ge=1, strict=True)

    @model_validator(mode="after")
    def fill_hash(self) -> RunManifestModel:
        if not self.manifest_hash:
            self.manifest_hash = sha256_canonical(self.model_dump(mode="json", exclude={"manifest_hash"}))
        return self


class VerificationPlanModel(DomainModel):
    plan_id: str
    plan_hash: str
    plan_revision: int = Field(default=1, ge=1, strict=True)
    change_id: str = ""
    change_revision: int = Field(default=1, ge=1, strict=True)
    risk_assessment_id: str = ""
    risk_class: RiskClass = RiskClass.R0
    oracle_bundle_id: str = ""
    oracle_frozen: bool = True
    required_stages: list[str] = Field(default_factory=list)
    not_applicable_stages: dict[str, str] = Field(default_factory=dict)
    excluded_scopes: list[str] = Field(default_factory=list)
    analysis_bounds: dict[str, Any] = Field(default_factory=dict)
    budget_limit_micro_usd: int = Field(default=0, ge=0, strict=True)
    policy_hash: str
    frozen_status: Literal["ACTIVE", "SUPERSEDED", "INVALIDATED"] = "ACTIVE"


class GateDecisionModel(DomainModel):
    decision_id: str = Field(default_factory=lambda: str(uuid4()))
    job_id: str
    manifest_hash: str
    plan_id: str
    gate_type: GateType
    decision: GateDecisionType
    violated_properties: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    evidence_set_hash: str
    policy_hash: str


class ApprovalRequestModel(DomainModel):
    job_id: str
    change_id: str
    change_revision: int = Field(ge=1, strict=True)
    decision_id: str
    candidate_tree_hash: str
    verification_plan_hash: str
    oracle_hash: str
    evidence_set_hash: str
    policy_hash: str
    approver_principal_id: str
    scope: Literal["BASELINE_PROMOTION", "WAIVER"] = "BASELINE_PROMOTION"


class ArtifactOccurrenceModel(DomainModel):
    occurrence_id: str
    blob_hash: str
    project_id: str
    job_id: str
    attempt_id: str | None = None
    manifest_hash: str | None = None
    artifact_kind: str
    producer_id: str
    idempotency_key: str
    data_classification: int = Field(default=0, ge=0, le=3, strict=True)
    egress_allowed_mask: int = Field(default=0, ge=0, strict=True)
    status: Literal["ACTIVE", "DELETED_REDACT"] = "ACTIVE"
    created_at: str | None = None


class StepDisposition(DomainModel):
    action: Literal["EXECUTE_NEW", "ABORT_HOLD", "REUSE_RECORDED_OUTPUT",
                    "RECONCILE_FIRST", "ACQUIRE_NEW_EPOCH_AND_RETRY"]
    reason: str | None = None
    attempt_id: str | None = None
    output_refs: list[str] = Field(default_factory=list)
