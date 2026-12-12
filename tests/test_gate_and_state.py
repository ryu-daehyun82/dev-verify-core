from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import threading

import pytest
from pydantic import ValidationError

from dev_verify_core.canonical import canonical_json_bytes
from dev_verify_core.gate import (ALLOWED_JOB_TRANSITIONS, APPROVAL_BINDINGS, ApprovalInvalidError,
                                  ApprovalService, BaselineService, GateService, InvalidTransitionError,
                                  JobStateMachine, LeaseBusyError, LeaseManager, OutboxInboxService,
                                  reconcile_step_before_run)
from dev_verify_core.models import (ApprovalRequestModel, ArtifactOccurrenceModel, GateDecisionModel,
                                    JobState, ObligationModel, ObservationModel, RunManifestModel,
                                    StepDisposition, VerificationPlanModel)
from dev_verify_core.storage import CASArtifactStore, CasConflictError, IdempotencyConflictError, SingleWriterDB, StaleLeaseEpochError


def inputs():
    plan = VerificationPlanModel(plan_id="plan", plan_hash="planhash", policy_hash="policy")
    manifest = RunManifestModel(manifest_hash="manifest", job_id="j", gate_type="RUNTIME", candidate_tree_hash="tree",
                                verification_plan_hash="planhash", oracle_hash="oraclehash", policy_hash="policy")
    obligation = ObligationModel(obligation_id="check", plan_id="plan", gate_type="RUNTIME", allowed_collector="pytest")
    observation = ObservationModel(obligation_id="check", run_manifest_hash="manifest", collector_id="pytest",
                                   collected_count=1, executed_count=1)
    return plan, manifest, obligation, observation


def evaluate(*, plan_update=None, manifest_update=None, obligation_update=None, observation_update=None):
    plan, manifest, obligation, observation = inputs()
    return GateService().evaluate_gate(
        "RUNTIME", plan.model_copy(update=plan_update or {}), manifest.model_copy(update=manifest_update or {}),
        [obligation.model_copy(update=obligation_update or {})], [observation.model_copy(update=observation_update or {})], "policy")


def test_gate_pass_and_evidence_order_stability():
    assert evaluate().decision == "PASS"
    plan, manifest, obl, obs = inputs()
    second = obs.model_copy(update={"observation_id": "second"})
    service = GateService()
    first = service.evaluate_gate("RUNTIME", plan, manifest, [obl], [obs, second], "policy")
    reverse = service.evaluate_gate("RUNTIME", plan, manifest, [obl], [second, obs], "policy")
    assert first.evidence_set_hash == reverse.evidence_set_hash


@pytest.mark.parametrize("update,reason", [
    ({"collected_count": 0}, "NO_REQUIRED_CHECKS_EXECUTED"),  # AC01
    ({"skipped_required_count": 1}, "REQUIRED_CHECK_SKIPPED"),  # AC02
    ({"executed_count": 0}, "REQUIRED_CHECK_SKIPPED"),
    ({"run_manifest_hash": "old-candidate"}, "STALE_EVIDENCE"),  # AC04
    ({"collector_id": "impostor"}, "STALE_EVIDENCE"),
    ({"bounds_exceeded": True}, "UNSUPPORTED_SEMANTICS"),  # AC06
    ({"unsupported_semantics": True}, "UNSUPPORTED_SEMANTICS"),
    ({"execution_status": "ERROR"}, "EXECUTION_INCOMPLETE"),  # AC18
    ({"execution_status": "TIMED_OUT"}, "EXECUTION_INCOMPLETE"),
    ({"execution_status": "CANCELLED"}, "EXECUTION_INCOMPLETE"),
    ({"evidence_kind": "SIMULATED"}, "MISSING_REQUIRED_OBLIGATION"),
])
def test_gate_holds(update, reason):
    result = evaluate(observation_update=update)
    assert result.decision == "HOLD"
    assert reason in result.reason_codes


@pytest.mark.parametrize("update,reason", [
    ({"subcheck_failures": 1}, "REQUIREMENT_VIOLATION"),  # AC03
    ({"requirement_violated": True}, "REQUIREMENT_VIOLATION"),
    ({"unexpected_effects_count": 1}, "UNEXPECTED_EFFECT"),
    ({"regression_detected": True}, "REGRESSION_DETECTED"),
])
def test_gate_failures(update, reason):
    result = evaluate(observation_update=update)
    assert result.decision == "FAIL" and reason in result.reason_codes


def test_gate_fail_dominates_hold_and_duplicate_green_wrapper():
    result = evaluate(observation_update={"subcheck_failures": 1, "bounds_exceeded": True})
    assert result.decision == "FAIL" and result.missing_evidence
    plan, manifest, obl, obs = inputs()
    failure = obs.model_copy(update={"subcheck_failures": 1})
    assert GateService().evaluate_gate("RUNTIME", plan, manifest, [obl], [failure, obs], "policy").decision == "FAIL"
    result = evaluate(manifest_update={"policy_hash": "drift"}, observation_update={"collected_count": 0})
    assert result.decision == "FAIL" and "POLICY_VIOLATION" in result.reason_codes


def test_gate_plan_policy_tree_and_oracle_identity():
    assert evaluate(manifest_update={"verification_plan_hash": "old"}).decision == "HOLD"
    assert evaluate(manifest_update={"candidate_tree_hash": None}).decision == "HOLD"
    assert evaluate(manifest_update={"gate_type": "PREFLIGHT"}).decision == "HOLD"
    assert evaluate(plan_update={"policy_hash": "drift"}).decision == "FAIL"
    assert evaluate(plan_update={"oracle_frozen": False}).decision == "HOLD"
    assert evaluate(plan_update={"frozen_status": "SUPERSEDED"}).decision == "HOLD"


def test_gate_missing_required_and_empty_evidence():
    plan, manifest, obl, obs = inputs()
    service = GateService()
    result = service.evaluate_gate("RUNTIME", plan, manifest, [obl], [], "policy")
    assert result.decision == "HOLD" and "MISSING_REQUIRED_OBLIGATION" in result.reason_codes
    assert service.evaluate_gate("RUNTIME", plan, manifest, [], [], "policy").decision == "HOLD"
    optional = obl.model_copy(update={"required": False})
    assert service.evaluate_gate("RUNTIME", plan, manifest, [optional], [], "policy").decision == "HOLD"
    static = obl.model_copy(update={"gate_type": "PREFLIGHT", "expected_evidence_kind": "STATIC"})
    preflight = manifest.model_copy(update={"gate_type": "PREFLIGHT", "candidate_tree_hash": None})
    static_obs = obs.model_copy(update={"evidence_kind": "STATIC"})
    assert service.evaluate_gate("PREFLIGHT", plan, preflight, [static], [static_obs], "policy").decision == "PASS"


@pytest.mark.parametrize("risk,approved,applicable,expected", [
    ("R0", True, False, "PASS"), ("R1", True, False, "PASS"),  # AC22
    ("R2", True, False, "HOLD"), ("R4", True, False, "HOLD"),
    ("R0", False, False, "HOLD"), ("R0", True, True, "HOLD"),
])
def test_ac22_only_approved_low_risk_na(risk, approved, applicable, expected):
    plan, manifest, obl, obs = inputs()
    plan = plan.model_copy(update={"risk_class": risk, "not_applicable_stages": {"check": "approved documentation only"} if approved else {}})
    obl = obl.model_copy(update={"applicable": applicable})
    result = GateService().evaluate_gate("RUNTIME", plan, manifest, [obl], [], "policy")
    assert result.decision == expected
    if not applicable and expected == "HOLD":
        assert "UNAPPROVED_NA" in result.reason_codes


def create_pass(db):
    decision = evaluate()
    GateService.record_decision(db, decision)
    return decision


def approve(db, decision, **updates):
    values = dict(job_id="j", change_id="c", change_revision=1, decision_id=decision.decision_id,
                  candidate_tree_hash="tree", verification_plan_hash="planhash", oracle_hash="oraclehash",
                  evidence_set_hash=decision.evidence_set_hash, policy_hash="policy", approver_principal_id="human")
    values.update(updates)
    return ApprovalService.create_approval(db, **values)


def approval_hashes(decision):
    return dict(decision_id=decision.decision_id, candidate_tree_hash="tree", verification_plan_hash="planhash",
                oracle_hash="oraclehash", evidence_set_hash=decision.evidence_set_hash, policy_hash="policy")


def test_record_decision_and_event_atomic(db):
    decision = create_pass(db)
    with db.read_conn() as conn:
        recorded = conn.execute("SELECT * FROM gate_decisions").fetchone()
        event = conn.execute("SELECT * FROM event_ledger").fetchone()
        assert recorded["decision"] == "PASS"
        assert event["payload_json"] == canonical_json_bytes(decision.model_dump(mode="json")).decode()
    with pytest.raises(RuntimeError):
        with db.immediate_tx():
            create_pass(db)
            raise RuntimeError()
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM gate_decisions").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM event_ledger").fetchone()[0] == 1


@pytest.mark.parametrize("decision_type", ["HOLD", "FAIL"])
def test_approval_rejects_nonpass(db, decision_type):
    decision = evaluate(observation_update={"collected_count": 0} if decision_type == "HOLD" else {"subcheck_failures": 1})
    GateService.record_decision(db, decision)
    with pytest.raises(ApprovalInvalidError):
        approve(db, decision)


@pytest.mark.parametrize("key", APPROVAL_BINDINGS)
def test_ac12_each_binding_drift_invalidates(db, key):
    decision = create_pass(db)
    approval = approve(db, decision)
    hashes = approval_hashes(decision)
    assert ApprovalService.verify_approval_valid(db, approval, hashes)
    hashes[key] = "drift"
    assert not ApprovalService.verify_approval_valid(db, approval, hashes)
    assert not ApprovalService.verify_approval_valid(db, approval, approval_hashes(decision))
    with db.read_conn() as conn:
        assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (approval,)).fetchone()[0] == "INVALIDATED"


def test_ac12_actual_db_plan_drift_cannot_be_hidden_by_supplied_hashes(db):
    decision = create_pass(db)
    approval = approve(db, decision)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE verification_plans SET plan_hash='new-plan' WHERE plan_id='plan'")
    assert not ApprovalService.verify_approval_valid(db, approval, approval_hashes(decision))
    with pytest.raises(ApprovalInvalidError):
        approve(db, decision)


def test_new_candidate_invalidates_old_decision_and_persists_on_promotion_error(db):
    decision = create_pass(db)
    approval = approve(db, decision)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE run_manifests SET candidate_tree_hash='changed' WHERE manifest_hash='manifest'")
    with pytest.raises(ApprovalInvalidError):
        BaselineService.promote_baseline(db, "p", "p:main", 0, "s", "tree", approval, "human")
    with db.read_conn() as conn:
        assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (approval,)).fetchone()[0] == "INVALIDATED"
        assert conn.execute("SELECT count(*) FROM baselines").fetchone()[0] == 0


def test_approval_rejects_wrong_change_and_missing_hashes(db):
    decision = create_pass(db)
    with pytest.raises(ApprovalInvalidError):
        approve(db, decision, change_id="c2")
    approval = approve(db, decision)
    assert not ApprovalService.verify_approval_valid(db, approval, {})


def test_ac14_baseline_concurrent_cas_and_next_version(db):
    decision = create_pass(db)
    approvals = [approve(db, decision), approve(db, decision)]
    barrier = threading.Barrier(2)
    def promote(approval):
        barrier.wait(timeout=10)
        try:
            return BaselineService.promote_baseline(SingleWriterDB(db.db_path), "p", "p:main", 0, "s", "tree", approval, "human")
        except CasConflictError:
            return "CAS_CONFLICT"
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(promote, approvals))
    assert outcomes.count(1) == 1 and outcomes.count("CAS_CONFLICT") == 1
    next_approval = approve(db, decision)
    assert BaselineService.promote_baseline(db, "p", "p:main", 1, "s", "tree", next_approval, "human") == 2
    with db.read_conn() as conn:
        assert conn.execute("SELECT baseline_version FROM baselines").fetchone()[0] == 2
        assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (next_approval,)).fetchone()[0] == "CONSUMED"


def test_baseline_project_candidate_and_scope_checks(db):
    decision = create_pass(db)
    approval = approve(db, decision)
    with pytest.raises(ApprovalInvalidError):
        BaselineService.promote_baseline(db, "p2", "p2:main", 0, "s2", "tree", approval, "human")
    with pytest.raises(ApprovalInvalidError):
        BaselineService.promote_baseline(db, "p", "p:main", 0, "s", "other-tree", approval, "human")
    waiver = approve(db, decision, scope="WAIVER")
    with pytest.raises(ApprovalInvalidError):
        BaselineService.promote_baseline(db, "p", "p:main", 0, "s", "tree", waiver, "human")


def test_state_transition_cas_and_terminal_states(db):
    machine = JobStateMachine(db)
    assert machine.transition("j", "ANALYZING", expected_version=1) == 2
    with pytest.raises(CasConflictError):
        machine.transition("j", "DESIGNING", expected_version=1)
    with pytest.raises(InvalidTransitionError):
        machine.transition("j", "BASELINED")
    machine.transition("j", "CANCEL_REQUESTED")
    machine.transition("j", "CANCELLED")
    with pytest.raises(InvalidTransitionError):
        machine.transition("j", "ANALYZING")
    assert set(ALLOWED_JOB_TRANSITIONS) == set(JobState)
    assert all(not ALLOWED_JOB_TRANSITIONS[state] for state in [JobState.BASELINED, JobState.CANCELLED, JobState.FAILED])


def test_outbox_inbox_duplicate_and_transaction_composition(db):
    service = OutboxInboxService(db)
    first = service.enqueue_outbox("j", "verify", "key", {"step": "step"})
    assert first == service.enqueue_outbox("j", "verify", "key", {"step": "step"})
    with pytest.raises(IdempotencyConflictError):
        service.enqueue_outbox("j", "other", "key", {"step": "step"})
    assert service.consume_inbox("consumer", "key")
    assert not service.consume_inbox("consumer", "key")
    assert service.consume_inbox("other-consumer", "key")
    with pytest.raises(RuntimeError):
        with db.immediate_tx():
            JobStateMachine(db).transition("j", "ANALYZING")
            service.enqueue_outbox("j", "analyze", "rollback", {})
            service.consume_inbox("consumer", "rollback")
            raise RuntimeError()
    with db.read_conn() as conn:
        assert conn.execute("SELECT job_state FROM jobs WHERE job_id='j'").fetchone()[0] == "SNAPSHOTTED"
        assert not conn.execute("SELECT 1 FROM outbox_messages WHERE idempotency_key='rollback'").fetchone()
        assert not conn.execute("SELECT 1 FROM inbox_events WHERE idempotency_key='rollback'").fetchone()


def test_ac11_lease_takeover_stale_epoch_and_receipt_required(db):
    manager = LeaseManager(db)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET lease_epoch=0 WHERE step_id='step'")
    epoch1 = manager.acquire_lease("step", "worker1")
    assert epoch1 == 1
    assert manager.acquire_lease("step", "worker1") == epoch1
    with pytest.raises(LeaseBusyError):
        manager.acquire_lease("step", "worker2")
    with db.immediate_tx() as conn:
        conn.execute("UPDATE attempts SET execution_status='SENT' WHERE attempt_id='a'")
        conn.execute("UPDATE steps SET lease_expires_at='2000-01-01T00:00:00Z' WHERE step_id='step'")
    epoch2 = manager.acquire_lease("step", "worker2")
    assert epoch2 == 2
    with pytest.raises(StaleLeaseEpochError):
        manager.complete_attempt("a", epoch1, quality_status="PASSED")
    with pytest.raises(InvalidTransitionError, match="RECONCILIATION_RECEIPT_REQUIRED"):
        manager.complete_attempt("a", epoch2, quality_status="PASSED")
    manager.complete_attempt("a", epoch2, quality_status="PASSED", reconciliation_receipt="external-receipt")
    manager.complete_attempt("a", epoch2, quality_status="PASSED", reconciliation_receipt="external-receipt")
    with pytest.raises(StaleLeaseEpochError):
        manager.complete_attempt("a", epoch1, quality_status="PASSED")
    with db.read_conn() as conn:
        row = conn.execute("SELECT * FROM attempts WHERE attempt_id='a'").fetchone()
        assert row["execution_status"] == "RETURNED" and row["reconciliation_state"] == "RESOLVED"


def test_planned_attempt_cannot_be_completed_as_returned(db):
    manager = LeaseManager(db)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET lease_epoch=0 WHERE step_id='step'")
    epoch = manager.acquire_lease("step", "worker")
    with pytest.raises(InvalidTransitionError):
        manager.complete_attempt("a", epoch, quality_status="PASSED")


def test_transport_return_does_not_imply_quality_pass(db):
    manager = LeaseManager(db)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET lease_epoch=0 WHERE step_id='step'")
        conn.execute("UPDATE attempts SET execution_status='RUNNING' WHERE attempt_id='a'")
    epoch = manager.acquire_lease("step", "worker")
    with pytest.raises(InvalidTransitionError):
        # Takeover of an already running attempt requires reconciliation.
        manager.complete_attempt("a", epoch)
    manager.complete_attempt("a", epoch, reconciliation_receipt="receipt")
    with db.read_conn() as conn:
        row = conn.execute("SELECT * FROM attempts WHERE attempt_id='a'").fetchone()
        step = conn.execute("SELECT * FROM steps WHERE step_id='step'").fetchone()
        assert row["execution_status"] == "RETURNED" and row["quality_status"] == "NOT_EVALUATED"
        assert step["step_status"] != "SUCCEEDED"


def test_ac16_reconcile_unknown_never_blindly_reexecutes(db):
    assert reconcile_step_before_run(db, "j", "missing", "manifest").action == "EXECUTE_NEW"
    assert reconcile_step_before_run(db, "j", "step", "old").reason == "STALE_STEP_MANIFEST"
    assert reconcile_step_before_run(db, "j2", "step", "manifest").action == "ABORT_HOLD"
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET step_status='RUNNING' WHERE step_id='step'")
        conn.execute("UPDATE attempts SET execution_status='SENT' WHERE attempt_id='a'")
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "RECONCILE_FIRST"
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "RECONCILE_FIRST"
    with db.read_conn() as conn:
        assert conn.execute("SELECT execution_status FROM attempts WHERE attempt_id='a'").fetchone()[0] == "UNKNOWN_OUTCOME"
        assert conn.execute("SELECT count(*) FROM attempts WHERE step_id='step'").fetchone()[0] == 1


def test_ac16_reuse_only_intact_registered_output(db):
    store = CASArtifactStore(db)
    occurrence = store.put_artifact("p", "j", "a", "manifest", "report", "v", "key", b"report")
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET step_status='SUCCEEDED',output_refs_json=? WHERE step_id='step'",
                     (canonical_json_bytes([occurrence["occurrence_id"]]).decode(),))
    disposition = reconcile_step_before_run(db, "j", "step", "manifest")
    assert disposition.action == "REUSE_RECORDED_OUTPUT" and disposition.output_refs == [occurrence["occurrence_id"]]
    store._blob_path(occurrence["blob_hash"]).write_bytes(b"corrupted")
    assert reconcile_step_before_run(db, "j", "step", "manifest").reason == "CORRUPT_STEP_ARTIFACTS"


def test_ac16_expired_unsent_can_acquire_new_epoch(db):
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET step_status='RUNNING',lease_expires_at='2000-01-01' WHERE step_id='step'")
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "ACQUIRE_NEW_EPOCH_AND_RETRY"


def test_all_domain_models_forbid_extra_and_counts_are_integers():
    plan, manifest, obligation, observation = inputs()
    other_models = [StepDisposition(action="EXECUTE_NEW"),
                    GateDecisionModel(job_id="j", manifest_hash="m", plan_id="p", gate_type="RUNTIME", decision="HOLD",
                                      evidence_set_hash="e", policy_hash="p"),
                    ApprovalRequestModel(job_id="j", change_id="c", change_revision=1, decision_id="d", candidate_tree_hash="t",
                                         verification_plan_hash="p", oracle_hash="o", evidence_set_hash="e", policy_hash="p",
                                         approver_principal_id="human"),
                    ArtifactOccurrenceModel(occurrence_id="a", blob_hash="h", project_id="p", job_id="j",
                                            artifact_kind="report", producer_id="v", idempotency_key="key")]
    for model in [plan, manifest, obligation, observation, *other_models]:
        with pytest.raises(ValidationError):
            type(model).model_validate({**model.model_dump(), "unexpected": "forbidden"})
    with pytest.raises(ValidationError):
        ObservationModel(obligation_id="o", run_manifest_hash="m", collector_id="v", executed_count=1.0)
