"""Bounded Logic IR v1. Expressions are data, never Python source.

Expressions: literals, {state: name}, {command: field}, {fault: name,
 default: value}, or {op: ..., args: [...]}. Lists/objects use {literal: ...}.
Transitions map declared command names to actions. Conditions use
{if: expr, then: [...], else: [...]}; other actions have one named payload.
Effect declarations are observation_projection.tracked_effects.
"""
from __future__ import annotations

import copy
from collections import deque
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .canonical import canonical_json_bytes, sha256_canonical
from .models import ReasonCode


class UnsupportedSemanticsError(ValueError):
    reason_code = ReasonCode.UNSUPPORTED_SEMANTICS


class Bounds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_steps: int = Field(default=100, ge=1, strict=True)
    max_states: int = Field(default=1000, ge=1, strict=True)
    max_int: int = Field(default=1000000, ge=1, strict=True)
    max_list_len: int = Field(default=100, ge=1, strict=True)
    max_virtual_time_ms: int = Field(default=10000, ge=0, strict=True)


class Projection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tracked_effects: list[str] = Field(default_factory=list)
    stuttering_ignored_events: list[str] = Field(default_factory=list)
    normalized_fields: list[str] = Field(default_factory=list)


OPS = {"add", "sub", "mul", "eq", "ne", "lt", "le", "gt", "ge", "and", "or", "not", "len", "contains", "append", "get"}
BANNED = {"__import__", "eval", "exec", "lambda", "call", "function", "recurse"}


def _plain(value, bounds=None):
    if isinstance(value, float):
        raise UnsupportedSemanticsError("float_forbidden")
    if type(value) is int and bounds and abs(value) > bounds.max_int:
        raise UnsupportedSemanticsError("max_int_exceeded")
    if isinstance(value, (list, dict)):
        if bounds and isinstance(value, list) and len(value) > bounds.max_list_len:
            raise UnsupportedSemanticsError("max_list_len_exceeded")
        for item in (value.values() if isinstance(value, dict) else value):
            _plain(item, bounds)
    elif value is not None and type(value) not in (str, int, bool):
        raise UnsupportedSemanticsError("non_json_value")


def _expr(expr, names):
    if not isinstance(expr, dict):
        if isinstance(expr, list):
            raise UnsupportedSemanticsError("use_literal_for_list")
        return
    if set(expr) == {"literal"}:
        return
    if set(expr) == {"state"}:
        if expr["state"] not in names:
            raise UnsupportedSemanticsError("uninitialized_state:" + str(expr["state"]))
        return
    if set(expr) == {"command"}:
        return
    if set(expr) <= {"fault", "default"} and "fault" in expr:
        return
    if set(expr) != {"op", "args"} or expr["op"] not in OPS or not isinstance(expr["args"], list):
        raise UnsupportedSemanticsError("undeclared_or_forbidden_operation")
    size = len(expr["args"])
    if size != (1 if expr["op"] in {"not", "len"} else 3 if expr["op"] == "get" else 2):
        raise UnsupportedSemanticsError("invalid_operation_arity")
    for item in expr["args"]:
        _expr(item, names)


class LogicIRSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ir_version: Literal["1.0"]
    bounds: Bounds = Field(default_factory=Bounds)
    state_vars: dict[str, Any]
    commands: dict[str, dict]  # parameter declarations, including scheduled events
    transitions: dict[str, list[dict]]
    invariants: list[dict]
    observation_projection: Projection

    @model_validator(mode="before")
    @classmethod
    def no_floats(cls, value):
        _plain(value)
        return value

    @model_validator(mode="after")
    def validate_semantics(self):
        names = set(self.state_vars)
        _plain(self.state_vars, self.bounds)
        # Bounds themselves are limits, not model integer constants.
        for value in (self.commands, self.transitions, self.invariants):
            _plain(value, self.bounds)
        if any(name in BANNED or name.startswith("__") for name in names | set(self.commands)):
            raise UnsupportedSemanticsError("forbidden_identifier")

        def actions(items):
            for action in items:
                if "if" in action:
                    if set(action) - {"if", "then", "else"}:
                        raise UnsupportedSemanticsError("unsupported_if")
                    _expr(action["if"], names)
                    actions(action.get("then", []))
                    actions(action.get("else", []))
                    continue
                if len(action) != 1:
                    raise UnsupportedSemanticsError("invalid_action")
                kind, data = next(iter(action.items()))
                if kind == "set_state":
                    if not isinstance(data, dict) or set(data) - names:
                        raise UnsupportedSemanticsError("undeclared_state_assignment")
                    for expr in data.values():
                        _expr(expr, names)
                elif kind == "emit_effect":
                    if set(data) - {"kind", "logical_key", "payload", "status"} or not {"kind", "logical_key", "payload"} <= set(data):
                        raise UnsupportedSemanticsError("invalid_effect")
                    if data["kind"] not in self.observation_projection.tracked_effects:
                        raise UnsupportedSemanticsError("undeclared_effect_kind")
                    for key in ("logical_key", "payload", "status"):
                        if key in data:
                            _expr(data[key], names)
                elif kind == "schedule_event":
                    if set(data) != {"event", "delay_ms", "payload"} or data["event"] not in self.commands:
                        raise UnsupportedSemanticsError("undeclared_scheduled_event")
                    _expr(data["delay_ms"], names)
                    for expr in data["payload"].values():
                        _expr(expr, names)
                elif kind == "assert":
                    if set(data) != {"id", "expr"}:
                        raise UnsupportedSemanticsError("invalid_assert")
                    _expr(data["expr"], names)
                else:
                    raise UnsupportedSemanticsError("unsupported_action:" + kind)
        for event, items in self.transitions.items():
            if event not in self.commands:
                raise UnsupportedSemanticsError("undeclared_command")
            actions(items)
        for inv in self.invariants:
            if set(inv) != {"id", "expr"}:
                raise UnsupportedSemanticsError("invalid_invariant")
            _expr(inv["expr"], names)
        return self


def validate_logic_ir(ir_dict: dict) -> LogicIRSpec:
    # Run semantic validation outside pydantic so callers receive the domain error.
    try:
        return LogicIRSpec.model_validate(ir_dict)
    except ValueError as exc:
        if isinstance(exc, UnsupportedSemanticsError):
            raise
        raise UnsupportedSemanticsError(str(exc)) from exc


class _Limit(Exception):
    pass


class _Violation(Exception):
    pass


def simulate_commands(ir: LogicIRSpec, commands: list[dict], seed: int = 42,
                      fault_plan: dict | None = None) -> dict:
    ir = validate_logic_ir(ir.model_dump())
    state = copy.deepcopy(ir.state_vars)
    effects, trace, pending = [], [], []
    faults = copy.deepcopy(fault_plan or {})
    steps, now, sequence = 0, 0, 0
    current = {}

    def evaluate(expr):
        if not isinstance(expr, dict):
            return expr
        if "literal" in expr:
            return copy.deepcopy(expr["literal"])
        if "state" in expr:
            return copy.deepcopy(state[expr["state"]])
        if "command" in expr:
            if expr["command"] not in current:
                raise UnsupportedSemanticsError("missing_command_field:" + expr["command"])
            return copy.deepcopy(current[expr["command"]])
        if "fault" in expr:
            return faults.get(expr["fault"], expr.get("default"))
        op = expr["op"]
        a = [evaluate(v) for v in expr["args"]]
        if op == "add": result = a[0] + a[1]
        elif op == "sub": result = a[0] - a[1]
        elif op == "mul": result = a[0] * a[1]
        elif op == "eq": result = a[0] == a[1]
        elif op == "ne": result = a[0] != a[1]
        elif op == "lt": result = a[0] < a[1]
        elif op == "le": result = a[0] <= a[1]
        elif op == "gt": result = a[0] > a[1]
        elif op == "ge": result = a[0] >= a[1]
        elif op == "and": result = bool(a[0] and a[1])
        elif op == "or": result = bool(a[0] or a[1])
        elif op == "not": result = not a[0]
        elif op == "len": result = len(a[0])
        elif op == "contains": result = a[1] in a[0]
        elif op == "append": result = a[0] + [a[1]]
        elif op == "get": result = a[0].get(a[1], a[2])
        else: raise UnsupportedSemanticsError(op)
        try:
            _plain(result, ir.bounds)
        except UnsupportedSemanticsError as exc:
            raise _Limit(str(exc)) from exc
        return result

    def tick():
        nonlocal steps
        steps += 1
        if steps > ir.bounds.max_steps:
            raise _Limit("max_steps")

    def actions(items):
        nonlocal sequence
        for action in items:
            tick()
            if "if" in action:
                actions(action.get("then" if evaluate(action["if"]) else "else", []))
            elif "set_state" in action:
                updates = {k: evaluate(v) for k, v in action["set_state"].items()}
                try:
                    _plain(updates, ir.bounds)
                except UnsupportedSemanticsError as exc:
                    raise _Limit(str(exc)) from exc
                state.update(updates)
            elif "emit_effect" in action:
                data = action["emit_effect"]
                key, status = evaluate(data["logical_key"]), evaluate(data.get("status", "INTENT"))
                if not isinstance(key, str) or status not in {"INTENT", "ACK", "TIMEOUT", "REJECTED", "UNKNOWN", "RECONCILED_OK", "RECONCILED_FAIL"}:
                    raise UnsupportedSemanticsError("invalid_effect_identity_or_status")
                effects.append({"kind": data["kind"], "logical_key": key,
                                "payload_hash": sha256_canonical(evaluate(data["payload"])),
                                "status": status})
                if len(effects) > ir.bounds.max_list_len:
                    raise _Limit("max_list_len")
            elif "assert" in action:
                data = action["assert"]
                if not evaluate(data["expr"]):
                    raise _Violation(data["id"])
            elif "schedule_event" in action:
                data = action["schedule_event"]
                delay = evaluate(data["delay_ms"])
                if type(delay) is not int or delay < 0:
                    raise UnsupportedSemanticsError("invalid_delay")
                sequence += 1
                pending.append((now + delay, sequence, {"command": data["event"],
                                  **{k: evaluate(v) for k, v in data["payload"].items()}}))
                if len(pending) > ir.bounds.max_list_len:
                    raise _Limit("max_list_len")

    def execute(command):
        nonlocal current
        tick()
        _plain(command, ir.bounds)
        current = command
        name = command.get("command", command.get("name"))
        if name not in ir.commands:
            raise UnsupportedSemanticsError("undeclared_command:" + str(name))
        trace.append({"command": copy.deepcopy(command), "virtual_time_ms": now})
        actions(ir.transitions.get(name, []))
        trace[-1]["state"] = copy.deepcopy(state)
        for inv in ir.invariants:
            if not evaluate(inv["expr"]):
                raise _Violation(inv["id"])

    result = {"decision": "PASS", "execution_status": "COMPLETED", "bounds_exceeded": False}
    try:
        _plain(faults, ir.bounds)
        for inv in ir.invariants:
            if not evaluate(inv["expr"]):
                raise _Violation(inv["id"])
        for command in commands:
            execute(command)
        while pending:
            pending.sort(key=lambda p: (p[0], p[1]))
            now, _, command = pending.pop(0)
            if now > ir.bounds.max_virtual_time_ms:
                raise _Limit("max_virtual_time_ms")
            execute(command)
    except _Violation as exc:
        result.update(decision="FAIL", violated_invariant=str(exc), counterexample=trace)
    except (_Limit, UnsupportedSemanticsError, TypeError, KeyError, IndexError, AttributeError) as exc:
        result.update(decision="HOLD", execution_status="INCOMPLETE", bounds_exceeded=isinstance(exc, _Limit),
                      reason_code=ReasonCode.UNSUPPORTED_SEMANTICS.value, error=str(exc))
    result.update(state=state, effects=effects, effect_intents=effects, trace=trace,
                  steps=min(steps, ir.bounds.max_steps), virtual_time_ms=now, seed=seed)
    return result


def explore_bounded_bfs(ir: LogicIRSpec, command_templates: list[dict], max_depth: int = 5) -> dict:
    if type(max_depth) is not int or max_depth < 0:
        raise ValueError("invalid_max_depth")
    queue = deque([[]])
    visited = set()
    while queue:
        commands = queue.popleft()
        result = simulate_commands(ir, commands)
        if result["decision"] != "PASS":
            return {**result, "states_explored": len(visited), "commands": commands}
        identity = sha256_canonical({"state": result["state"], "effects": result["effects"], "time": result["virtual_time_ms"]})
        if identity in visited:
            continue
        if len(visited) >= ir.bounds.max_states:
            return {"decision": "HOLD", "bounds_exceeded": True, "execution_status": "INCOMPLETE",
                    "states_explored": len(visited), "reason_code": "UNSUPPORTED_SEMANTICS"}
        visited.add(identity)
        if len(commands) < max_depth:
            queue.extend(commands + [copy.deepcopy(c)] for c in command_templates)
    return {"decision": "PASS", "bounds_exceeded": False, "execution_status": "COMPLETED", "states_explored": len(visited)}


def project_runtime_trace(raw_events: list[dict], projection: dict) -> list[dict]:
    config = Projection.model_validate(projection)
    result = []
    def normalize(event):
        event = copy.deepcopy(event)
        for field in config.normalized_fields:
            parts = field.split(".")
            parent = event
            for part in parts[:-1]:
                parent = parent.get(part, {}) if isinstance(parent, dict) else {}
            if isinstance(parent, dict) and parts[-1] in parent:
                parent[parts[-1]] = "<NORM>"
        return event
    for event in raw_events:
        if event.get("event", event.get("kind")) in config.stuttering_ignored_events:
            continue
        if event.get("kind") in config.tracked_effects:
            result.append(normalize({k: event[k] for k in ("kind", "logical_key", "payload_hash", "status") if k in event}))
    return result


def compare_traces(model_effects: list[dict], runtime_effects: list[dict]) -> dict:
    match = canonical_json_bytes(model_effects) == canonical_json_bytes(runtime_effects)
    return {"decision": "PASS" if match else "FAIL", "matches": match,
            "model_effects": model_effects, "runtime_effects": runtime_effects}
