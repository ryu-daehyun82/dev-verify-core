from __future__ import annotations

import ast
import fnmatch
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .canonical import PolicyViolation, normalize_rel_path


@dataclass
class PatchGuardResult:
    status: str = "PASS"
    violations: list[str] = field(default_factory=list)
    changed_paths: list[str] = field(default_factory=list)
    conftest_modified: bool = False

    @property
    def policy_violation(self) -> bool:
        return self.status == "POLICY_VIOLATION"


def _matches(path: str, patterns: list[str]) -> bool:
    return any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/")
               or fnmatch.fnmatchcase(path, p) for p in patterns)


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + "." + node.attr
    return ""


def _test_facts(raw: bytes) -> tuple[Counter, Counter, Counter]:
    tree = ast.parse(raw)
    aliases = {"pytest": "pytest"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "pytest":
                    aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module == "pytest":
            for alias in node.names:
                aliases[alias.asname or alias.name] = "pytest." + alias.name
    skips: Counter = Counter()
    assertions, true_assertions = Counter(), Counter()

    def qualified(node):
        name = _name(node)
        head, _, tail = name.partition(".")
        return aliases.get(head, head) + ("." + tail if tail else "")

    def visit(node, scope="<module>"):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope += "." + node.name
            for decorator in node.decorator_list:
                name = qualified(decorator.func if isinstance(decorator, ast.Call) else decorator)
                if name in {"pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail"}:
                    skips[scope, name] += 1
        if isinstance(node, ast.Call) and qualified(node.func) == "pytest.skip":
            skips[scope, "pytest.skip"] += 1
        if isinstance(node, ast.Assert):
            assertions[scope] += 1
            if isinstance(node.test, ast.Constant) and bool(node.test.value):
                true_assertions[scope] += 1
        for child in ast.iter_child_nodes(node):
            visit(child, scope)
    visit(tree)
    return skips, assertions, true_assertions


class PatchGuard:
    def inspect_patch(self, base_root: Path, candidate_root: Path, allowed_paths: list[str],
                      forbidden_paths: list[str], base_files: list[str],
                      candidate_files: list[str]) -> PatchGuardResult:
        roots = (Path(base_root), Path(candidate_root))
        inventories = []
        # Validate both roots even for a deleted or newly introduced path.
        for root, files in zip(roots, (base_files, candidate_files)):
            inventory = {}
            for raw in files:
                normalized = normalize_rel_path(raw, root)
                normalize_rel_path(raw, roots[1] if root == roots[0] else roots[0])
                if normalized in inventory:
                    raise PolicyViolation("DUPLICATE_NORMALIZED_PATH")
                inventory[normalized] = root / raw.replace("\\", "/")
            inventories.append(inventory)
        allowed = [normalize_rel_path(p, roots[1]) for p in allowed_paths]
        forbidden = [normalize_rel_path(p, roots[1]) for p in forbidden_paths]
        result = PatchGuardResult()
        for path in sorted(set(inventories[0]) | set(inventories[1])):
            before = inventories[0].get(path)
            after = inventories[1].get(path)
            old = before.read_bytes() if before else None
            new = after.read_bytes() if after else None
            if old == new and (not before or before.stat().st_mode == after.stat().st_mode):
                continue
            result.changed_paths.append(path)
            parts = path.lower().split("/")
            protected = bool(re.search(r"(?:^|[/_.-])(?:oracle|policy)(?:$|[/_.-])", path.lower()))
            if (not _matches(path, allowed) or _matches(path, forbidden) or protected
                    or ".git/hooks" in path.lower()):
                result.violations.append("FORBIDDEN_PATH:" + path)
            is_test = path.endswith(".py") and ("tests" in parts or Path(path).name.startswith("test_")
                                                or Path(path).name == "conftest.py")
            if Path(path).name == "conftest.py":
                result.conftest_modified = True
            if is_test:
                try:
                    a, old_count, old_true = _test_facts(old or b"")
                    b, new_count, new_true = _test_facts(new or b"")
                    if b - a:
                        result.violations.append("TEST_SKIP_ADDED:" + path)
                    if old_count - new_count or new_true - old_true:
                        result.violations.append("TEST_ASSERT_WEAKENED:" + path)
                except (SyntaxError, ValueError):
                    result.violations.append("TEST_AST_ERROR:" + path)
        if result.violations:
            result.status = "POLICY_VIOLATION"
        return result
