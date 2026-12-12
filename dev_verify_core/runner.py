"""Measured subprocess verification and replaceable coding adapters.

Workspace isolation is a copy boundary, not an OS security sandbox. Capability
availability never implies a running Docker daemon or permission to use a CLI.
"""
from __future__ import annotations

import importlib.metadata
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Protocol

from .canonical import compute_tree_hash, normalize_rel_path, parse_strict_json, sha256_bytes, sha256_canonical


class CapabilityProbe:
    @staticmethod
    def probe() -> dict:
        result = {}
        for name in ("python3", "sqlite3", "codex", "claude", "docker", "rg"):
            path = shutil.which(name)
            result[name] = {"available": path is not None, "path": path}
        for name in ("sqlite3", "pydantic", "fastapi", "pytest", "httpx", "hypothesis", "langgraph", "tree_sitter"):
            path = result.get(name, {}).get("path")
            try:
                module = __import__(name)
                try:
                    version = importlib.metadata.version(name)
                except importlib.metadata.PackageNotFoundError:
                    version = getattr(module, "sqlite_version", getattr(module, "__version__", "stdlib"))
                result[name] = {"available": True, "path": getattr(module, "__file__", None), "version": str(version)}
                if name == "sqlite3":
                    result[name].update(executable_path=path, executable_available=path is not None)
            except Exception as exc:
                result[name] = {"available": False, "path": None, "error": type(exc).__name__}
        return result


def source_files(root: Path) -> list[str]:
    root = Path(root).resolve(strict=True)
    files = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".git", ".venv", "__pycache__", ".pytest_cache"})
        for name in dirs + sorted(names):
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError("symlink_not_allowed:" + str(path))
        for name in sorted(names):
            if name.endswith((".pyc", ".pyo")):
                continue
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError("special_file_not_allowed")
            relative = path.relative_to(root).as_posix()
            normalize_rel_path(relative, root)
            files.append(relative)
    return sorted(files)


def copy_source(source: Path, target: Path) -> list[str]:
    files = source_files(source)
    for rel in files:
        dest = target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / rel, dest)
        dest.chmod(0o755 if os.access(source / rel, os.X_OK) else 0o644)
    return files


class CodingAdapter(Protocol):
    def prepare(self, source_root: Path, allowed_paths: list[str], context_pack: dict | None = None) -> Path: ...
    def run(self, patches: dict[str, str | bytes | None]) -> dict: ...
    def collect(self) -> dict: ...
    def cancel(self) -> None: ...
    def cleanup(self) -> None: ...


class LocalPatchAdapter:
    def __init__(self):
        self.tmp_workspace: Path | None = None
        self.cancelled = False
        self._temporary = None

    def prepare(self, source_root: Path, allowed_paths: list[str], context_pack: dict | None = None) -> Path:
        self.cleanup()
        self.cancelled = False
        self._temporary = tempfile.TemporaryDirectory(prefix="dvc-code-")
        self.tmp_workspace = Path(self._temporary.name)
        copy_source(Path(source_root), self.tmp_workspace)
        self.allowed_paths = [normalize_rel_path(p, self.tmp_workspace) for p in allowed_paths]
        self.context_pack = context_pack or {}
        return self.tmp_workspace

    def run(self, patches: dict[str, str | bytes | None]) -> dict:
        if self.cancelled or self.tmp_workspace is None:
            raise RuntimeError("adapter_not_prepared_or_cancelled")
        for rel, content in patches.items():
            rel = normalize_rel_path(rel, self.tmp_workspace)
            if not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in self.allowed_paths):
                raise PermissionError("outside_allowed_paths")
            target = self.tmp_workspace / rel
            if content is None:
                target.unlink(missing_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content.encode() if isinstance(content, str) else content)
        return self.collect()

    def collect(self) -> dict:
        if self.tmp_workspace is None:
            raise RuntimeError("adapter_not_prepared")
        files = source_files(self.tmp_workspace)
        return {"candidate_root": self.tmp_workspace, "files": files, "cancelled": self.cancelled,
                "tree_hash": compute_tree_hash(self.tmp_workspace, files, sha256_canonical([]))}

    def cancel(self) -> None:
        self.cancelled = True

    def cleanup(self) -> None:
        if self._temporary:
            self._temporary.cleanup()
        self._temporary = None
        self.tmp_workspace = None


class CodexCLIAdapter(LocalPatchAdapter):
    """Optional, explicitly invoked subprocess wrapper; never used by the demo."""
    def __init__(self, probe: dict | None = None):
        super().__init__()
        self.capabilities = probe if probe is not None else CapabilityProbe.probe()
        self.process = None

    def run(self, instruction: str, timeout_sec: int = 30) -> dict:
        capability = self.capabilities.get("codex", {})
        if not capability.get("available") or not capability.get("path"):
            raise RuntimeError("codex_unavailable")
        if self.tmp_workspace is None or self.cancelled:
            raise RuntimeError("adapter_not_prepared_or_cancelled")
        from .canonical import canonical_json_bytes
        bundle = canonical_json_bytes({"instruction": instruction, "allowed_paths": self.allowed_paths,
                                       "context_pack": self.context_pack}).decode()
        self.process = subprocess.Popen([capability["path"], "-a", "never", "exec", "--ephemeral", "-s",
                                         "workspace-write", "-C", str(self.tmp_workspace), "-"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, start_new_session=True)
        try:
            stdout, stderr = self.process.communicate(bundle, timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            self.cancel()
            self.process.communicate()
            return {"execution_status": "TIMED_OUT", **self.collect()}
        return {"returncode": self.process.returncode, "stdout": stdout, "stderr": stderr,
                "execution_status": "COMPLETED" if self.process.returncode == 0 else "ERROR", **self.collect()}

    def cancel(self):
        super().cancel()
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)

    def cleanup(self):
        self.cancel()
        super().cleanup()


class VerificationRunner:
    def __init__(self):
        self._workspaces = []

    def cleanup(self):
        for directory in self._workspaces:
            directory.cleanup()
        self._workspaces.clear()

    def run_pytest_verification(self, candidate_root: Path, oracle_test_paths: list[Path],
                                env_overrides: dict | None = None, timeout_sec: int = 30) -> dict:
        temporary = tempfile.TemporaryDirectory(prefix="dvc-verifier-")
        self._workspaces.append(temporary)
        root = Path(temporary.name)
        candidate, oracle = root / "candidate", root / "oracle"
        candidate.mkdir()
        oracle.mkdir()
        files = copy_source(Path(candidate_root), candidate)
        tree_hash = compute_tree_hash(candidate, files, sha256_canonical([]))
        oracle_files = []
        oracle_hashes = {}
        for index, path in enumerate(oracle_test_paths):
            path = Path(path)
            if path.is_symlink() or not path.is_file():
                raise ValueError("oracle_must_be_regular_file")
            dest = oracle / f"test_{index}_{path.name}"
            dest.write_bytes(path.read_bytes())
            dest.chmod(0o444)
            oracle_files.append(dest)
            oracle_hashes[dest] = sha256_bytes(dest.read_bytes())
        config = root / "pytest.ini"
        config.write_text("[pytest]\naddopts =\n")
        journal, report = root / "effect_journal.json", root / "results.xml"
        # -I prevents candidate sitecustomize/PYTHONPATH and user plugin autoload.
        # Import pytest before adding candidate to module search paths.
        launcher = ("import sys,pytest; sys.path.insert(0,sys.argv[1]); "
                    "raise SystemExit(pytest.main(sys.argv[2:]))")
        args = [sys.executable, "-I", "-c", launcher, str(candidate), "-c", str(config),
                "--rootdir=" + str(oracle), "--confcutdir=" + str(oracle), "-v", "--tb=short",
                "--junitxml=" + str(report), *(str(p) for p in oracle_files)]
        # Explicit empty directory produces collected 0 items, never candidate tests.
        if not oracle_files:
            args.append(str(oracle))
        env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "TMPDIR", "SYSTEMROOT", "LANG"}}
        env.update({str(k): str(v) for k, v in (env_overrides or {}).items()})
        env.update(PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1",
                   CANDIDATE_ROOT=str(candidate), EFFECT_JOURNAL_PATH=str(journal))
        process = subprocess.Popen(args, cwd=candidate, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, start_new_session=True)
        timed_out = False
        try:
            stdout, _ = process.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            stdout, _ = process.communicate()
        counts = {"collected_count": 0, "executed_count": 0, "skipped_count": 0, "failed_count": 0}
        matches = re.findall(r"collected\s+(\d+)\s+items?", stdout)
        if matches:
            counts["collected_count"] = int(matches[-1])
        errors = 0
        if report.exists():
            try:
                cases = ET.parse(report).getroot().findall(".//testcase")
                counts["skipped_count"] = sum(c.find("skipped") is not None for c in cases)
                counts["failed_count"] = sum(c.find("failure") is not None for c in cases)
                errors = sum(c.find("error") is not None for c in cases)
                counts["executed_count"] = len(cases) - counts["skipped_count"] - errors
            except ET.ParseError:
                errors += 1
        else:
            # A timed-out pytest may not have flushed JUnit yet. Preserve checks
            # whose terminal outcome was already printed by the real subprocess.
            outcomes = re.findall(r"::[^\n]*?\s+(PASSED|FAILED|SKIPPED|XFAIL|XPASS)(?:\s|$)", stdout)
            counts["skipped_count"] = sum(s in {"SKIPPED", "XFAIL"} for s in outcomes)
            counts["failed_count"] = outcomes.count("FAILED")
            counts["executed_count"] = sum(s in {"PASSED", "FAILED", "XPASS"} for s in outcomes)
        status = "TIMED_OUT" if timed_out else "ERROR" if errors or process.returncode not in (0, 1, 5) else "COMPLETED"
        if process.returncode == 1 and counts["failed_count"] == 0 and not errors:
            status = "ERROR"
        result = {**counts, "skipped_required_count": counts["skipped_count"], "execution_status": status,
                  "returncode": process.returncode, "stdout": stdout, "candidate_tree_hash": tree_hash,
                  "subcheck_failures": counts["failed_count"], "error_count": errors}
        oracle_intact = all(p.is_file() and not p.is_symlink() and sha256_bytes(p.read_bytes()) == digest
                            for p, digest in oracle_hashes.items())
        try:
            tree_intact = compute_tree_hash(candidate, source_files(candidate), sha256_canonical([])) == tree_hash
        except (OSError, ValueError):
            tree_intact = False
        result.update(oracle_intact=oracle_intact, candidate_intact=tree_intact,
                      isolation={"workspace_copy": True, "os_sandbox": False})
        if not oracle_intact or not tree_intact:
            result.update(execution_status="ERROR", policy_violation=True)
        if journal.exists():
            try:
                result["effects"] = parse_strict_json(journal.read_bytes())
                result["effect_journal_path"] = str(journal)
            except ValueError:
                result["execution_status"] = "ERROR"
        return result
