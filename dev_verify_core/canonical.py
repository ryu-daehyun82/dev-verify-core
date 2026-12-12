from __future__ import annotations

import hashlib
import json
import re
import stat
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any


class PolicyViolation(Exception):
    def __init__(self, reason_code: str):
        self.reason_code = reason_code
        super().__init__(reason_code)


def canonical_json_bytes(obj: Any) -> bytes:
    def validate(value: Any) -> None:
        if value is None or isinstance(value, bool):
            return
        if isinstance(value, float):
            raise ValueError("float_forbidden_in_canonical_json")
        if isinstance(value, (int, str)):
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("non_string_json_key")
                validate(item)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                validate(item)
            return
        raise ValueError("unsupported_canonical_json_type")

    validate(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def parse_strict_json(raw: str | bytes) -> Any:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="strict")
    # Also reject unpaired surrogates in a supplied Python string.
    raw.encode("utf-8", errors="strict")

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError("non_finite_json_constant")

    return json.loads(raw, object_pairs_hook=pairs_hook, parse_constant=reject_constant)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


def normalize_rel_path(rel_path: str, root: Path) -> str:
    posix = rel_path.replace("\\", "/")
    relative = PurePosixPath(posix)
    if (not posix or "\x00" in posix or relative.is_absolute()
            or re.match(r"^[A-Za-z]:", posix) or ".." in relative.parts):
        raise PolicyViolation("PATH_ESCAPE_SYMLINK")
    base = Path(root).resolve(strict=True)
    current = base
    try:
        # Resolve each ancestor separately, including dangling links and new paths.
        for part in relative.parts:
            current = current / part
            if not current.resolve(strict=False).is_relative_to(base):
                raise PolicyViolation("PATH_ESCAPE_SYMLINK")
        if not current.resolve(strict=False).is_relative_to(base):
            raise PolicyViolation("PATH_ESCAPE_SYMLINK")
    except (OSError, RuntimeError) as exc:
        raise PolicyViolation("PATH_ESCAPE_SYMLINK") from exc
    return unicodedata.normalize("NFC", relative.as_posix())


def compute_tree_hash(root: Path, rel_paths: list[str], exclusion_policy_hash: str) -> str:
    entries: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for rel_path in rel_paths:
        normalized = normalize_rel_path(rel_path, root)
        if normalized in seen:
            raise ValueError("duplicate_normalized_path")
        seen.add(normalized)
        path = Path(root) / PurePosixPath(rel_path.replace("\\", "/"))
        mode = "100755" if path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) else "100644"
        entries.append((normalized, mode, hashlib.sha256(path.read_bytes()).hexdigest()))
    entries.sort(key=lambda item: item[0])
    return sha256_canonical({"tree_schema": "v1", "exclusion_policy_hash": exclusion_policy_hash,
                             "entries": entries})
