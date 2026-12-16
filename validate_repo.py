#!/usr/bin/env python3
"""Validation script for Pegasus Frontend arcade game repositories.

Supports two modes:
  - Default mode: Validates either modern manifest repos (arcade.json) or legacy
    repos (metadata.pegasus.txt + launch.sh), plus symlink safety, size quotas,
    and required PNG media assets.
  - Strict mode (--strict): Enforces school-arcade security rules for untrusted
    student repositories:
      * Requires arcade.json with an approved engine (unity, godot, love2d,
        pygame, pico8) and a safe relative entrypoint inside the repo.
      * Rejects student-supplied Pegasus metadata files (prevents launch: injection).
      * Rejects symlinks, path traversal, oversized repos, and malformed PNGs.
"""

import argparse
import json
import os
import re
import stat
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class ValidationResult:
    category: str
    target: str
    passed: bool
    details: str


REQUIRED_MEDIA_FILES = [
    "boxfront.png",
    "logo.png",
    "screenshot.png",
    "background.png",
]

APPROVED_ENGINES = {"unity", "godot", "love2d", "pygame", "pico8", "raylib"}
ALL_ENGINES = APPROVED_ENGINES | {"shell"}

MAX_IMAGE_DIM = 8192
FORBIDDEN_METADATA_NAMES = {
    "metadata.pegasus.txt",
    "metadata.txt",
    "collections.pegasus.txt",
    "collections.txt",
}
FORBIDDEN_METADATA_SUFFIXES = (
    ".metadata.pegasus.txt",
    ".metadata.txt",
)


def parse_pegasus_metadata(filepath: Path) -> Tuple[bool, str, List[Dict[str, str]]]:
    """Parse a Pegasus metadata.pegasus.txt file following Debian control / RFC 822 rules."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except UnicodeDecodeError as e:
        return False, f"File is not valid UTF-8: {e}", []
    except Exception as e:
        return False, f"Unable to read file: {e}", []

    records: List[Dict[str, str]] = []
    current_record: Dict[str, str] = {}
    last_key: Optional[str] = None

    for line_idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()

        if stripped.startswith("#"):
            continue

        if stripped == "" or stripped == ".":
            if current_record:
                records.append(current_record)
                current_record = {}
                last_key = None
            continue

        if raw_line[0] in (" ", "\t"):
            if last_key is None:
                return (
                    False,
                    f"Line {line_idx}: Continuation line without preceding field key",
                    [],
                )
            val = stripped
            if val == ".":
                val = ""
            current_record[last_key] += ("\n" + val) if current_record[last_key] else val
            continue

        if ":" not in line:
            return False, f"Line {line_idx}: Syntax error (missing ':' delimiter): '{line}'", []

        key_part, _, val_part = line.partition(":")
        key = key_part.strip()
        val = val_part.strip()

        if not key:
            return False, f"Line {line_idx}: Empty key name before ':'", []

        if not all(c.isalnum() or c in "._-" for c in key):
            return False, f"Line {line_idx}: Invalid key identifier '{key}'", []

        current_record[key] = val
        last_key = key

    if current_record:
        records.append(current_record)

    if not records:
        return False, "Metadata file contains no valid records or definitions", []

    return True, f"Parsed {len(records)} metadata record(s)", records


def check_security_symlinks(repo_dir: Path, strict: bool) -> List[ValidationResult]:
    """Verify no symlinks escape the repository (and reject all symlinks in strict mode)."""
    repo_root = repo_dir.resolve()
    violations: List[str] = []
    symlink_count = 0

    for root, dirs, files in os.walk(repo_root, followlinks=False):
        # Skip .git internal metadata if present
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in dirs + files:
            p = Path(root) / name
            if p.is_symlink():
                symlink_count += 1
                rel = p.relative_to(repo_root)
                if strict:
                    violations.append(f"{rel} (symlinks disallowed in strict mode)")
                    continue
                try:
                    resolved = p.resolve(strict=True)
                    resolved.relative_to(repo_root)
                except FileNotFoundError:
                    violations.append(f"{rel} (dangling symlink)")
                except ValueError:
                    violations.append(f"{rel} -> escapes repo")

    if violations:
        preview = "; ".join(violations[:3])
        if len(violations) > 3:
            preview += f" (+{len(violations) - 3} more)"
        return [
            ValidationResult(
                category="Security: Symlinks",
                target="./",
                passed=False,
                details=f"Blocked unsafe symlink(s): {preview}",
            )
        ]

    return [
        ValidationResult(
            category="Security: Symlinks",
            target="./",
            passed=True,
            details="No unsafe symlinks found" if symlink_count == 0 else f"{symlink_count} internal symlink(s) verified",
        )
    ]


def check_size_quota(
    repo_dir: Path, max_size_mb: float, max_files: int
) -> List[ValidationResult]:
    """Verify total repository size and file count stay within configured quotas."""
    repo_root = repo_dir.resolve()
    total_bytes = 0
    file_count = 0

    for root, dirs, files in os.walk(repo_root, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            p = Path(root) / name
            file_count += 1
            if not p.is_symlink():
                try:
                    total_bytes += p.stat().st_size
                except OSError:
                    pass

    size_mb = total_bytes / (1024 * 1024)
    size_ok = size_mb <= max_size_mb
    files_ok = file_count <= max_files

    if size_ok and files_ok:
        return [
            ValidationResult(
                category="Quota: Repo Size",
                target="./",
                passed=True,
                details=f"{size_mb:.2f} MB / {max_size_mb:.0f} MB ({file_count} files)",
            )
        ]

    issues = []
    if not size_ok:
        issues.append(f"size {size_mb:.2f} MB exceeds {max_size_mb:.0f} MB limit")
    if not files_ok:
        issues.append(f"file count {file_count} exceeds {max_files} limit")

    return [
        ValidationResult(
            category="Quota: Repo Size",
            target="./",
            passed=False,
            details="; ".join(issues),
        )
    ]


def check_forbidden_pegasus_files(repo_dir: Path) -> List[ValidationResult]:
    """In strict mode, disallow student-supplied Pegasus metadata files to prevent launch: injection."""
    repo_root = repo_dir.resolve()
    found: List[str] = []

    for root, dirs, files in os.walk(repo_root, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            lower = name.lower()
            if lower in FORBIDDEN_METADATA_NAMES or lower.endswith(FORBIDDEN_METADATA_SUFFIXES):
                rel = (Path(root) / name).relative_to(repo_root)
                found.append(str(rel))

    if found:
        return [
            ValidationResult(
                category="Security: No Custom Metadata",
                target=found[0],
                passed=False,
                details=(
                    f"Student-supplied Pegasus metadata disallowed in strict mode ({', '.join(found)}); "
                    "use arcade.json instead"
                ),
            )
        ]

    return [
        ValidationResult(
            category="Security: No Custom Metadata",
            target="./",
            passed=True,
            details="No custom Pegasus metadata files present",
        )
    ]


def is_elf_binary(path: Path) -> bool:
    """Return True if path begins with the Linux ELF magic bytes (\\x7fELF)."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def has_unsafe_control_chars(value: str, allow_newlines: bool = False) -> bool:
    for ch in value:
        code = ord(ch)
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if code < 32 or code == 127:
            return True
    return False


def check_arcade_manifest(
    repo_dir: Path, strict: bool, allow_shell: bool
) -> List[ValidationResult]:
    """Validate arcade.json manifest, engine allowlist, and entrypoint safety."""
    results: List[ValidationResult] = []
    manifest_path = repo_dir / "arcade.json"

    if not manifest_path.exists() or not manifest_path.is_file():
        results.append(
            ValidationResult(
                category="Manifest Existence",
                target="arcade.json",
                passed=False,
                details="Missing arcade.json manifest",
            )
        )
        return results

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        results.append(
            ValidationResult(
                category="Manifest Syntax",
                target="arcade.json",
                passed=False,
                details=f"Invalid JSON: {exc}",
            )
        )
        return results

    if not isinstance(data, dict):
        results.append(
            ValidationResult(
                category="Manifest Syntax",
                target="arcade.json",
                passed=False,
                details="Root of arcade.json must be a JSON object",
            )
        )
        return results

    # Validate title and metadata fields
    title = data.get("title")
    if not isinstance(title, str) or not title.strip():
        results.append(
            ValidationResult(
                category="Manifest Schema",
                target="arcade.json",
                passed=False,
                details="Missing or empty 'title' string",
            )
        )
        return results

    title = title.strip()
    if len(title) > 100 or has_unsafe_control_chars(title):
        results.append(
            ValidationResult(
                category="Manifest Schema",
                target="arcade.json",
                passed=False,
                details="Invalid 'title' (exceeds 100 chars or contains control characters)",
            )
        )
        return results

    # Validate optional single-line text fields for metadata injection safety
    for field in ("developer", "author", "publisher", "players", "release"):
        if field in data and data[field] is not None:
            val = str(data[field])
            if has_unsafe_control_chars(val):
                results.append(
                    ValidationResult(
                        category="Manifest Schema",
                        target="arcade.json",
                        passed=False,
                        details=f"Field '{field}' contains unsafe control characters or newlines",
                    )
                )
                return results

    if "engine_version" in data and data["engine_version"] is not None:
        ev = str(data["engine_version"]).strip()
        if ev and not re.fullmatch(r"[a-zA-Z0-9._-]+", ev):
            results.append(
                ValidationResult(
                    category="Manifest Schema",
                    target="arcade.json",
                    passed=False,
                    details=f"Invalid 'engine_version' format: {ev!r}",
                )
            )
            return results

    # Validate authors (list of {name, class_year, optional role})
    authors_raw = data.get("authors")
    if authors_raw is None:
        if strict:
            results.append(
                ValidationResult(
                    category="Manifest: Authors",
                    target="arcade.json",
                    passed=False,
                    details="Missing required 'authors' list (expected [{\"name\": \"...\", \"class_year\": 2027}])",
                )
            )
            return results
    else:
        if not isinstance(authors_raw, list) or len(authors_raw) == 0 or len(authors_raw) > 20:
            results.append(
                ValidationResult(
                    category="Manifest: Authors",
                    target="arcade.json",
                    passed=False,
                    details="'authors' must be a non-empty list of 1-20 author objects",
                )
            )
            return results

        author_summaries: List[str] = []
        for idx, author in enumerate(authors_raw, start=1):
            if not isinstance(author, dict):
                results.append(
                    ValidationResult(
                        category="Manifest: Authors",
                        target="arcade.json",
                        passed=False,
                        details=f"authors[{idx - 1}] must be an object with 'name' and 'class_year'",
                    )
                )
                return results

            a_name = author.get("name")
            if not isinstance(a_name, str) or not a_name.strip() or len(a_name.strip()) > 80 or has_unsafe_control_chars(a_name):
                results.append(
                    ValidationResult(
                        category="Manifest: Authors",
                        target="arcade.json",
                        passed=False,
                        details=f"authors[{idx - 1}].name must be a clean non-empty string (<= 80 chars)",
                    )
                )
                return results

            cy_raw = author.get("class_year")
            if isinstance(cy_raw, bool) or cy_raw is None:
                results.append(
                    ValidationResult(
                        category="Manifest: Authors",
                        target="arcade.json",
                        passed=False,
                        details=f"authors[{idx - 1}].class_year is required (4-digit graduating year, e.g. 2027)",
                    )
                )
                return results
            try:
                cy_int = int(str(cy_raw).strip())
            except ValueError:
                cy_int = -1
            if cy_int < 2000 or cy_int > 2100:
                results.append(
                    ValidationResult(
                        category="Manifest: Authors",
                        target="arcade.json",
                        passed=False,
                        details=f"authors[{idx - 1}].class_year must be a 4-digit year between 2000 and 2100 (got {cy_raw!r})",
                    )
                )
                return results

            role = author.get("role")
            if role is not None:
                if not isinstance(role, str) or len(role.strip()) > 60 or has_unsafe_control_chars(role):
                    results.append(
                        ValidationResult(
                            category="Manifest: Authors",
                            target="arcade.json",
                            passed=False,
                            details=f"authors[{idx - 1}].role must be a clean string (<= 60 chars)",
                        )
                    )
                    return results

            author_summaries.append(f"{a_name.strip()} ('{str(cy_int)[-2:]})")

        results.append(
            ValidationResult(
                category="Manifest: Authors",
                target="arcade.json",
                passed=True,
                details=f"{len(author_summaries)} author(s): {', '.join(author_summaries)}",
            )
        )

    # Validate genres (list of 1-5 genre strings for cross-genre support)
    genres_raw = data.get("genres")
    if genres_raw is None:
        if strict:
            results.append(
                ValidationResult(
                    category="Manifest: Genres",
                    target="arcade.json",
                    passed=False,
                    details="Missing required 'genres' list (e.g. [\"Action\", \"Puzzle\"])",
                )
            )
            return results
    else:
        if not isinstance(genres_raw, list) or len(genres_raw) == 0 or len(genres_raw) > 5:
            results.append(
                ValidationResult(
                    category="Manifest: Genres",
                    target="arcade.json",
                    passed=False,
                    details="'genres' must be a JSON list of 1-5 genre strings (e.g. [\"Action\", \"Puzzle\"])",
                )
            )
            return results

        cleaned_genres: List[str] = []
        for idx, g in enumerate(genres_raw):
            if not isinstance(g, str) or not g.strip() or len(g.strip()) > 40 or has_unsafe_control_chars(g):
                results.append(
                    ValidationResult(
                        category="Manifest: Genres",
                        target="arcade.json",
                        passed=False,
                        details=f"genres[{idx}] must be a clean non-empty string (<= 40 chars)",
                    )
                )
                return results
            cleaned_genres.append(g.strip())

        results.append(
            ValidationResult(
                category="Manifest: Genres",
                target="arcade.json",
                passed=True,
                details=f"{len(cleaned_genres)} genre(s): {', '.join(cleaned_genres)}",
            )
        )

    # Validate tags (optional list of up to 15 creative tags)
    tags_raw = data.get("tags")
    if tags_raw is not None:
        if not isinstance(tags_raw, list) or len(tags_raw) > 15:
            results.append(
                ValidationResult(
                    category="Manifest: Tags",
                    target="arcade.json",
                    passed=False,
                    details="'tags' must be a JSON list of at most 15 tag strings",
                )
            )
            return results

        cleaned_tags: List[str] = []
        for idx, t in enumerate(tags_raw):
            if not isinstance(t, str) or not t.strip() or len(t.strip()) > 40 or has_unsafe_control_chars(t):
                results.append(
                    ValidationResult(
                        category="Manifest: Tags",
                        target="arcade.json",
                        passed=False,
                        details=f"tags[{idx}] must be a clean non-empty string (<= 40 chars)",
                    )
                )
                return results
            cleaned_tags.append(t.strip())

        results.append(
            ValidationResult(
                category="Manifest: Tags",
                target="arcade.json",
                passed=True,
                details=(
                    f"{len(cleaned_tags)} tag(s): {', '.join(cleaned_tags)}"
                    if cleaned_tags
                    else "No custom tags specified (optional)"
                ),
            )
        )

    # Validate engine allowlist
    engine = str(data.get("engine", "")).strip().lower()
    allowed = APPROVED_ENGINES if (strict and not allow_shell) else ALL_ENGINES
    if engine not in allowed:
        results.append(
            ValidationResult(
                category="Engine Allowlist",
                target="arcade.json",
                passed=False,
                details=f"Engine {engine!r} is not allowed (permitted: {', '.join(sorted(allowed))})",
            )
        )
        return results

    results.append(
        ValidationResult(
            category="Manifest & Engine",
            target="arcade.json",
            passed=True,
            details=f"Title: '{title}', Engine: '{engine}'",
        )
    )

    # Validate entrypoint path safety (no absolute paths, no .., no escape)
    entrypoint = data.get("entrypoint")
    if not isinstance(entrypoint, str) or not entrypoint.strip():
        results.append(
            ValidationResult(
                category="Entrypoint Safety",
                target="arcade.json",
                passed=False,
                details="Missing or empty 'entrypoint' field",
            )
        )
        return results

    entrypoint = entrypoint.strip()
    if os.path.isabs(entrypoint) or ".." in Path(entrypoint).parts:
        results.append(
            ValidationResult(
                category="Entrypoint Safety",
                target=entrypoint,
                passed=False,
                details=f"Unsafe entrypoint path (absolute or '..' traversal): {entrypoint!r}",
            )
        )
        return results

    repo_root = repo_dir.resolve()
    entry_path = repo_root / entrypoint
    try:
        resolved_entry = entry_path.resolve(strict=True)
        resolved_entry.relative_to(repo_root)
    except FileNotFoundError:
        results.append(
            ValidationResult(
                category="Entrypoint Safety",
                target=entrypoint,
                passed=False,
                details=f"Entrypoint file not found: {entrypoint}",
            )
        )
        return results
    except ValueError:
        results.append(
            ValidationResult(
                category="Entrypoint Safety",
                target=entrypoint,
                passed=False,
                details=f"Entrypoint escapes repository directory: {resolved_entry}",
            )
        )
        return results

    # Engine-specific entrypoint checks
    entry_ok = True
    entry_msg = f"Verified '{entrypoint}' for engine '{engine}'"

    if engine == "pygame":
        if not resolved_entry.is_file() or resolved_entry.suffix.lower() != ".py":
            entry_ok = False
            entry_msg = f"Pygame entrypoint must be a .py file (got '{entrypoint}')"
    elif engine == "pico8":
        lower_name = resolved_entry.name.lower()
        if not resolved_entry.is_file() or not (lower_name.endswith(".p8") or lower_name.endswith(".p8.png")):
            entry_ok = False
            entry_msg = f"PICO-8 entrypoint must be a .p8 or .p8.png cart (got '{entrypoint}')"
    elif engine == "love2d":
        if resolved_entry.is_dir():
            if not (resolved_entry / "main.lua").is_file():
                entry_ok = False
                entry_msg = f"LÖVE2D directory entrypoint '{entrypoint}' is missing main.lua"
        elif resolved_entry.suffix.lower() != ".love":
            entry_ok = False
            entry_msg = f"LÖVE2D entrypoint must be a .love archive or folder with main.lua (got '{entrypoint}')"
    elif engine == "unity":
        if not resolved_entry.is_file():
            entry_ok = False
            entry_msg = f"Unity entrypoint must be a regular executable file (got '{entrypoint}')"
        elif not os.access(resolved_entry, os.X_OK):
            entry_ok = False
            entry_msg = f"Unity binary '{entrypoint}' is missing executable permission (+x)"
    elif engine == "godot":
        if not resolved_entry.is_file():
            entry_ok = False
            entry_msg = f"Godot entrypoint must be a file (.x86_64 binary or .pck pack)"
        elif resolved_entry.suffix.lower() != ".pck" and not os.access(resolved_entry, os.X_OK):
            entry_ok = False
            entry_msg = f"Godot binary '{entrypoint}' is missing executable permission (+x)"
    elif engine == "raylib":
        if not resolved_entry.is_file():
            entry_ok = False
            entry_msg = f"raylib entrypoint must be a regular Linux executable file (got '{entrypoint}')"
        elif not os.access(resolved_entry, os.X_OK):
            entry_ok = False
            entry_msg = f"raylib binary '{entrypoint}' is missing executable permission (+x)"
        elif not is_elf_binary(resolved_entry):
            entry_ok = False
            entry_msg = f"raylib entrypoint '{entrypoint}' is not a valid Linux ELF binary (cannot be a shell script or Windows .exe)"
    elif engine == "shell":
        if not resolved_entry.is_file() or not os.access(resolved_entry, os.X_OK):
            entry_ok = False
            entry_msg = f"Shell entrypoint '{entrypoint}' must be an executable file (+x)"

    results.append(
        ValidationResult(
            category="Entrypoint Safety",
            target=entrypoint,
            passed=entry_ok,
            details=entry_msg,
        )
    )
    return results


def check_metadata(repo_dir: Path) -> List[ValidationResult]:
    """Validate legacy metadata.pegasus.txt existence, syntax, and safe paths."""
    results = []
    meta_path = repo_dir / "metadata.pegasus.txt"

    if not meta_path.exists():
        results.append(
            ValidationResult(
                category="Metadata Existence",
                target="metadata.pegasus.txt",
                passed=False,
                details=f"Missing metadata file at {meta_path}",
            )
        )
        return results

    if not meta_path.is_file():
        results.append(
            ValidationResult(
                category="Metadata Existence",
                target="metadata.pegasus.txt",
                passed=False,
                details="metadata.pegasus.txt exists but is not a regular file",
            )
        )
        return results

    file_size = meta_path.stat().st_size
    results.append(
        ValidationResult(
            category="Metadata Existence",
            target="metadata.pegasus.txt",
            passed=True,
            details=f"File found ({file_size} bytes)",
        )
    )

    success, msg, records = parse_pegasus_metadata(meta_path)
    if not success:
        results.append(
            ValidationResult(
                category="Metadata Syntax",
                target="metadata.pegasus.txt",
                passed=False,
                details=f"Syntax error: {msg}",
            )
        )
        return results

    game_records = [r for r in records if "game" in r]
    if not game_records:
        results.append(
            ValidationResult(
                category="Metadata Syntax",
                target="metadata.pegasus.txt",
                passed=False,
                details="No 'game:' entry found in metadata file",
            )
        )
        return results

    game_entry = game_records[0]
    game_title = game_entry.get("game", "").strip()
    game_file = game_entry.get("file", "").strip()

    if not game_title:
        results.append(
            ValidationResult(
                category="Metadata Syntax",
                target="metadata.pegasus.txt",
                passed=False,
                details="Record has empty 'game:' title field",
            )
        )
        return results

    # Block path traversal in file: or assets.* fields
    for key, val in game_entry.items():
        if key == "file" or key.startswith("assets."):
            if ".." in Path(val).parts or os.path.isabs(val):
                results.append(
                    ValidationResult(
                        category="Metadata Syntax",
                        target="metadata.pegasus.txt",
                        passed=False,
                        details=f"Unsafe path in '{key}: {val}' (path traversal or absolute path)",
                    )
                )
                return results

    details_parts = [f"Game: '{game_title}'"]
    if game_file:
        details_parts.append(f"Target: '{game_file}'")
    details_parts.append(f"Records: {len(records)}")

    results.append(
        ValidationResult(
            category="Metadata Syntax",
            target="metadata.pegasus.txt",
            passed=True,
            details=", ".join(details_parts),
        )
    )
    return results


def check_launch_script(repo_dir: Path) -> List[ValidationResult]:
    results = []
    launch_path = repo_dir / "launch.sh"

    if not launch_path.exists():
        results.append(
            ValidationResult(
                category="Launch Script Existence",
                target="launch.sh",
                passed=False,
                details=f"Missing wrapper script at {launch_path}",
            )
        )
        return results

    if not launch_path.is_file():
        results.append(
            ValidationResult(
                category="Launch Script Existence",
                target="launch.sh",
                passed=False,
                details="launch.sh exists but is not a regular file",
            )
        )
        return results

    results.append(
        ValidationResult(
            category="Launch Script Existence",
            target="launch.sh",
            passed=True,
            details=f"File found ({launch_path.stat().st_size} bytes)",
        )
    )

    file_stat = launch_path.stat()
    mode = file_stat.st_mode
    is_executable = os.access(launch_path, os.X_OK)
    has_exec_bits = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

    perm_str = stat.filemode(mode)
    octal_perm = oct(stat.S_IMODE(mode))

    if is_executable and has_exec_bits:
        results.append(
            ValidationResult(
                category="Launch Executable Bit",
                target="launch.sh",
                passed=True,
                details=f"Executable verified (permissions: {perm_str} / {octal_perm})",
            )
        )
    else:
        results.append(
            ValidationResult(
                category="Launch Executable Bit",
                target="launch.sh",
                passed=False,
                details=f"Not executable! Permissions: {perm_str} / {octal_perm} (run 'chmod +x launch.sh')",
            )
        )

    return results


def inspect_png_file(image_path: Path) -> Tuple[bool, str, Optional[Tuple[int, int]]]:
    """Parse PNG header using struct to verify valid format and safe dimensions."""
    if not image_path.exists():
        return False, "File does not exist", None
    if not image_path.is_file():
        return False, "Target is not a regular file", None

    file_size = image_path.stat().st_size
    if file_size < 8:
        return False, f"File too small to be a valid PNG ({file_size} bytes)", None

    try:
        with open(image_path, "rb") as f:
            header = f.read(8)
            if header != b"\x89PNG\r\n\x1a\n":
                return False, f"Invalid PNG magic signature ({header[:4].hex()})", None

            if file_size < 29:
                return False, f"File truncated before complete IHDR header ({file_size} bytes)", None

            chunk_len_bytes = f.read(4)
            chunk_type = f.read(4)

            if len(chunk_len_bytes) < 4 or len(chunk_type) < 4:
                return False, "Unexpected EOF while reading PNG chunk header", None

            chunk_len = struct.unpack(">I", chunk_len_bytes)[0]
            if chunk_type != b"IHDR":
                return False, f"First chunk is not IHDR (got '{chunk_type.decode(errors='replace')}')", None

            if chunk_len < 13:
                return False, f"Invalid IHDR chunk length: {chunk_len} (expected >= 13)", None

            ihdr_data = f.read(13)
            if len(ihdr_data) < 13:
                return False, "Unexpected EOF while reading IHDR data", None

            width, height, bit_depth, color_type = struct.unpack(">IIBB", ihdr_data[:10])

            if width <= 0 or height <= 0:
                return False, f"Invalid image dimensions: {width}x{height}", None

            if width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
                return (
                    False,
                    f"Image dimensions {width}x{height} exceed safe maximum ({MAX_IMAGE_DIM}x{MAX_IMAGE_DIM})",
                    None,
                )

            color_names = {
                0: "Grayscale",
                2: "RGB",
                3: "Indexed",
                4: "Grayscale+Alpha",
                6: "RGBA",
            }
            color_desc = color_names.get(color_type, f"ColorType {color_type}")

            desc = f"PNG {width}x{height}, {bit_depth}-bit {color_desc} ({file_size} bytes)"
            return True, desc, (width, height)
    except Exception as e:
        return False, f"Error reading image: {e}", None


def check_media_files(repo_dir: Path) -> List[ValidationResult]:
    results = []
    media_dir = repo_dir / "media"

    if not media_dir.exists():
        results.append(
            ValidationResult(
                category="Media Directory",
                target="media/",
                passed=False,
                details=f"Missing media directory at {media_dir}",
            )
        )
        return results

    if not media_dir.is_dir():
        results.append(
            ValidationResult(
                category="Media Directory",
                target="media/",
                passed=False,
                details="media path exists but is not a directory",
            )
        )
        return results

    for filename in REQUIRED_MEDIA_FILES:
        target_path = media_dir / filename
        rel_target = f"media/{filename}"

        if not target_path.exists():
            results.append(
                ValidationResult(
                    category=f"Media: {filename}",
                    target=rel_target,
                    passed=False,
                    details="File missing",
                )
            )
            continue

        valid, desc, _ = inspect_png_file(target_path)
        if valid:
            results.append(
                ValidationResult(
                    category=f"Media: {filename}",
                    target=rel_target,
                    passed=True,
                    details=desc,
                )
            )
        else:
            results.append(
                ValidationResult(
                    category=f"Media: {filename}",
                    target=rel_target,
                    passed=False,
                    details=f"Invalid format: {desc}",
                )
            )

    return results


def run_all_checks(
    repo_dir: Path,
    strict: bool = False,
    allow_shell: bool = False,
    max_size_mb: float = 500.0,
    max_files: int = 5000,
) -> List[ValidationResult]:
    results: List[ValidationResult] = []

    # Always run core security & quota checks
    results.extend(check_security_symlinks(repo_dir, strict=strict))
    results.extend(check_size_quota(repo_dir, max_size_mb=max_size_mb, max_files=max_files))

    if strict:
        results.extend(check_forbidden_pegasus_files(repo_dir))
        results.extend(check_arcade_manifest(repo_dir, strict=True, allow_shell=allow_shell))
    elif (repo_dir / "arcade.json").exists():
        results.extend(check_arcade_manifest(repo_dir, strict=False, allow_shell=True))
    else:
        # Backward-compatible legacy Pegasus repo mode
        results.extend(check_metadata(repo_dir))
        results.extend(check_launch_script(repo_dir))

    results.extend(check_media_files(repo_dir))
    return results


def render_table(results: List[ValidationResult], use_color: bool = True) -> str:
    color_green = "\033[1;32m" if use_color else ""
    color_red = "\033[1;31m" if use_color else ""
    color_bold = "\033[1m" if use_color else ""
    color_reset = "\033[0m" if use_color else ""

    headers = ["Test Check", "Target / File", "Status", "Details"]

    rows = []
    for r in results:
        status_label = "PASS" if r.passed else "FAIL"
        rows.append((r.category, r.target, status_label, r.details, r.passed))

    col1_w = max(len(headers[0]), max((len(r[0]) for r in rows), default=0))
    col2_w = max(len(headers[1]), max((len(r[1]) for r in rows), default=0))
    col3_w = max(len(headers[2]), max((len(r[2]) for r in rows), default=0))
    col4_w = max(len(headers[3]), max((len(r[3]) for r in rows), default=0))

    sep = f"+-{'-' * col1_w}-+-{'-' * col2_w}-+-{'-' * col3_w}-+-{'-' * col4_w}-+"
    header_line = (
        f"| {headers[0].ljust(col1_w)} "
        f"| {headers[1].ljust(col2_w)} "
        f"| {headers[2].ljust(col3_w)} "
        f"| {headers[3].ljust(col4_w)} |"
    )

    lines = [sep, header_line, sep]

    for cat, target, status_str, details, passed in rows:
        status_colored = (
            f"{color_green}{status_str.ljust(col3_w)}{color_reset}"
            if passed
            else f"{color_red}{status_str.ljust(col3_w)}{color_reset}"
        )
        line = (
            f"| {cat.ljust(col1_w)} "
            f"| {target.ljust(col2_w)} "
            f"| {status_colored} "
            f"| {details.ljust(col4_w)} |"
        )
        lines.append(line)

    lines.append(sep)

    total_checks = len(results)
    passed_checks = sum(1 for r in results if r.passed)
    failed_checks = total_checks - passed_checks
    pct = (passed_checks / total_checks * 100) if total_checks > 0 else 0.0

    summary_status = "ALL CHECKS PASSED" if failed_checks == 0 else f"{failed_checks} CHECK(S) FAILED"
    status_color = color_green if failed_checks == 0 else color_red

    summary_line = (
        f"\n{color_bold}Summary:{color_reset} "
        f"{passed_checks}/{total_checks} checks passed ({pct:.1f}%) - "
        f"{status_color}{summary_status}{color_reset}\n"
    )
    lines.append(summary_line)

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Validate Pegasus Frontend / School Arcade game repository structure, security, and media assets."
    )
    parser.add_argument(
        "repo_dir",
        nargs="?",
        default="./test-arcade-repo",
        help="Path to game repository directory (default: ./test-arcade-repo)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enforce strict student-repo security rules (arcade.json, approved engines, no symlinks, no custom Pegasus metadata)",
    )
    parser.add_argument(
        "--allow-shell",
        action="store_true",
        help="Permit engine='shell' even in --strict mode (testing only)",
    )
    parser.add_argument(
        "--max-size-mb",
        type=float,
        default=500.0,
        help="Maximum repository size in MB excluding .git (default: 500)",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=5000,
        help="Maximum file count excluding .git (default: 5000)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in summary table",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output validation results in JSON format",
    )

    args = parser.parse_args()
    repo_path = Path(args.repo_dir).resolve()

    if not repo_path.exists() or not repo_path.is_dir():
        print(f"Error: Target directory does not exist or is not a directory: {repo_path}", file=sys.stderr)
        sys.exit(1)

    results = run_all_checks(
        repo_path,
        strict=args.strict,
        allow_shell=args.allow_shell,
        max_size_mb=args.max_size_mb,
        max_files=args.max_files,
    )

    if args.json:
        data = {
            "repository": str(repo_path),
            "strict": args.strict,
            "total": len(results),
            "passed": sum(1 for r in results if r.passed),
            "failed": sum(1 for r in results if not r.passed),
            "checks": [
                {
                    "category": r.category,
                    "target": r.target,
                    "passed": r.passed,
                    "details": r.details,
                }
                for r in results
            ],
        }
        print(json.dumps(data, indent=2))
    else:
        use_color = not args.no_color and sys.stdout.isatty()
        mode_label = "STRICT" if args.strict else "STANDARD"
        print(f"\nValidating Arcade Game Repository [{mode_label}]: {repo_path}\n")
        print(render_table(results, use_color=use_color))

    all_passed = all(r.passed for r in results)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
