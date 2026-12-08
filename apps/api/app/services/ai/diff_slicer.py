"""Unified git diff parser and minimal context slicer for token-efficient AI reviews."""

import re
from dataclasses import dataclass, field
from pathlib import Path

_DIFF_FILE_RE = re.compile(r"^diff --git a/.+? b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffFilePatch:
    """Parsed unified diff hunks and changed line numbers for a single file."""

    file_path: str
    hunks: list[tuple[int, int, str]] = field(default_factory=list)
    changed_lines: set[int] = field(default_factory=set)


def parse_unified_diff(diff_text: str) -> dict[str, DiffFilePatch]:
    """Parse unified git diff text into per-file hunks and added/modified line sets."""
    if not diff_text.strip():
        return {}

    patches: dict[str, DiffFilePatch] = {}
    current_file: DiffFilePatch | None = None
    current_hunk_lines: list[str] = []
    hunk_start = 1
    hunk_end = 1
    new_line_no = 0

    def _flush_hunk() -> None:
        if current_file is not None and current_hunk_lines:
            current_file.hunks.append((hunk_start, hunk_end, "\n".join(current_hunk_lines)))
            current_hunk_lines.clear()

    for line in diff_text.splitlines():
        file_match = _DIFF_FILE_RE.match(line)
        if file_match:
            _flush_hunk()
            path = file_match.group(1).strip()
            current_file = patches.setdefault(path, DiffFilePatch(file_path=path))
            continue

        if line.startswith("+++ "):
            actual = line[4:].strip()
            if actual.startswith("b/"):
                actual = actual[2:]
            if actual and actual != "/dev/null":
                if current_file is None:
                    current_file = patches.setdefault(actual, DiffFilePatch(file_path=actual))
                else:
                    current_file.file_path = actual
            continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match and current_file is not None:
            _flush_hunk()
            hunk_start = int(hunk_match.group(1))
            count = int(hunk_match.group(2) or "1")
            hunk_end = hunk_start + max(count, 1) - 1
            new_line_no = hunk_start
            current_hunk_lines.append(line)
            continue

        if current_file is None or not current_hunk_lines:
            continue

        current_hunk_lines.append(line)
        if line.startswith("+") and not line.startswith("+++"):
            current_file.changed_lines.add(new_line_no)
            new_line_no += 1
        elif line.startswith("-") and not line.startswith("---"):
            continue
        elif not line.startswith("\\"):
            new_line_no += 1

    _flush_hunk()
    return patches


def extract_code_window(
    target_dir: Path | None,
    rel_path: str,
    line_start: int,
    line_end: int,
    context_lines: int = 8,
) -> str:
    """Read only a tight line window around the finding instead of sending the whole file."""
    if target_dir is None:
        return ""
    candidate = (target_dir / rel_path).resolve()
    try:
        if not str(candidate).startswith(str(target_dir.resolve())) or not candidate.is_file():
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""

    start_idx = max(0, line_start - 1 - context_lines)
    end_idx = min(len(lines), line_end + context_lines)
    numbered = [f"{idx + 1}: {lines[idx]}" for idx in range(start_idx, end_idx)]
    return "\n".join(numbered)


def slice_diff_for_finding(
    patches: dict[str, DiffFilePatch],
    file_path: str,
    line_start: int,
    line_end: int,
    *,
    target_dir: Path | None = None,
    code_snippet: str | None = None,
    max_chars: int = 3500,
) -> str:
    """Return only relevant diff hunks (or tight file window) around a security finding."""
    patch = patches.get(file_path)
    if patch and patch.hunks:
        overlapping = [
            text
            for h_start, h_end, text in patch.hunks
            if not (h_end < line_start - 8 or h_start > line_end + 8)
        ]
        selected = overlapping or [text for _, _, text in patch.hunks[:2]]
        joined = "\n\n".join(selected)
        return joined[:max_chars]

    window = extract_code_window(target_dir, file_path, line_start, line_end)
    if window:
        return window[:max_chars]

    return (code_snippet or "")[:max_chars]
