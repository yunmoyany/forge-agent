"""Hunk-level Unified Diff parser & selective single-hunk revert engine (Cline / Codex App pattern)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")


@dataclass(slots=True)
class DiffHunk:
    index: int
    header: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str]

    def to_dict(self) -> dict[str, Any]:
        added = sum(1 for ln in self.lines if ln.startswith("+"))
        removed = sum(1 for ln in self.lines if ln.startswith("-"))
        return {
            "index": self.index,
            "header": self.header,
            "old_start": self.old_start,
            "old_count": self.old_count,
            "new_start": self.new_start,
            "new_count": self.new_count,
            "added": added,
            "removed": removed,
            "lines": self.lines,
        }


def parse_diff_hunks(diff_text: str) -> list[DiffHunk]:
    """Extract structured hunks from a single-file unified diff string."""
    hunks: list[DiffHunk] = []
    lines = diff_text.replace("\r\n", "\n").splitlines()
    i = 0
    n = len(lines)
    while i < n:
        m = _HUNK_RE.match(lines[i])
        if not m:
            i += 1
            continue
        header = lines[i]
        old_start = int(m.group(1))
        old_count = int(m.group(2)) if m.group(2) is not None else 1
        new_start = int(m.group(3))
        new_count = int(m.group(4)) if m.group(4) is not None else 1
        i += 1
        h_lines: list[str] = []
        rem_old = old_count
        rem_new = new_count
        while i < n and (rem_old > 0 or rem_new > 0):
            cur = lines[i]
            if _HUNK_RE.match(cur) or cur.startswith("diff --git "):
                break
            if cur.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
                break
            if cur.startswith("\\ No newline at end of file"):
                i += 1
                continue
            if cur.startswith(" ") and rem_old > 0 and rem_new > 0:
                h_lines.append(cur)
                rem_old -= 1
                rem_new -= 1
            elif cur.startswith("-") and rem_old > 0:
                h_lines.append(cur)
                rem_old -= 1
            elif cur.startswith("+") and rem_new > 0:
                h_lines.append(cur)
                rem_new -= 1
            elif cur == "" and rem_old > 0 and rem_new > 0:
                h_lines.append(" ")
                rem_old -= 1
                rem_new -= 1
            else:
                break
            i += 1
        hunks.append(
            DiffHunk(
                index=len(hunks),
                header=header,
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                lines=h_lines,
            )
        )
    return hunks


def revert_single_hunk(current_text: str, hunk: DiffHunk) -> str:
    """Reverse-apply ONLY `hunk` against `current_text`, preserving all other edits in the file."""
    had_trailing_nl = current_text.endswith("\n") or current_text == ""
    eol = "\r\n" if "\r\n" in current_text else "\n"
    src_lines = current_text.replace("\r\n", "\n").splitlines()

    # In the current (post-change) file, the hunk currently matches context + `+` lines,
    # and reverting replaces them with context + `-` lines.
    post_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "+")]
    pre_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "-")]
    block_len = len(post_block)
    expected = max(0, hunk.new_start) if block_len == 0 else max(0, hunk.new_start - 1)

    match_pos: int | None = None
    if block_len == 0:
        match_pos = min(expected, len(src_lines))
    else:
        candidates = [expected] + [
            pos
            for delta in range(1, 30)
            for pos in (expected - delta, expected + delta)
            if 0 <= pos <= len(src_lines) - block_len
        ]
        for pos in candidates:
            if 0 <= pos <= len(src_lines) - block_len and src_lines[pos : pos + block_len] == post_block:
                match_pos = pos
                break
        if match_pos is None:
            all_hits = [
                pos
                for pos in range(len(src_lines) - block_len + 1)
                if src_lines[pos : pos + block_len] == post_block
            ]
            if len(all_hits) == 1:
                match_pos = all_hits[0]

    if match_pos is None:
        raise ValueError(f"Could not locate hunk #{hunk.index} ({hunk.header}) in current file content.")

    src_lines[match_pos : match_pos + block_len] = pre_block
    out = eol.join(src_lines)
    if had_trailing_nl and src_lines:
        out += eol
    return out


def _locate_block(src_lines: list[str], target_block: list[str], expected_idx: int) -> int | None:
    """Locate `target_block` in `src_lines` near `expected_idx`, falling back ONLY on a unique global match."""
    block_len = len(target_block)
    if block_len == 0:
        return max(0, min(expected_idx, len(src_lines)))
    expected = max(0, expected_idx)
    candidates = [expected] + [
        pos
        for delta in range(1, 30)
        for pos in (expected - delta, expected + delta)
        if 0 <= pos <= len(src_lines) - block_len
    ]
    for pos in candidates:
        if 0 <= pos <= len(src_lines) - block_len and src_lines[pos : pos + block_len] == target_block:
            return pos
    all_hits = [
        pos
        for pos in range(len(src_lines) - block_len + 1)
        if src_lines[pos : pos + block_len] == target_block
    ]
    if len(all_hits) == 1:
        return all_hits[0]
    return None


def classify_hunk_against_text(current_text: str, hunk: DiffHunk) -> str:
    """Classify a forward hunk against `current_text`: 'clean', 'already_applied', or 'conflict'."""
    src_lines = current_text.replace("\r\n", "\n").splitlines()
    pre_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "-")]
    post_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "+")]
    if pre_block and _locate_block(src_lines, pre_block, hunk.old_start - 1) is not None:
        return "clean"
    if not pre_block:
        # Pure insertion into a previously empty file or exact 0-context offset
        if hunk.old_start == 0 and hunk.old_count == 0:
            if post_block and src_lines == post_block:
                return "already_applied"
            return "clean" if len(src_lines) == 0 else "conflict"
        if post_block and _locate_block(src_lines, post_block, hunk.new_start - 1) is not None:
            return "already_applied"
        return "clean" if len(src_lines) >= max(0, hunk.old_start) else "conflict"
    if post_block and _locate_block(src_lines, post_block, hunk.new_start - 1) is not None:
        return "already_applied"
    return "conflict"


def apply_selected_hunks(
    current_text: str,
    hunks: list[DiffHunk],
    selected_indices: list[int],
) -> str:
    """Forward-apply ONLY the selected hunks to `current_text`, rejecting any conflicting/overlapping hunk."""
    if not selected_indices:
        return current_text
    by_idx = {h.index: h for h in hunks}
    chosen: list[DiffHunk] = []
    seen: set[int] = set()
    for idx in selected_indices:
        if idx in seen:
            continue
        if idx not in by_idx:
            raise ValueError(f"Unknown hunk index {idx}.")
        seen.add(idx)
        chosen.append(by_idx[idx])

    had_trailing_nl = current_text.endswith("\n") or current_text == ""
    eol = "\r\n" if "\r\n" in current_text else "\n"
    src_lines = current_text.replace("\r\n", "\n").splitlines()

    # Locate every selected hunk on the original lines first and reject overlaps before mutating.
    placements: list[tuple[int, int, list[str], DiffHunk]] = []
    for hunk in chosen:
        pre_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "-")]
        post_block = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "+")]
        if not pre_block:
            if hunk.old_start == 0 and hunk.old_count == 0 and len(src_lines) > 0:
                raise ValueError(
                    f"Hunk #{hunk.index} ({hunk.header}) conflicts with current workspace content."
                )
            if hunk.old_start > len(src_lines):
                raise ValueError(
                    f"Hunk #{hunk.index} ({hunk.header}) conflicts with current workspace content."
                )
            pos: int | None = max(0, hunk.old_start)
        else:
            pos = _locate_block(src_lines, pre_block, hunk.old_start - 1)
        if pos is None:
            raise ValueError(
                f"Hunk #{hunk.index} ({hunk.header}) conflicts with current workspace content."
            )
        placements.append((pos, pos + len(pre_block), post_block, hunk))

    placements.sort(key=lambda item: (item[0], item[1]))
    for i in range(1, len(placements)):
        prev_start, prev_end, _, prev_h = placements[i - 1]
        cur_start, _, _, cur_h = placements[i]
        if cur_start < prev_end:
            raise ValueError(
                f"Selected hunks #{prev_h.index} and #{cur_h.index} overlap in current file."
            )

    # Apply from bottom to top so earlier line indices remain valid.
    for start, end, post_block, _ in reversed(placements):
        src_lines[start:end] = post_block

    out = eol.join(src_lines)
    if had_trailing_nl and src_lines:
        out += eol
    return out
