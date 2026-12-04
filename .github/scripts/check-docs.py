#!/usr/bin/env python3
"""Verify markdown link integrity, anchors, backtick refs, active typos, index coverage, and leak hygiene."""

from __future__ import annotations

import posixpath
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

INDEX_DIRS = ("docs", "docs/evidence", "docs/archive")
DYNAMIC_BASENAME_DIRS = ("docs", "docs/evidence", "docs/archive")
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:")

FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
ANCHOR_TAG_RE = re.compile(r"<a\b([^>]*)>", re.IGNORECASE)
ANCHOR_ATTR_RE = re.compile(r"""\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
BACKTICK_MD_VALUE_RE = re.compile(r"^[^\s]*\.md(?:#.*)?$")
TYPO_RE = re.compile(
    r"\b(?:October|September|August|January|February|March|April|May|June|July|"
    r"November|December|At|at|by|from|original|production|Go|inference|Catalog|"
    r"helper|ref|intent|output|PID|revocation|Seed|kernel)[0-9]"
)
PERSONAL_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9._-])/(?:home|Users)/[A-Za-z0-9._-]+(?:/|(?![A-Za-z0-9._-]))"
)
TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,})"
)


def github_slug(heading: str) -> str:
    """Compute the GitHub-compatible anchor slug for a Markdown heading."""
    s = re.sub(r"[ \t]+#+\s*$", "", heading.strip()).lower()
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    # Strip backticks while preserving intra-code characters (such as snake_case underscores),
    # and strip emphasis markers without removing intra-word underscores.
    s = s.replace("`", "")
    s = re.sub(r"[*~]", "", s)
    s = re.sub(r"(?<!\w)_+|_+(?!\w)", "", s)
    s = re.sub(r"[^\w\s-]", "", s)
    return s.replace(" ", "-")


def iter_non_fenced_lines(lines: list[str]):
    """Yield (lineno, line) pairs outside fenced code blocks."""
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(lines, 1):
        if fence_char:
            if re.match(rf"^\s*{re.escape(fence_char)}{{{fence_len},}}\s*$", line):
                fence_char = ""
                fence_len = 0
            continue
        m = FENCE_OPEN_RE.match(line)
        if m:
            fence, info = m.group(1), m.group(2)
            if fence[0] == "~" or "`" not in info:
                fence_char = fence[0]
                fence_len = len(fence)
                continue
        yield lineno, line


def iter_non_fenced_blocks(lines: list[str]):
    """Yield (block_text, char_linenos) for contiguous non-fenced, non-blank blocks."""
    buf_lines: list[tuple[int, str]] = []

    def flush():
        if not buf_lines:
            return None
        chars: list[str] = []
        linenos: list[int] = []
        for idx, (lno, text) in enumerate(buf_lines):
            if idx > 0:
                chars.append("\n")
                linenos.append(lno)
            chars.extend(text)
            linenos.extend([lno] * len(text))
        buf_lines.clear()
        return "".join(chars), linenos

    for lineno, line in iter_non_fenced_lines(lines):
        if not line.strip() or HEADING_RE.match(line):
            flushed = flush()
            if flushed is not None:
                yield flushed
            if line.strip():
                yield line, [lineno] * len(line)
            continue
        buf_lines.append((lineno, line))
    flushed = flush()
    if flushed is not None:
        yield flushed


def scan_inline_code(text: str, char_linenos: list[int] | None = None) -> tuple[str, list[tuple[int, str]]]:
    """Return (text with inline code spans replaced by length-preserving spaces, list of (lineno, span))."""
    out: list[str] = []
    spans: list[tuple[int, str]] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] != "`":
            out.append(text[i])
            i += 1
            continue
        j = i
        while j < n and text[j] == "`":
            j += 1
        tick_len = j - i
        k = j
        close_start = -1
        close_end = -1
        while k < n:
            if text[k] == "`":
                m = k
                while m < n and text[m] == "`":
                    m += 1
                if m - k == tick_len:
                    close_start = k
                    close_end = m
                    break
                k = m
            else:
                k += 1
        if close_start != -1:
            span_lno = char_linenos[i] if char_linenos else 1
            spans.append((span_lno, text[j:close_start]))
            for pos in range(i, close_end):
                out.append("\n" if text[pos] == "\n" else " ")
            i = close_end
        else:
            out.append(text[i:j])
            i = j
    return "".join(out), spans


def extract_link_spans(text: str) -> list[tuple[int, int, int, str]]:
    """Extract (bracket_start, target_start, target_end, raw_target) tuples from [text](target) links."""
    spans: list[tuple[int, int, int, str]] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if text[i] != "[":
            i += 1
            continue
        depth = 1
        j = i + 1
        while j < n and depth > 0:
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if text[j] == "[":
                depth += 1
            elif text[j] == "]":
                depth -= 1
            j += 1
        if depth == 0 and j < n and text[j] == "(":
            p_depth = 1
            k = j + 1
            while k < n and p_depth > 0:
                if text[k] == "\\" and k + 1 < n:
                    k += 2
                    continue
                if text[k] == "(":
                    p_depth += 1
                elif text[k] == ")":
                    p_depth -= 1
                k += 1
            if p_depth == 0:
                spans.append((i, j + 1, k - 1, text[j + 1 : k - 1]))
        i += 1
    return spans


def extract_links(text: str, char_linenos: list[int] | None = None) -> list[tuple[int, str]]:
    """Extract (lineno, raw_target) pairs from inline Markdown [text](target) links."""
    return [
        (char_linenos[b_start] if char_linenos else 1, target)
        for b_start, _, _, target in extract_link_spans(text)
    ]


def mask_link_targets(text: str) -> str:
    """Replace Markdown link (target) spans with spaces so URLs do not trigger prose checks."""
    spans = extract_link_spans(text)
    if not spans:
        return text
    chars = list(text)
    for _, start, end, _ in spans:
        for idx in range(start, end):
            if chars[idx] != "\n":
                chars[idx] = " "
    return "".join(chars)


def parse_link_target(raw: str) -> str:
    """Strip optional angle brackets and link titles from a Markdown link destination."""
    s = raw.strip()
    if s.startswith("<") and ">" in s:
        return s[1 : s.index(">")].strip()
    parts = s.split(None, 1)
    if len(parts) == 2 and parts[1].startswith(('"', "'", "(")):
        return parts[0]
    return s


def resolve_repo_rel(src_dir: str, path_part: str) -> str | None:
    """Resolve a relative path against src_dir inside REPO_ROOT; return None if invalid."""
    if not path_part or path_part.startswith("/"):
        return None
    joined = posixpath.join(src_dir, path_part) if src_dir else path_part
    norm = posixpath.normpath(joined)
    if norm == ".." or norm.startswith("../"):
        return None
    return norm


def find_markdown_files(repo_root: Path) -> list[str]:
    """Return sorted repo-relative POSIX paths for all .md files outside .git/."""
    return sorted(
        p.relative_to(repo_root).as_posix()
        for p in repo_root.rglob("*.md")
        if ".git" not in p.parts and p.is_file()
    )


def discover_tracked_basenames(repo_root: Path) -> set[str]:
    """Discover non-README.md filenames currently inside docs/evidence/ and docs/archive/."""
    names: set[str] = set()
    for subdir in DYNAMIC_BASENAME_DIRS:
        d = repo_root / subdir
        if d.is_dir():
            for entry in d.rglob("*.md"):
                if entry.is_file() and entry.name != "README.md":
                    names.add(entry.name)
    return names


def collect_anchors(repo_root: Path, md_files: list[str]) -> dict[str, set[str]]:
    """Collect GitHub heading slugs and explicit <a id/name> anchors for every .md file."""
    anchors: dict[str, set[str]] = {}
    for rel in md_files:
        seen: dict[str, int] = {}
        file_anchors: set[str] = set()
        lines = (repo_root / rel).read_text(encoding="utf-8").splitlines()
        for _, line in iter_non_fenced_lines(lines):
            stripped_line, _ = scan_inline_code(line)
            for tag_match in ANCHOR_TAG_RE.finditer(stripped_line):
                for attr_match in ANCHOR_ATTR_RE.finditer(tag_match.group(1)):
                    file_anchors.add(attr_match.group(1))
            hm = HEADING_RE.match(line)
            if hm:
                slug = github_slug(hm.group(1))
                if slug:
                    cnt = seen.get(slug, 0)
                    seen[slug] = cnt + 1
                    file_anchors.add(slug if cnt == 0 else f"{slug}-{cnt}")
        anchors[rel] = file_anchors
    return anchors


def check_index_coverage(repo_root: Path) -> list[str]:
    """Verify every .md file in docs/, docs/evidence/, and docs/archive/ is indexed."""
    issues: list[str] = []
    for idx_dir in INDEX_DIRS:
        dir_path = repo_root / idx_dir
        if not dir_path.is_dir():
            continue
        readme_rel = f"{idx_dir}/README.md"
        readme_path = repo_root / readme_rel
        if not readme_path.is_file():
            issues.append(f"{readme_rel}:1: missing index file {readme_rel}")
            continue
        linked: set[str] = set()
        lines = readme_path.read_text(encoding="utf-8").splitlines()
        for block_text, char_linenos in iter_non_fenced_blocks(lines):
            stripped_block, _ = scan_inline_code(block_text, char_linenos)
            for _, raw_target in extract_links(stripped_block, char_linenos):
                target = parse_link_target(raw_target)
                if not target or target.startswith(EXTERNAL_PREFIXES) or target.startswith("#"):
                    continue
                path_part = target.partition("#")[0]
                resolved = resolve_repo_rel(idx_dir, path_part)
                if resolved is not None:
                    linked.add(resolved)
        sub_exclusions = ("docs/evidence/", "docs/archive/") if idx_dir == "docs" else ()
        candidates = sorted(
            p
            for p in dir_path.rglob("*.md")
            if p.is_file() and ".git" not in p.parts
        )
        for entry in candidates:
            entry_rel = entry.relative_to(repo_root).as_posix()
            if entry_rel == readme_rel:
                continue
            if any(entry_rel.startswith(prefix) for prefix in sub_exclusions):
                continue
            if entry_rel not in linked:
                issues.append(
                    f"{readme_rel}:1: unindexed document {entry_rel} not linked from {readme_rel}"
                )
    return issues


def main() -> int:
    """Run all six documentation verification checks and report results."""
    repo_resolved = REPO_ROOT.resolve()
    md_files = find_markdown_files(REPO_ROOT)
    anchors = collect_anchors(REPO_ROOT, md_files)
    tracked_basenames = discover_tracked_basenames(REPO_ROOT)

    broken_links: list[str] = []
    broken_anchors: list[str] = []
    stale_backticks: list[str] = []
    active_typos: list[str] = []
    leak_hits: list[str] = []

    for rel in md_files:
        src_dir = posixpath.dirname(rel)
        is_archived = rel.startswith("docs/archive/")
        lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()

        # Check 6: leak / personal-path hygiene across all lines including code blocks.
        for lineno, line in enumerate(lines, 1):
            for m in PERSONAL_HOME_RE.finditer(line):
                leak_hits.append(f"{rel}:{lineno}: personal home path leak '{m.group(0)}'")
            for m in TOKEN_RE.finditer(line):
                leak_hits.append(f"{rel}:{lineno}: token-like secret string '{m.group(0)[:8]}...'")

        for block_text, char_linenos in iter_non_fenced_blocks(lines):
            stripped_block, code_spans = scan_inline_code(block_text, char_linenos)

            # Checks 1 & 2: relative link and fragment anchor integrity (including wrapped links).
            for lineno, raw_target in extract_links(stripped_block, char_linenos):
                target = parse_link_target(raw_target)
                if target.startswith(EXTERNAL_PREFIXES):
                    continue
                path_part, sep, frag = target.partition("#")
                if not path_part:
                    if sep:
                        target_rel = rel
                    else:
                        broken_links.append(f"{rel}:{lineno}: empty link target '{raw_target}'")
                        continue
                else:
                    target_rel = resolve_repo_rel(src_dir, path_part)
                    target_path = (REPO_ROOT / target_rel) if target_rel is not None else None
                    if (
                        target_rel is None
                        or target_path is None
                        or not target_path.exists()
                        or not target_path.resolve().is_relative_to(repo_resolved)
                    ):
                        broken_links.append(
                            f"{rel}:{lineno}: broken relative link '{target}' "
                            f"(resolved: {target_rel or '<invalid>'})"
                        )
                        continue
                if sep:
                    if target_rel not in anchors:
                        broken_anchors.append(
                            f"{rel}:{lineno}: broken anchor '{target}' "
                            f"(target is not a markdown file: {target_rel})"
                        )
                    elif frag not in anchors[target_rel]:
                        broken_anchors.append(
                            f"{rel}:{lineno}: broken anchor '{target}' (target: {target_rel})"
                        )

            # Check 3: stale backtick-wrapped doc references (plus optional #fragment anchors).
            for lineno, span in code_spans:
                cand = " ".join(span.split())
                if not BACKTICK_MD_VALUE_RE.fullmatch(cand):
                    continue
                path_part, sep, frag = cand.partition("#")
                if any(ch in path_part for ch in "*?<>{}"):
                    continue
                norm_part = posixpath.normpath(path_part)
                basename = posixpath.basename(norm_part)
                if not (norm_part.startswith("docs/") or basename in tracked_basenames):
                    continue
                rel_to_file = resolve_repo_rel(src_dir, path_part)
                rel_to_repo = resolve_repo_rel("", path_part)
                exists_file = (
                    rel_to_file is not None
                    and (REPO_ROOT / rel_to_file).is_file()
                    and (REPO_ROOT / rel_to_file).resolve().is_relative_to(repo_resolved)
                )
                exists_repo = (
                    rel_to_repo is not None
                    and (REPO_ROOT / rel_to_repo).is_file()
                    and (REPO_ROOT / rel_to_repo).resolve().is_relative_to(repo_resolved)
                )
                if not exists_file and not exists_repo:
                    stale_backticks.append(f"{rel}:{lineno}: stale backtick doc reference `{cand}`")
                elif sep:
                    resolved_rel = rel_to_file if exists_file else rel_to_repo
                    if resolved_rel in anchors and frag not in anchors[resolved_rel]:
                        broken_anchors.append(
                            f"{rel}:{lineno}: broken backtick anchor `{cand}` (target: {resolved_rel})"
                        )

            # Check 4: active-doc missing-space AI typos (skipping inline code spans and link URLs).
            if not is_archived:
                prose_block = mask_link_targets(stripped_block)
                for m in TYPO_RE.finditer(prose_block):
                    typo_lno = char_linenos[m.start()]
                    active_typos.append(
                        f"{rel}:{typo_lno}: fused word+digit typo '{m.group(0)}'"
                    )

    # Check 5: index coverage for docs/, docs/evidence/, and docs/archive/.
    unindexed_docs = check_index_coverage(REPO_ROOT)

    all_errors = (
        broken_links
        + broken_anchors
        + stale_backticks
        + active_typos
        + unindexed_docs
        + leak_hits
    )
    for err in all_errors:
        print(err)

    print(
        f"Checked {len(md_files)} markdown files: "
        f"{len(broken_links)} broken links, "
        f"{len(broken_anchors)} broken anchors, "
        f"{len(stale_backticks)} stale backticks, "
        f"{len(active_typos)} active typos, "
        f"{len(unindexed_docs)} unindexed docs, "
        f"{len(leak_hits)} leak hits"
    )
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main())
