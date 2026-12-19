#!/usr/bin/env python3
"""F5 BIG-IQ Centralized Management Resource Counts & Migration Comparison Tool.

Gathers fast, accurate object counts for all 6 required BIG-IQ resource types:
  1. Firewall policies
  2. Firewall rule-lists
  3. Firewall rules (total + breakdown of policy rules vs rule-list rules)
  4. Firewall address-lists
  5. Firewall port-lists
  6. Managed devices

Supports:
  - Dual-host side-by-side comparison (default: Old hxbigiq-as-1p vs New bigiq02-d.ashburn)
  - Single-host inventory counting (--host, --old-only, --new-only)
  - Offline count reporting from saved JSON snapshots (--from-snapshot / --from-snapshots)
  - Fast OData $top=1&$select=id counting with bounded concurrency for nested rules
  - Live progress on stderr so stdout remains clean for piping
  - Multiple output formats: table (default), markdown, json, csv
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence

from bigiq_client import (
    BigIQClient,
    BigIQConfig,
    BigIQError,
    BigIQFetcher,
    CollectionCounts,
    DEFAULT_NEW_HOST,
    DEFAULT_OLD_HOST,
    add_connection_args,
    build_config,
    counts_from_snapshot,
    load_dotenv_file,
    load_snapshot,
    load_snapshot_pair,
    utc_now_iso,
)

logger = logging.getLogger("bigiq_counts")

SUPPORTED_FORMATS = ("table", "markdown", "json", "csv")

# Ordered row specification: (key, display_label, attr_name, is_breakdown)
COUNT_ROW_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    ("firewall_policies", "Firewall Policies", "firewall_policies", False),
    ("firewall_rule_lists", "Firewall Rule-Lists", "firewall_rule_lists", False),
    ("firewall_rules_total", "Firewall Rules (Total)", "firewall_rules_total", False),
    (
        "firewall_rules_in_policies",
        "Policy Rules",
        "firewall_rules_in_policies",
        True,
    ),
    (
        "firewall_rules_in_rule_lists",
        "Rule-List Rules",
        "firewall_rules_in_rule_lists",
        True,
    ),
    (
        "firewall_address_lists",
        "Firewall Address-Lists",
        "firewall_address_lists",
        False,
    ),
    ("firewall_port_lists", "Firewall Port-Lists", "firewall_port_lists", False),
    ("managed_devices", "Managed Devices", "managed_devices", False),
)


# ---------------------------------------------------------------------------
# Row Models & Partial-Error Detection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SingleCountRow:
    """Normalized row for a single-host counts report."""

    key: str
    label: str
    is_breakdown: bool
    count: Optional[int]
    status: str  # OK, PARTIAL, ERROR, N/A


@dataclass(frozen=True)
class ComparisonRow:
    """Normalized row for an Old vs New side-by-side counts comparison."""

    key: str
    label: str
    is_breakdown: bool
    old_count: Optional[int]
    new_count: Optional[int]
    delta: Optional[int]
    status: str  # MATCH, DIFF (+), DIFF (-), PARTIAL, ERROR, N/A


def _detect_partial_rule_flags(counts: CollectionCounts) -> tuple[bool, bool, bool]:
    """Inspect counts.errors to determine if policy, rule-list, or total rules are partial."""
    policy_partial = False
    rule_list_partial = False

    for err in counts.errors:
        lower = err.lower()
        if (
            "policy " in lower
            and ("rule count failed" in lower or "missing id" in lower or "rules pull failed" in lower)
        ) or "policy enumeration" in lower or "policy stub" in lower:
            policy_partial = True
        if (
            "rule-list " in lower
            and ("rule count failed" in lower or "missing id" in lower or "rules pull failed" in lower)
        ) or "rule-list enumeration" in lower or "rule-list stub" in lower:
            rule_list_partial = True

    total_partial = (
        policy_partial
        or rule_list_partial
        or (
            counts.firewall_rules_total is not None
            and (
                counts.firewall_rules_in_policies is None
                or counts.firewall_rules_in_rule_lists is None
            )
        )
    )
    return policy_partial, rule_list_partial, total_partial


def _error_mentions_resource(errors: Sequence[str], key: str) -> bool:
    """Return True if any error string relates to the given count row key."""
    tokens_by_key: dict[str, tuple[str, ...]] = {
        "firewall_policies": ("firewall_policies", "policies pull", "policy"),
        "firewall_rule_lists": ("firewall_rule_lists", "rule_lists pull", "rule-list"),
        "firewall_rules_total": ("rule count", "rules pull", "rule-list", "policy "),
        "firewall_rules_in_policies": ("policy ", "policy enumeration", "policy stub"),
        "firewall_rules_in_rule_lists": ("rule-list ", "rule-list enumeration", "rule-list stub"),
        "firewall_address_lists": ("firewall_address_lists", "address_lists"),
        "firewall_port_lists": ("firewall_port_lists", "port_lists"),
        "managed_devices": ("managed_devices",),
    }
    tokens = tokens_by_key.get(key, (key,))
    for err in errors:
        lower = err.lower()
        if any(tok in lower for tok in tokens):
            return True
    return False


def _single_row_status(
    counts: CollectionCounts,
    key: str,
    value: Optional[int],
    partial_flags: tuple[bool, bool, bool],
) -> str:
    policy_partial, rule_list_partial, total_partial = partial_flags
    if value is None:
        if counts.from_snapshot and not _error_mentions_resource(counts.errors, key):
            return "N/A"
        return "ERROR"

    if key == "firewall_rules_in_policies" and policy_partial:
        return "PARTIAL"
    if key == "firewall_rules_in_rule_lists" and rule_list_partial:
        return "PARTIAL"
    if key == "firewall_rules_total" and total_partial:
        return "PARTIAL"
    return "OK"


def build_single_rows(counts: CollectionCounts) -> list[SingleCountRow]:
    """Convert a CollectionCounts object into structured report rows."""
    partial_flags = _detect_partial_rule_flags(counts)
    rows: list[SingleCountRow] = []
    for key, label, attr_name, is_breakdown in COUNT_ROW_SPECS:
        val: Optional[int] = getattr(counts, attr_name)
        status = _single_row_status(counts, key, val, partial_flags)
        rows.append(
            SingleCountRow(
                key=key,
                label=label,
                is_breakdown=is_breakdown,
                count=val,
                status=status,
            )
        )
    return rows


def build_comparison_rows(
    old_counts: CollectionCounts,
    new_counts: CollectionCounts,
) -> list[ComparisonRow]:
    """Build side-by-side Old vs New comparison rows with deltas and status indicators."""
    old_partial = _detect_partial_rule_flags(old_counts)
    new_partial = _detect_partial_rule_flags(new_counts)
    rows: list[ComparisonRow] = []

    for key, label, attr_name, is_breakdown in COUNT_ROW_SPECS:
        old_val: Optional[int] = getattr(old_counts, attr_name)
        new_val: Optional[int] = getattr(new_counts, attr_name)
        old_status = _single_row_status(old_counts, key, old_val, old_partial)
        new_status = _single_row_status(new_counts, key, new_val, new_partial)

        if old_val is None or new_val is None:
            delta: Optional[int] = None
            if old_status == "ERROR" or new_status == "ERROR":
                status = "ERROR"
            else:
                status = "N/A"
        else:
            delta = new_val - old_val
            if old_status == "PARTIAL" or new_status == "PARTIAL":
                status = "PARTIAL"
            elif delta == 0:
                status = "MATCH"
            elif delta > 0:
                status = "DIFF (+)"
            else:
                status = "DIFF (-)"

        rows.append(
            ComparisonRow(
                key=key,
                label=label,
                is_breakdown=is_breakdown,
                old_count=old_val,
                new_count=new_val,
                delta=delta,
                status=status,
            )
        )
    return rows


# ---------------------------------------------------------------------------
# Thread-Safe Live Progress Reporter (stderr only)
# ---------------------------------------------------------------------------


class ProgressReporter:
    """Thread-safe progress printer that writes exclusively to stderr."""

    def __init__(self, target_label: str, *, quiet: bool = False) -> None:
        self.target_label = target_label
        self.quiet = quiet
        self._lock = threading.Lock()
        self._is_tty = bool(sys.stderr is not None and sys.stderr.isatty())
        self._last_write = 0.0
        self._last_line_len = 0
        self._last_non_tty_stage = ""
        self._last_non_tty_pct = -1

    def callback(
        self,
        stage: str,
        completed: int,
        total: Optional[int],
        detail: str,
    ) -> None:
        if self.quiet:
            return

        now = time.monotonic()
        with self._lock:
            is_final = total is not None and completed >= total

            if self._is_tty:
                if not is_final and (now - self._last_write) < 0.08:
                    return
                self._last_write = now
                line = self._format_line(completed, total, detail)
                pad = max(0, self._last_line_len - len(line))
                sys.stderr.write(f"\r{line}{' ' * pad}")
                self._last_line_len = len(line)
                if is_final:
                    sys.stderr.write("\n")
                    self._last_line_len = 0
                sys.stderr.flush()
            else:
                # Non-TTY (piped/CI/tests): emit concise milestone lines without \r noise
                if total and total > 0:
                    pct = int((completed * 100) / total)
                    bucket = (pct // 25) * 25
                    should_emit = (
                        stage != self._last_non_tty_stage
                        or is_final
                        or (bucket > self._last_non_tty_pct and bucket > 0)
                    )
                    if not should_emit:
                        return
                    self._last_non_tty_stage = stage
                    self._last_non_tty_pct = 100 if is_final else bucket
                else:
                    if stage == self._last_non_tty_stage and not is_final:
                        return
                    self._last_non_tty_stage = stage
                    self._last_non_tty_pct = -1

                line = self._format_line(completed, total, detail)
                sys.stderr.write(f"{line}\n")
                sys.stderr.flush()

    def _format_line(
        self,
        completed: int,
        total: Optional[int],
        detail: str,
    ) -> str:
        prefix = f"[{self.target_label}]"
        if total is not None and total > 0:
            pct = min(100, int((completed * 100) / total))
            return f"{prefix} {detail} ({completed}/{total}, {pct}%)"
        return f"{prefix} {detail}"

    def finish(self, message: str) -> None:
        if self.quiet:
            return
        with self._lock:
            if self._is_tty and self._last_line_len > 0:
                sys.stderr.write("\r" + (" " * self._last_line_len) + "\r")
                self._last_line_len = 0
            sys.stderr.write(f"[{self.target_label}] {message}\n")
            sys.stderr.flush()


# ---------------------------------------------------------------------------
# Formatting Helpers
# ---------------------------------------------------------------------------


def _fmt_count(value: Optional[int], status: str = "") -> str:
    if value is None:
        return "ERR" if status == "ERROR" else "N/A"
    return f"{value:,}"


def _fmt_delta(delta: Optional[int]) -> str:
    if delta is None:
        return "N/A"
    if delta == 0:
        return "0"
    if delta > 0:
        return f"+{delta:,}"
    return f"{delta:,}"


def _fmt_version_full(counts: CollectionCounts) -> str:
    info = counts.device_info
    if info and info.version:
        prod = info.product or "BIG-IQ"
        if info.build:
            return f"{prod} {info.version} (build {info.build})"
        return f"{prod} {info.version}"
    return "Unknown"


def _fmt_version_short(counts: CollectionCounts) -> str:
    info = counts.device_info
    if info and info.version:
        return info.version
    return ""


def _fmt_source(counts: CollectionCounts) -> str:
    if counts.from_snapshot:
        return "Snapshot (offline)"
    return "Live REST API (fast count)"


def _row_display_label(row_key: str, label: str, is_breakdown: bool, *, ascii_only: bool) -> str:
    if not is_breakdown:
        return label
    if row_key == "firewall_rules_in_policies":
        branch = "|- " if ascii_only else "├─ "
    else:
        branch = "`- " if ascii_only else "└─ "
    return f"  {branch}{label}"


def _csv_label(row_key: str, label: str, is_breakdown: bool) -> str:
    if not is_breakdown:
        return label
    return f"Firewall Rules ({label})"


def _render_ascii_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    alignments: Sequence[str],
) -> str:
    """Render a clean, dynamically aligned ASCII box table."""
    col_count = len(headers)
    widths = [len(h) for h in headers]
    for row in rows:
        for idx in range(col_count):
            widths[idx] = max(widths[idx], len(row[idx]))

    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def _fmt_row(cells: Sequence[str]) -> str:
        parts: list[str] = []
        for idx, cell in enumerate(cells):
            w = widths[idx]
            align = alignments[idx]
            if align == "right":
                parts.append(f" {cell:>{w}} ")
            elif align == "center":
                parts.append(f" {cell:^{w}} ")
            else:
                parts.append(f" {cell:<{w}} ")
        return "|" + "|".join(parts) + "|"

    lines = [border, _fmt_row(headers), border]
    for row in rows:
        lines.append(_fmt_row(row))
    lines.append(border)
    return "\n".join(lines)


def _render_markdown_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    alignments: Sequence[str],
) -> str:
    """Render a GitHub-Flavored Markdown table with column alignments."""
    sep_cells: list[str] = []
    for align in alignments:
        if align == "right":
            sep_cells.append("---:")
        elif align == "center":
            sep_cells.append(":---:")
        else:
            sep_cells.append(":---")

    def _esc(text: str) -> str:
        return text.replace("|", "\\|")

    lines = [
        "| " + " | ".join(_esc(h) for h in headers) + " |",
        "| " + " | ".join(sep_cells) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_esc(c) for c in row) + " |")
    return "\n".join(lines)


def _build_per_parent_single_rows(
    mapping: dict[str, int],
) -> list[tuple[str, int]]:
    return sorted(mapping.items(), key=lambda kv: (-kv[1], kv[0]))


def _build_per_parent_compare_rows(
    old_map: dict[str, int],
    new_map: dict[str, int],
) -> list[tuple[str, Optional[int], Optional[int], Optional[int], str]]:
    all_keys = sorted(set(old_map.keys()) | set(new_map.keys()))
    entries: list[tuple[str, Optional[int], Optional[int], Optional[int], str]] = []
    for name in all_keys:
        ov = old_map.get(name)
        nv = new_map.get(name)
        if ov is None and nv is not None:
            entries.append((name, None, nv, nv, "ONLY ON NEW"))
        elif nv is None and ov is not None:
            entries.append((name, ov, None, -ov, "ONLY ON OLD"))
        elif ov is not None and nv is not None:
            d = nv - ov
            if d == 0:
                status = "MATCH"
            elif d > 0:
                status = "DIFF (+)"
            else:
                status = "DIFF (-)"
            entries.append((name, ov, nv, d, status))

    # Surface discrepancies first, then alphabetical by path
    entries.sort(key=lambda item: (item[4] == "MATCH", item[0]))
    return entries


# ---------------------------------------------------------------------------
# Report Renderers: Single-Host
# ---------------------------------------------------------------------------


def render_single_report(
    counts: CollectionCounts,
    *,
    fmt: str = "table",
    per_parent: bool = False,
    ascii_only: bool = False,
) -> str:
    """Render a single BIG-IQ counts report in table, markdown, json, or csv format."""
    rows = build_single_rows(counts)

    if fmt == "json":
        payload: dict[str, Any] = {
            "mode": "single",
            "generated_at": utc_now_iso(),
            "elapsed_seconds": round(counts.elapsed_seconds, 3),
            "target": counts.to_dict(),
            "rows": [
                {
                    "resource": r.key,
                    "label": _csv_label(r.key, r.label, r.is_breakdown),
                    "is_breakdown": r.is_breakdown,
                    "count": r.count,
                    "status": r.status,
                }
                for r in rows
            ],
            "has_errors": bool(counts.errors) or any(r.status in {"ERROR", "PARTIAL"} for r in rows),
        }
        return json.dumps(payload, indent=2) + "\n"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["resource_key", "resource", "host", "version", "count", "status"])
        ver = _fmt_version_short(counts)
        for r in rows:
            writer.writerow(
                [
                    r.key,
                    _csv_label(r.key, r.label, r.is_breakdown),
                    counts.host,
                    ver,
                    "" if r.count is None else r.count,
                    r.status,
                ]
            )
        return buf.getvalue()

    if fmt == "markdown":
        return _render_single_markdown(counts, rows, per_parent=per_parent, ascii_only=ascii_only)

    return _render_single_table(counts, rows, per_parent=per_parent, ascii_only=ascii_only)


def _render_single_table(
    counts: CollectionCounts,
    rows: list[SingleCountRow],
    *,
    per_parent: bool,
    ascii_only: bool,
) -> str:
    width = 74
    sep_heavy = "=" * width
    sep_light = "-" * width
    hostname = counts.device_info.hostname if counts.device_info else ""

    lines: list[str] = [
        sep_heavy,
        "  F5 BIG-IQ Resource Counts Report",
        sep_heavy,
        f"  Host       : {counts.host}",
    ]
    if hostname and hostname != counts.host:
        lines.append(f"  Hostname   : {hostname}")
    lines.extend(
        [
            f"  Version    : {_fmt_version_full(counts)}",
            f"  Source     : {_fmt_source(counts)}",
            f"  Collected  : {counts.collected_at or utc_now_iso()}",
            f"  Elapsed    : {counts.elapsed_seconds:.2f}s",
            sep_light,
            "",
        ]
    )

    table_rows = [
        [
            _row_display_label(r.key, r.label, r.is_breakdown, ascii_only=ascii_only),
            _fmt_count(r.count, r.status),
            r.status,
        ]
        for r in rows
    ]
    lines.append(
        _render_ascii_table(
            ["Resource Type", "Count", "Status"],
            table_rows,
            ["left", "right", "left"],
        )
    )

    if per_parent:
        if counts.policy_rule_counts:
            lines.extend(["", "  Rules per Firewall Policy:"])
            pol_rows = [
                [name, f"{cnt:,}"]
                for name, cnt in _build_per_parent_single_rows(counts.policy_rule_counts)
            ]
            lines.append(
                _render_ascii_table(
                    ["Firewall Policy", "Rules"],
                    pol_rows,
                    ["left", "right"],
                )
            )
        if counts.rule_list_rule_counts:
            lines.extend(["", "  Rules per Firewall Rule-List:"])
            rl_rows = [
                [name, f"{cnt:,}"]
                for name, cnt in _build_per_parent_single_rows(counts.rule_list_rule_counts)
            ]
            lines.append(
                _render_ascii_table(
                    ["Firewall Rule-List", "Rules"],
                    rl_rows,
                    ["left", "right"],
                )
            )

    top_level = [r for r in rows if not r.is_breakdown]
    ok_count = sum(1 for r in top_level if r.status == "OK")
    lines.append("")
    lines.append(
        f"  Summary : {ok_count}/{len(top_level)} resource collections OK | "
        f"{len(counts.errors)} warning(s)/error(s) | Elapsed: {counts.elapsed_seconds:.2f}s"
    )

    if counts.errors:
        lines.extend(["", f"  Warnings / Collection Errors ({len(counts.errors)}):"])
        for err in counts.errors:
            lines.append(f"    - {err}")

    return "\n".join(lines) + "\n"


def _render_single_markdown(
    counts: CollectionCounts,
    rows: list[SingleCountRow],
    *,
    per_parent: bool,
    ascii_only: bool,
) -> str:
    hostname = counts.device_info.hostname if counts.device_info else ""
    lines: list[str] = [
        "# F5 BIG-IQ Resource Counts Report",
        "",
        f"- **Host:** `{counts.host}`",
    ]
    if hostname and hostname != counts.host:
        lines.append(f"- **Hostname:** `{hostname}`")
    lines.extend(
        [
            f"- **Version:** {_fmt_version_full(counts)}",
            f"- **Source:** {_fmt_source(counts)}",
            f"- **Collected:** `{counts.collected_at or utc_now_iso()}`",
            f"- **Elapsed:** `{counts.elapsed_seconds:.2f}s`",
            "",
        ]
    )

    md_rows = [
        [
            (
                f"**{r.label}**"
                if r.key == "firewall_rules_total"
                else (
                    f"&nbsp;&nbsp;{_row_display_label(r.key, r.label, True, ascii_only=ascii_only).strip()}"
                    if r.is_breakdown
                    else r.label
                )
            ),
            _fmt_count(r.count, r.status),
            r.status,
        ]
        for r in rows
    ]
    lines.append(
        _render_markdown_table(
            ["Resource Type", "Count", "Status"],
            md_rows,
            ["left", "right", "left"],
        )
    )

    if per_parent:
        if counts.policy_rule_counts:
            lines.extend(["", "## Rules per Firewall Policy", ""])
            pol_rows = [
                [f"`{name}`", f"{cnt:,}"]
                for name, cnt in _build_per_parent_single_rows(counts.policy_rule_counts)
            ]
            lines.append(_render_markdown_table(["Firewall Policy", "Rules"], pol_rows, ["left", "right"]))
        if counts.rule_list_rule_counts:
            lines.extend(["", "## Rules per Firewall Rule-List", ""])
            rl_rows = [
                [f"`{name}`", f"{cnt:,}"]
                for name, cnt in _build_per_parent_single_rows(counts.rule_list_rule_counts)
            ]
            lines.append(
                _render_markdown_table(["Firewall Rule-List", "Rules"], rl_rows, ["left", "right"])
            )

    if counts.errors:
        lines.extend(["", f"## Warnings & Collection Errors ({len(counts.errors)})", ""])
        for err in counts.errors:
            lines.append(f"- {err}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Report Renderers: Dual-Host Comparison (Old vs New)
# ---------------------------------------------------------------------------


def _comparison_summary(
    rows: list[ComparisonRow],
    old_counts: CollectionCounts,
    new_counts: CollectionCounts,
) -> dict[str, Any]:
    top_level = [r for r in rows if not r.is_breakdown]
    matching = sum(1 for r in top_level if r.status == "MATCH")
    differing = sum(1 for r in top_level if r.status.startswith("DIFF"))
    errored = sum(1 for r in top_level if r.status in {"ERROR", "PARTIAL"})
    na_count = sum(1 for r in top_level if r.status == "N/A")
    # Also check breakdown rows for rule-split drift even when total happens to match
    breakdown_diff = any(r.status.startswith("DIFF") for r in rows if r.is_breakdown)
    has_differences = differing > 0 or breakdown_diff
    has_errors = (
        errored > 0
        or bool(old_counts.errors)
        or bool(new_counts.errors)
        or any(r.status in {"ERROR", "PARTIAL"} for r in rows)
    )
    all_match = not has_differences and not has_errors and na_count == 0
    return {
        "all_match": all_match,
        "matching_resources": matching,
        "differing_resources": differing,
        "error_resources": errored,
        "na_resources": na_count,
        "total_resources": len(top_level),
        "old_errors": len(old_counts.errors),
        "new_errors": len(new_counts.errors),
        "has_differences": has_differences,
        "has_errors": has_errors,
    }


def render_comparison_report(
    old_counts: CollectionCounts,
    new_counts: CollectionCounts,
    *,
    fmt: str = "table",
    per_parent: bool = False,
    ascii_only: bool = False,
) -> str:
    """Render an Old vs New BIG-IQ side-by-side counts comparison report."""
    rows = build_comparison_rows(old_counts, new_counts)
    summary = _comparison_summary(rows, old_counts, new_counts)
    total_elapsed = old_counts.elapsed_seconds + new_counts.elapsed_seconds

    if fmt == "json":
        payload: dict[str, Any] = {
            "mode": "compare",
            "generated_at": utc_now_iso(),
            "elapsed_seconds": round(total_elapsed, 3),
            "old": old_counts.to_dict(),
            "new": new_counts.to_dict(),
            "comparison": [
                {
                    "resource": r.key,
                    "label": _csv_label(r.key, r.label, r.is_breakdown),
                    "is_breakdown": r.is_breakdown,
                    "old_count": r.old_count,
                    "new_count": r.new_count,
                    "delta": r.delta,
                    "status": r.status,
                }
                for r in rows
            ],
            "summary": summary,
            "has_differences": summary["has_differences"],
            "has_errors": summary["has_errors"],
        }
        return json.dumps(payload, indent=2) + "\n"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "resource_key",
                "resource",
                "old_host",
                "old_version",
                "old_count",
                "new_host",
                "new_version",
                "new_count",
                "delta",
                "status",
            ]
        )
        old_ver = _fmt_version_short(old_counts)
        new_ver = _fmt_version_short(new_counts)
        for r in rows:
            writer.writerow(
                [
                    r.key,
                    _csv_label(r.key, r.label, r.is_breakdown),
                    old_counts.host,
                    old_ver,
                    "" if r.old_count is None else r.old_count,
                    new_counts.host,
                    new_ver,
                    "" if r.new_count is None else r.new_count,
                    "" if r.delta is None else r.delta,
                    r.status,
                ]
            )
        return buf.getvalue()

    if fmt == "markdown":
        return _render_comparison_markdown(
            old_counts,
            new_counts,
            rows,
            summary,
            per_parent=per_parent,
            ascii_only=ascii_only,
        )

    return _render_comparison_table(
        old_counts,
        new_counts,
        rows,
        summary,
        per_parent=per_parent,
        ascii_only=ascii_only,
    )


def _overall_status_line(summary: dict[str, Any]) -> str:
    if summary["all_match"]:
        return f"ALL MATCH ({summary['matching_resources']}/{summary['total_resources']} resource types identical)"
    parts: list[str] = []
    if summary["has_differences"]:
        if summary["differing_resources"] > 0:
            parts.append(
                f"{summary['differing_resources']} of {summary['total_resources']} resource type(s) differ"
            )
        else:
            parts.append("rule breakdown differs (policy vs rule-list split)")
    if summary["has_errors"]:
        total_errs = summary["old_errors"] + summary["new_errors"]
        parts.append(f"{total_errs} collection error(s)/warning(s)")
    if not parts and summary["na_resources"] > 0:
        parts.append(f"{summary['na_resources']} resource type(s) not present in snapshot")
    prefix = "DIFFERENCES DETECTED" if summary["has_differences"] else "INCOMPLETE / WARNINGS"
    return f"{prefix} ({'; '.join(parts)})"


def _render_comparison_table(
    old_counts: CollectionCounts,
    new_counts: CollectionCounts,
    rows: list[ComparisonRow],
    summary: dict[str, Any],
    *,
    per_parent: bool,
    ascii_only: bool,
) -> str:
    width = 88
    sep_heavy = "=" * width
    sep_light = "-" * width
    old_ver_short = _fmt_version_short(old_counts)
    new_ver_short = _fmt_version_short(new_counts)
    old_col = f"Old ({old_ver_short})" if old_ver_short else "Old BIG-IQ"
    new_col = f"New ({new_ver_short})" if new_ver_short else "New BIG-IQ"
    total_elapsed = old_counts.elapsed_seconds + new_counts.elapsed_seconds

    lines: list[str] = [
        sep_heavy,
        "  F5 BIG-IQ Migration Resource Counts Comparison (Old vs New)",
        sep_heavy,
        f"  Old BIG-IQ : {old_counts.host} | {_fmt_version_full(old_counts)} | {_fmt_source(old_counts)} ({old_counts.elapsed_seconds:.2f}s)",
        f"  New BIG-IQ : {new_counts.host} | {_fmt_version_full(new_counts)} | {_fmt_source(new_counts)} ({new_counts.elapsed_seconds:.2f}s)",
        f"  Generated  : {utc_now_iso()}",
        sep_light,
        "",
    ]

    table_rows = [
        [
            _row_display_label(r.key, r.label, r.is_breakdown, ascii_only=ascii_only),
            _fmt_count(
                r.old_count,
                "ERROR"
                if r.old_count is None
                and (not old_counts.from_snapshot or _error_mentions_resource(old_counts.errors, r.key))
                else "",
            ),
            _fmt_count(
                r.new_count,
                "ERROR"
                if r.new_count is None
                and (not new_counts.from_snapshot or _error_mentions_resource(new_counts.errors, r.key))
                else "",
            ),
            _fmt_delta(r.delta),
            r.status,
        ]
        for r in rows
    ]
    lines.append(
        _render_ascii_table(
            ["Resource Type", old_col, new_col, "Delta", "Status"],
            table_rows,
            ["left", "right", "right", "right", "left"],
        )
    )

    if per_parent:
        pol_entries = _build_per_parent_compare_rows(
            old_counts.policy_rule_counts, new_counts.policy_rule_counts
        )
        if pol_entries:
            lines.extend(["", "  Rules per Firewall Policy (discrepancies listed first):"])
            pol_table = [
                [
                    name,
                    _fmt_count(ov),
                    _fmt_count(nv),
                    _fmt_delta(delta),
                    status,
                ]
                for name, ov, nv, delta, status in pol_entries
            ]
            lines.append(
                _render_ascii_table(
                    ["Firewall Policy", old_col, new_col, "Delta", "Status"],
                    pol_table,
                    ["left", "right", "right", "right", "left"],
                )
            )

        rl_entries = _build_per_parent_compare_rows(
            old_counts.rule_list_rule_counts, new_counts.rule_list_rule_counts
        )
        if rl_entries:
            lines.extend(["", "  Rules per Firewall Rule-List (discrepancies listed first):"])
            rl_table = [
                [
                    name,
                    _fmt_count(ov),
                    _fmt_count(nv),
                    _fmt_delta(delta),
                    status,
                ]
                for name, ov, nv, delta, status in rl_entries
            ]
            lines.append(
                _render_ascii_table(
                    ["Firewall Rule-List", old_col, new_col, "Delta", "Status"],
                    rl_table,
                    ["left", "right", "right", "right", "left"],
                )
            )

    lines.extend(
        [
            "",
            f"  Overall Status : {_overall_status_line(summary)}",
            f"  Total Elapsed  : {total_elapsed:.2f}s "
            f"(Old: {old_counts.elapsed_seconds:.2f}s, New: {new_counts.elapsed_seconds:.2f}s)",
        ]
    )

    all_errors = [f"[Old: {old_counts.host}] {e}" for e in old_counts.errors] + [
        f"[New: {new_counts.host}] {e}" for e in new_counts.errors
    ]
    if all_errors:
        lines.extend(["", f"  Warnings / Collection Errors ({len(all_errors)}):"])
        for err in all_errors:
            lines.append(f"    - {err}")

    return "\n".join(lines) + "\n"


def _render_comparison_markdown(
    old_counts: CollectionCounts,
    new_counts: CollectionCounts,
    rows: list[ComparisonRow],
    summary: dict[str, Any],
    *,
    per_parent: bool,
    ascii_only: bool,
) -> str:
    old_ver_short = _fmt_version_short(old_counts)
    new_ver_short = _fmt_version_short(new_counts)
    old_col = f"Old ({old_ver_short})" if old_ver_short else "Old BIG-IQ"
    new_col = f"New ({new_ver_short})" if new_ver_short else "New BIG-IQ"
    total_elapsed = old_counts.elapsed_seconds + new_counts.elapsed_seconds

    lines: list[str] = [
        "# F5 BIG-IQ Migration Resource Counts Comparison",
        "",
        f"- **Old BIG-IQ:** `{old_counts.host}` — {_fmt_version_full(old_counts)} ({_fmt_source(old_counts)}, `{old_counts.elapsed_seconds:.2f}s`)",
        f"- **New BIG-IQ:** `{new_counts.host}` — {_fmt_version_full(new_counts)} ({_fmt_source(new_counts)}, `{new_counts.elapsed_seconds:.2f}s`)",
        f"- **Generated:** `{utc_now_iso()}`",
        f"- **Overall Status:** {_overall_status_line(summary)}",
        f"- **Total Elapsed:** `{total_elapsed:.2f}s`",
        "",
    ]

    md_rows = [
        [
            (
                f"**{r.label}**"
                if r.key == "firewall_rules_total"
                else (
                    f"&nbsp;&nbsp;{_row_display_label(r.key, r.label, True, ascii_only=ascii_only).strip()}"
                    if r.is_breakdown
                    else r.label
                )
            ),
            _fmt_count(
                r.old_count,
                "ERROR"
                if r.old_count is None
                and (not old_counts.from_snapshot or _error_mentions_resource(old_counts.errors, r.key))
                else "",
            ),
            _fmt_count(
                r.new_count,
                "ERROR"
                if r.new_count is None
                and (not new_counts.from_snapshot or _error_mentions_resource(new_counts.errors, r.key))
                else "",
            ),
            _fmt_delta(r.delta),
            r.status,
        ]
        for r in rows
    ]
    lines.append(
        _render_markdown_table(
            ["Resource Type", old_col, new_col, "Delta", "Status"],
            md_rows,
            ["left", "right", "right", "right", "left"],
        )
    )

    if per_parent:
        pol_entries = _build_per_parent_compare_rows(
            old_counts.policy_rule_counts, new_counts.policy_rule_counts
        )
        if pol_entries:
            lines.extend(["", "## Rules per Firewall Policy", ""])
            pol_md = [
                [f"`{name}`", _fmt_count(ov), _fmt_count(nv), _fmt_delta(delta), status]
                for name, ov, nv, delta, status in pol_entries
            ]
            lines.append(
                _render_markdown_table(
                    ["Firewall Policy", old_col, new_col, "Delta", "Status"],
                    pol_md,
                    ["left", "right", "right", "right", "left"],
                )
            )

        rl_entries = _build_per_parent_compare_rows(
            old_counts.rule_list_rule_counts, new_counts.rule_list_rule_counts
        )
        if rl_entries:
            lines.extend(["", "## Rules per Firewall Rule-List", ""])
            rl_md = [
                [f"`{name}`", _fmt_count(ov), _fmt_count(nv), _fmt_delta(delta), status]
                for name, ov, nv, delta, status in rl_entries
            ]
            lines.append(
                _render_markdown_table(
                    ["Firewall Rule-List", old_col, new_col, "Delta", "Status"],
                    rl_md,
                    ["left", "right", "right", "right", "left"],
                )
            )

    all_errors = [f"**[Old: `{old_counts.host}`]** {e}" for e in old_counts.errors] + [
        f"**[New: `{new_counts.host}`]** {e}" for e in new_counts.errors
    ]
    if all_errors:
        lines.extend(["", f"## Warnings & Collection Errors ({len(all_errors)})", ""])
        for err in all_errors:
            lines.append(f"- {err}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Live Collection & Snapshot Loading
# ---------------------------------------------------------------------------


def collect_live_counts(
    config: BigIQConfig,
    *,
    include_per_parent: bool = True,
    quiet: bool = False,
) -> CollectionCounts:
    """Connect to a single BIG-IQ host and gather fast counts with live stderr progress."""
    reporter = ProgressReporter(
        f"{config.label}: {config.display_host}"
        if config.label and config.label != config.display_host
        else config.display_host,
        quiet=quiet,
    )
    with BigIQClient(config) as client:
        fetcher = BigIQFetcher(
            client,
            workers=config.workers,
            page_size=config.page_size,
            progress_cb=reporter.callback,
        )
        counts = fetcher.fetch_fast_counts(
            include_per_parent=include_per_parent,
            label=config.label,
        )
    reporter.finish(
        f"Completed in {counts.elapsed_seconds:.2f}s ({len(counts.errors)} warning(s)/error(s))"
    )
    return counts


# ---------------------------------------------------------------------------
# CLI Argument Parsing & Main Entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bigiq_counts.py",
        description=(
            "Gather fast resource counts from F5 BIG-IQ Centralized Management REST APIs "
            "(all 6 required resource types: firewall policies, rule-lists, rules with "
            "policy vs rule-list breakdown, address-lists, port-lists, and managed devices)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  # Compare Old (hxbigiq-as-1p) vs New (bigiq02-d.ashburn) side-by-side:\n"
            "  python bigiq_counts.py -u admin\n\n"
            "  # Count a single BIG-IQ host and output Markdown to a file:\n"
            "  python bigiq_counts.py --host hxbigiq-as-1p -u admin --format markdown -o counts.md\n\n"
            "  # Count offline from previously saved snapshots:\n"
            "  python bigiq_counts.py --from-snapshots ./snapshots --per-parent\n"
            "  python bigiq_counts.py --from-snapshot ./snapshots/old_snapshot.json --format json\n"
        ),
    )

    target_group = parser.add_argument_group("Target Selection (Live API)")
    target_group.add_argument(
        "--host",
        default=None,
        help="Query a single BIG-IQ host instead of comparing Old vs New.",
    )
    target_group.add_argument(
        "--old-host",
        default=None,
        help=(
            f"Old BIG-IQ hostname or base URL for comparison "
            f"(default: env BIGIQ_OLD_HOST or '{DEFAULT_OLD_HOST}')."
        ),
    )
    target_group.add_argument(
        "--new-host",
        default=None,
        help=(
            f"New BIG-IQ hostname or base URL for comparison "
            f"(default: env BIGIQ_NEW_HOST or '{DEFAULT_NEW_HOST}')."
        ),
    )
    target_group.add_argument(
        "--old-only",
        action="store_true",
        default=False,
        help="Query only the Old BIG-IQ host (single-host report).",
    )
    target_group.add_argument(
        "--new-only",
        action="store_true",
        default=False,
        help="Query only the New BIG-IQ host (single-host report).",
    )

    snap_group = parser.add_argument_group("Offline Snapshot Mode")
    snap_group.add_argument(
        "--from-snapshots",
        default=None,
        metavar="DIR",
        help=(
            "Load counts offline from a snapshot directory containing old_snapshot.json "
            "and new_snapshot.json (also accepts a single snapshot JSON file)."
        ),
    )
    snap_group.add_argument(
        "--from-snapshot",
        default=None,
        metavar="FILE",
        help="Load single-host counts offline from a saved BigIQSnapshot JSON file.",
    )
    snap_group.add_argument(
        "--old-snapshot",
        default=None,
        metavar="FILE",
        help="Explicit path to Old BIG-IQ snapshot JSON file (use with --new-snapshot).",
    )
    snap_group.add_argument(
        "--new-snapshot",
        default=None,
        metavar="FILE",
        help="Explicit path to New BIG-IQ snapshot JSON file (use with --old-snapshot).",
    )

    add_connection_args(parser)

    out_group = parser.add_argument_group("Output & Reporting")
    out_group.add_argument(
        "-f",
        "--format",
        choices=SUPPORTED_FORMATS,
        default="table",
        help="Report output format (default: table).",
    )
    out_group.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write report to FILE instead of stdout.",
    )
    out_group.add_argument(
        "--per-parent",
        action="store_true",
        default=False,
        help="Include per-policy and per-rule-list rule count breakdown tables.",
    )
    out_group.add_argument(
        "--ascii",
        action="store_true",
        default=False,
        help="Use pure ASCII characters instead of Unicode tree branches.",
    )
    out_group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help="Suppress live progress messages on stderr.",
    )
    out_group.add_argument(
        "--exit-code",
        action="store_true",
        default=False,
        help="In comparison mode, exit with status 2 if any counts differ between Old and New.",
    )
    out_group.add_argument(
        "--fail-on-error",
        action="store_true",
        default=False,
        help="Exit with status 1 if any partial per-collection or per-parent errors occurred.",
    )

    return parser


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    fmt = (
        "%(asctime)s %(levelname)s [%(name)s] %(message)s"
        if verbose
        else "%(levelname)s: %(message)s"
    )
    logging.basicConfig(
        level=level,
        format=fmt,
        stream=sys.stderr,
        force=True,
    )


def _write_output(text: str, output_path: Optional[str], *, quiet: bool) -> None:
    if output_path:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        if not quiet:
            sys.stderr.write(f"Report written to {dest}\n")
    else:
        sys.stdout.write(text)


def _resolve_snapshot_mode(
    args: argparse.Namespace,
) -> Optional[tuple[str, CollectionCounts, Optional[CollectionCounts]]]:
    """Load offline snapshot(s) if any snapshot CLI flag was provided."""
    if args.old_snapshot or args.new_snapshot:
        if args.old_snapshot and args.new_snapshot:
            old_c = counts_from_snapshot(load_snapshot(args.old_snapshot))
            new_c = counts_from_snapshot(load_snapshot(args.new_snapshot))
            return ("compare", old_c, new_c)
        single_path = args.old_snapshot or args.new_snapshot
        return ("single", counts_from_snapshot(load_snapshot(single_path)), None)

    snap_arg = args.from_snapshots or args.from_snapshot
    if not snap_arg:
        return None

    target = Path(snap_arg)
    if target.is_dir():
        old_snap, new_snap = load_snapshot_pair(target)
        return ("compare", counts_from_snapshot(old_snap), counts_from_snapshot(new_snap))
    if target.is_file():
        return ("single", counts_from_snapshot(load_snapshot(target)), None)

    raise FileNotFoundError(f"Snapshot path not found: {target}")


def _validate_target_args(args: argparse.Namespace) -> None:
    if args.old_only and args.new_only:
        raise ValueError("Cannot specify both --old-only and --new-only.")
    if args.host and (args.old_only or args.new_only):
        raise ValueError("Cannot combine --host with --old-only or --new-only.")
    if args.from_snapshots and args.from_snapshot:
        raise ValueError("Specify either --from-snapshots or --from-snapshot, not both.")


def _determine_live_targets(
    args: argparse.Namespace,
) -> tuple[str, list[tuple[str, Optional[str], str, Optional[str], Optional[str]]]]:
    """Determine live target list: (mode, [(host, role, label, username, login_provider)])."""
    if args.host:
        return (
            "single",
            [(args.host, None, args.host, args.username, args.login_provider)],
        )

    old_host = args.old_host or os.environ.get("BIGIQ_OLD_HOST") or DEFAULT_OLD_HOST
    new_host = args.new_host or os.environ.get("BIGIQ_NEW_HOST") or DEFAULT_NEW_HOST

    old_entry = (
        old_host,
        "old",
        "Old BIG-IQ",
        args.old_username or args.username,
        args.old_login_provider or args.login_provider,
    )
    new_entry = (
        new_host,
        "new",
        "New BIG-IQ",
        args.new_username or args.username,
        args.new_login_provider or args.login_provider,
    )

    if args.old_only:
        return ("single", [old_entry])
    if args.new_only:
        return ("single", [new_entry])
    return ("compare", [old_entry, new_entry])


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    try:
        _validate_target_args(args)

        if args.env_file:
            env_path = Path(args.env_file)
            if not env_path.is_file():
                raise FileNotFoundError(f"Environment file not found: {env_path}")
            load_dotenv_file(env_path)
        else:
            load_dotenv_file()

        # 1. Offline Snapshot Mode
        snap_result = _resolve_snapshot_mode(args)
        if snap_result is not None:
            mode, first_counts, second_counts = snap_result
            if mode == "single":
                report = render_single_report(
                    first_counts,
                    fmt=args.format,
                    per_parent=args.per_parent,
                    ascii_only=args.ascii,
                )
                _write_output(report, args.output, quiet=args.quiet)
                if args.fail_on_error and first_counts.errors:
                    return 1
                return 0

            assert second_counts is not None
            report = render_comparison_report(
                first_counts,
                second_counts,
                fmt=args.format,
                per_parent=args.per_parent,
                ascii_only=args.ascii,
            )
            _write_output(report, args.output, quiet=args.quiet)
            rows = build_comparison_rows(first_counts, second_counts)
            summary = _comparison_summary(rows, first_counts, second_counts)
            if args.fail_on_error and summary["has_errors"]:
                return 1
            if args.exit_code and summary["has_differences"]:
                return 2
            return 0

        # 2. Live API Mode
        mode, target_specs = _determine_live_targets(args)

        # Build & validate configs upfront so any interactive getpass prompts run cleanly first
        configs: list[BigIQConfig] = []
        for host, role, label, username, login_provider in target_specs:
            cfg = build_config(
                host=host,
                role=role,
                label=label,
                username=username,
                login_provider=login_provider,
                insecure=args.insecure,
                ca_bundle=args.ca_bundle,
                connect_timeout=args.connect_timeout,
                read_timeout=args.timeout,
                workers=args.workers,
                page_size=args.page_size,
                prompt=not args.no_prompt,
            )
            configs.append(cfg)

        if mode == "single":
            counts = collect_live_counts(
                configs[0],
                include_per_parent=True,
                quiet=args.quiet,
            )
            report = render_single_report(
                counts,
                fmt=args.format,
                per_parent=args.per_parent,
                ascii_only=args.ascii,
            )
            _write_output(report, args.output, quiet=args.quiet)
            if args.fail_on_error and counts.errors:
                return 1
            return 0

        # Dual-host comparison mode: tolerate one host failing fatally while still reporting the other
        old_cfg, new_cfg = configs[0], configs[1]
        old_counts: Optional[CollectionCounts] = None
        new_counts: Optional[CollectionCounts] = None
        fatal_errors: list[str] = []

        for idx, cfg in enumerate((old_cfg, new_cfg)):
            try:
                res = collect_live_counts(cfg, include_per_parent=True, quiet=args.quiet)
            except BigIQError as exc:
                err_msg = f"[{cfg.label}: {cfg.display_host}] {exc}"
                fatal_errors.append(err_msg)
                sys.stderr.write(f"ERROR: {err_msg}\n")
                res = CollectionCounts(
                    host=cfg.display_host,
                    label=cfg.label,
                    collected_at=utc_now_iso(),
                    errors=[str(exc)],
                )
            if idx == 0:
                old_counts = res
            else:
                new_counts = res

        # If both hosts failed fatally before retrieving anything, abort cleanly without empty report
        if len(fatal_errors) == 2:
            return 1

        assert old_counts is not None and new_counts is not None
        report = render_comparison_report(
            old_counts,
            new_counts,
            fmt=args.format,
            per_parent=args.per_parent,
            ascii_only=args.ascii,
        )
        _write_output(report, args.output, quiet=args.quiet)

        if fatal_errors:
            return 1

        rows = build_comparison_rows(old_counts, new_counts)
        summary = _comparison_summary(rows, old_counts, new_counts)
        if args.fail_on_error and summary["has_errors"]:
            return 1
        if args.exit_code and summary["has_differences"]:
            return 2
        return 0

    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted by user.\n")
        return 130
    except (ValueError, FileNotFoundError, BigIQError) as exc:
        if args.verbose:
            logger.exception("Fatal error")
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
