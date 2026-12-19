"""End-to-end CLI tests for bigiq_counts.py against local MockBigIQServer."""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import bigiq_counts
from bigiq_client import BigIQClient, BigIQConfig, BigIQFetcher, save_snapshot_pair
from tests.mock_bigiq import MockBigIQServer, build_migration_datasets

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for key in list(env.keys()):
        if key.startswith("BIGIQ_"):
            env.pop(key, None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "bigiq_counts.py"), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestCountsCLIHelpAndErrors:
    def test_help_output_is_clean_and_complete(self) -> None:
        proc = _run_cli(["--help"])
        assert proc.returncode == 0
        for expected in (
            "--host",
            "--old-host",
            "--new-host",
            "--format",
            "--output",
            "--from-snapshots",
            "--per-parent",
            "--workers",
            "--insecure",
            "--ca-bundle",
            "--login-provider",
        ):
            assert expected in proc.stdout

    def test_clean_error_on_auth_failure_without_traceback(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(old_ds) as srv:
            proc = _run_cli(
                ["--host", srv.base_url, "-u", "admin", "--no-prompt", "-k"],
                env_extra={"BIGIQ_PASSWORD": "wrong-password"},
            )
        assert proc.returncode == 1
        assert "ERROR:" in proc.stderr
        assert "Traceback" not in proc.stderr
        assert "401" in proc.stderr

    def test_clean_error_on_unreachable_host_without_traceback(self) -> None:
        proc = _run_cli(
            [
                "--host",
                "http://127.0.0.1:1",
                "-u",
                "admin",
                "--no-prompt",
                "--connect-timeout",
                "1",
                "--timeout",
                "1",
            ],
            env_extra={"BIGIQ_PASSWORD": "secret123"},
        )
        assert proc.returncode == 1
        assert "ERROR:" in proc.stderr
        assert "Traceback" not in proc.stderr

    def test_conflicting_flags_rejected_cleanly(self) -> None:
        proc = _run_cli(["--old-only", "--new-only", "--no-prompt"])
        assert proc.returncode == 1
        assert "ERROR:" in proc.stderr
        assert "Cannot specify both" in proc.stderr


class TestCountsCLILiveEndToEnd:
    def test_single_host_all_formats_and_fast_count_queries(self, tmp_path: Path) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(old_ds) as srv:
            env = {"BIGIQ_PASSWORD": "secret123"}

            # 1. Table format + per-parent
            proc_tbl = _run_cli(
                ["--host", srv.base_url, "-u", "admin", "--no-prompt", "--per-parent"],
                env_extra=env,
            )
            assert proc_tbl.returncode == 0, proc_tbl.stderr
            assert "F5 BIG-IQ Resource Counts Report" in proc_tbl.stdout
            assert "8.3.0" in proc_tbl.stdout
            assert "Firewall Policies" in proc_tbl.stdout
            assert "Firewall Rule-Lists" in proc_tbl.stdout
            assert "Firewall Rules (Total)" in proc_tbl.stdout
            assert "Policy Rules" in proc_tbl.stdout
            assert "Rule-List Rules" in proc_tbl.stdout
            assert "Firewall Address-Lists" in proc_tbl.stdout
            assert "Firewall Port-Lists" in proc_tbl.stdout
            assert "Managed Devices" in proc_tbl.stdout
            assert "/Common/corp_perimeter_policy" in proc_tbl.stdout
            # Live progress written to stderr, not stdout
            assert "Completed in" in proc_tbl.stderr

            # Verify fast count used $top=1 on top-level address-lists
            al_reqs = [
                r for r in srv.requests if r.path == "/mgmt/cm/firewall/working-config/address-lists"
            ]
            assert len(al_reqs) == 1
            assert al_reqs[0].query.get("$top") == ["1"]

            # 2. JSON format (stdout must be strictly valid JSON, zero progress bleed)
            proc_json = _run_cli(
                ["--host", srv.base_url, "-u", "admin", "--no-prompt", "-f", "json"],
                env_extra=env,
            )
            assert proc_json.returncode == 0, proc_json.stderr
            data = json.loads(proc_json.stdout)
            assert data["mode"] == "single"
            assert data["has_errors"] is False
            counts = data["target"]["counts"]
            assert counts["firewall_policies"] == 3
            assert counts["firewall_rule_lists"] == 2
            assert counts["firewall_rules_in_policies"] == 6
            assert counts["firewall_rules_in_rule_lists"] == 3
            assert counts["firewall_rules_total"] == 9
            assert counts["firewall_address_lists"] == 3
            assert counts["firewall_port_lists"] == 3
            assert counts["managed_devices"] == 3

            # 3. Markdown written to file via --output
            md_file = tmp_path / "single_counts.md"
            proc_md = _run_cli(
                [
                    "--host",
                    srv.base_url,
                    "-u",
                    "admin",
                    "--no-prompt",
                    "-f",
                    "markdown",
                    "--per-parent",
                    "-o",
                    str(md_file),
                ],
                env_extra=env,
            )
            assert proc_md.returncode == 0, proc_md.stderr
            assert proc_md.stdout == ""
            md_text = md_file.read_text(encoding="utf-8")
            assert "# F5 BIG-IQ Resource Counts Report" in md_text
            assert "| Resource Type | Count | Status |" in md_text
            assert "## Rules per Firewall Policy" in md_text

            # 4. CSV format (strictly parseable)
            proc_csv = _run_cli(
                ["--host", srv.base_url, "-u", "admin", "--no-prompt", "-f", "csv", "-q"],
                env_extra=env,
            )
            assert proc_csv.returncode == 0
            assert proc_csv.stderr == ""
            rows = list(csv.DictReader(io.StringIO(proc_csv.stdout)))
            assert len(rows) == 8
            by_key = {r["resource_key"]: r for r in rows}
            assert by_key["firewall_rules_total"]["count"] == "9"
            assert by_key["firewall_rules_in_policies"]["count"] == "6"
            assert by_key["firewall_rules_in_rule_lists"]["count"] == "3"

    def test_dual_host_old_vs_new_all_formats_and_exit_code(self) -> None:
        old_ds, new_ds = build_migration_datasets()
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds) as new_srv:
            env = {"BIGIQ_PASSWORD": "secret123"}
            base_args = [
                "--old-host",
                old_srv.base_url,
                "--new-host",
                new_srv.base_url,
                "-u",
                "admin",
                "--no-prompt",
            ]

            # Table + --per-parent + --exit-code (drift exists: rules 9->10, port-lists 3->2)
            proc_tbl = _run_cli([*base_args, "--per-parent", "--exit-code"], env_extra=env)
            assert proc_tbl.returncode == 2
            assert "Old (8.3.0)" in proc_tbl.stdout
            assert "New (8.4.2.3)" in proc_tbl.stdout
            assert "DIFF (+)" in proc_tbl.stdout
            assert "DIFF (-)" in proc_tbl.stdout
            assert "MATCH" in proc_tbl.stdout
            assert "DIFFERENCES DETECTED" in proc_tbl.stdout

            # JSON format
            proc_json = _run_cli([*base_args, "-f", "json"], env_extra=env)
            assert proc_json.returncode == 0
            payload = json.loads(proc_json.stdout)
            assert payload["mode"] == "compare"
            assert payload["has_differences"] is True
            assert payload["has_errors"] is False
            comp = {r["resource"]: r for r in payload["comparison"]}
            assert comp["firewall_policies"]["delta"] == 0
            assert comp["firewall_policies"]["status"] == "MATCH"
            assert comp["firewall_rules_total"]["old_count"] == 9
            assert comp["firewall_rules_total"]["new_count"] == 10
            assert comp["firewall_rules_total"]["delta"] == 1
            assert comp["firewall_rules_in_policies"]["delta"] == 0
            assert comp["firewall_rules_in_rule_lists"]["old_count"] == 3
            assert comp["firewall_rules_in_rule_lists"]["new_count"] == 4
            assert comp["firewall_port_lists"]["old_count"] == 3
            assert comp["firewall_port_lists"]["new_count"] == 2
            assert comp["firewall_port_lists"]["delta"] == -1

            # Markdown format
            proc_md = _run_cli([*base_args, "-f", "markdown", "--per-parent", "--ascii"], env_extra=env)
            assert proc_md.returncode == 0
            assert "# F5 BIG-IQ Migration Resource Counts Comparison" in proc_md.stdout
            assert "|-" in proc_md.stdout or "`-" in proc_md.stdout

            # CSV format
            proc_csv = _run_cli([*base_args, "-f", "csv", "-q"], env_extra=env)
            assert proc_csv.returncode == 0
            csv_rows = list(csv.DictReader(io.StringIO(proc_csv.stdout)))
            assert len(csv_rows) == 8
            by_key = {r["resource_key"]: r for r in csv_rows}
            assert by_key["firewall_port_lists"]["delta"] == "-1"
            assert by_key["firewall_rules_total"]["delta"] == "1"

        # Identical hosts -> --exit-code returns 0
        with MockBigIQServer(old_ds) as srv1, MockBigIQServer(old_ds) as srv2:
            proc_same = _run_cli(
                [
                    "--old-host",
                    srv1.base_url,
                    "--new-host",
                    srv2.base_url,
                    "-u",
                    "admin",
                    "--no-prompt",
                    "--exit-code",
                ],
                env_extra={"BIGIQ_PASSWORD": "secret123"},
            )
            assert proc_same.returncode == 0
            assert "ALL MATCH" in proc_same.stdout

    def test_partial_error_resilience_and_single_host_failure_in_compare_mode(self) -> None:
        old_ds, new_ds = build_migration_datasets()

        # 1. Partial nested rule failure on Old BIG-IQ
        with MockBigIQServer(
            old_ds,
            permanent_errors={"/policies/old-pol-internal-2222/rules": (500, "backend error")},
        ) as old_srv, MockBigIQServer(new_ds) as new_srv:
            env = {"BIGIQ_PASSWORD": "secret123"}
            args = [
                "--old-host",
                old_srv.base_url,
                "--new-host",
                new_srv.base_url,
                "-u",
                "admin",
                "--no-prompt",
                "-f",
                "json",
            ]
            proc = _run_cli(args, env_extra=env)
            assert proc.returncode == 0
            data = json.loads(proc.stdout)
            assert data["has_errors"] is True
            comp = {r["resource"]: r for r in data["comparison"]}
            assert comp["firewall_rules_in_policies"]["status"] == "PARTIAL"
            assert comp["firewall_rules_total"]["status"] == "PARTIAL"
            assert comp["firewall_policies"]["status"] == "MATCH"

            # --fail-on-error returns exit 1
            proc_fail = _run_cli([*args, "--fail-on-error"], env_extra=env)
            assert proc_fail.returncode == 1

        # 2. One host fails authentication completely in dual-host mode: Old still reported, exit 1
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds, password="different-pw") as new_srv:
            proc_one_bad = _run_cli(
                [
                    "--old-host",
                    old_srv.base_url,
                    "--new-host",
                    new_srv.base_url,
                    "-u",
                    "admin",
                    "--no-prompt",
                ],
                env_extra={"BIGIQ_PASSWORD": "secret123"},
            )
            assert proc_one_bad.returncode == 1
            assert "ERR" in proc_one_bad.stdout
            assert "Firewall Policies" in proc_one_bad.stdout
            assert "ERROR:" in proc_one_bad.stderr

    def test_offline_snapshot_modes(self, tmp_path: Path) -> None:
        old_ds, new_ds = build_migration_datasets()
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds) as new_srv:
            with BigIQClient(
                BigIQConfig(host=old_srv.base_url, username="admin", password="secret123", verify_ssl=False)
            ) as oc:
                old_snap = BigIQFetcher(oc).fetch_snapshot(label="Old BIG-IQ")
            with BigIQClient(
                BigIQConfig(host=new_srv.base_url, username="admin", password="secret123", verify_ssl=False)
            ) as nc:
                new_snap = BigIQFetcher(nc).fetch_snapshot(label="New BIG-IQ")

        save_snapshot_pair(old_snap, new_snap, tmp_path)

        # Dual-host from snapshot directory (no live server running!)
        proc_dir = _run_cli(["--from-snapshots", str(tmp_path), "-f", "json"])
        assert proc_dir.returncode == 0
        payload = json.loads(proc_dir.stdout)
        assert payload["old"]["from_snapshot"] is True
        assert payload["new"]["from_snapshot"] is True
        assert payload["old"]["counts"]["firewall_rules_total"] == 9
        assert payload["new"]["counts"]["firewall_rules_total"] == 10

        # Single-host from snapshot file
        proc_single = _run_cli(["--from-snapshot", str(tmp_path / "old_snapshot.json"), "-f", "table"])
        assert proc_single.returncode == 0
        assert "Snapshot (offline)" in proc_single.stdout
        assert "8.3.0" in proc_single.stdout
