"""End-to-end CLI and normalization tests for bigiq_diff.py against MockBigIQServer."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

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
        [sys.executable, str(REPO_ROOT / "bigiq_diff.py"), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestDiffCLIHelpAndErrors:
    def test_help_output_is_clean_and_complete(self) -> None:
        proc = _run_cli(["--help"])
        assert proc.returncode == 0
        for expected in (
            "--old-host",
            "--new-host",
            "--save-snapshots",
            "--from-snapshots",
            "--resources",
            "--include-raw-fields",
            "--ignore-fields",
            "--ignore-rule-order",
            "--format",
            "--output",
            "--exit-code",
            "--workers",
            "--page-size",
            "--insecure",
            "--ca-bundle",
        ):
            assert expected in proc.stdout

    def test_clean_errors_for_bad_args_and_auth_failure(self, tmp_path: Path) -> None:
        # Missing snapshot directory
        proc_missing = _run_cli(["--from-snapshots", str(tmp_path / "does_not_exist")])
        assert proc_missing.returncode == 2
        assert "Error:" in proc_missing.stderr
        assert "Traceback" not in proc_missing.stderr

        # Only --old-snapshot without --new-snapshot
        proc_half = _run_cli(["--old-snapshot", str(tmp_path / "a.json")])
        assert proc_half.returncode == 2
        assert "must be specified together" in proc_half.stderr

        # Conflicting --from-snapshots and --save-snapshots
        proc_conflict = _run_cli(
            ["--from-snapshots", str(tmp_path), "--save-snapshots", str(tmp_path)]
        )
        assert proc_conflict.returncode == 2
        assert "only used when pulling live" in proc_conflict.stderr

        # Live auth failure -> clean error, no traceback
        old_ds, new_ds = build_migration_datasets()
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds) as new_srv:
            proc_auth = _run_cli(
                [
                    "--old-host",
                    old_srv.base_url,
                    "--new-host",
                    new_srv.base_url,
                    "-u",
                    "admin",
                    "--no-prompt",
                ],
                env_extra={"BIGIQ_PASSWORD": "wrong-password"},
            )
        assert proc_auth.returncode == 2
        assert "Error:" in proc_auth.stderr
        assert "401" in proc_auth.stderr
        assert "Traceback" not in proc_auth.stderr


class TestDiffCLIEndToEndAndNormalization:
    def test_live_diff_save_snapshots_and_offline_rediff_all_6_resources(self, tmp_path: Path) -> None:
        old_ds, new_ds = build_migration_datasets()
        snap_dir = tmp_path / "snaps"

        # 1. Live pull + --save-snapshots + JSON output + --exit-code (1 = drift)
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds) as new_srv:
            proc_live = _run_cli(
                [
                    "--old-host",
                    old_srv.base_url,
                    "--new-host",
                    new_srv.base_url,
                    "-u",
                    "admin",
                    "--no-prompt",
                    "--save-snapshots",
                    str(snap_dir),
                    "--format",
                    "json",
                    "--exit-code",
                ],
                env_extra={"BIGIQ_PASSWORD": "secret123"},
            )

        assert proc_live.returncode == 1, proc_live.stderr
        assert (snap_dir / "old_snapshot.json").is_file()
        assert (snap_dir / "new_snapshot.json").is_file()
        # Progress went exclusively to stderr; stdout is clean valid JSON
        assert "Pulling resources from Old BIG-IQ" in proc_live.stderr
        assert "Saved snapshots to:" in proc_live.stderr

        live_data = json.loads(proc_live.stdout)
        assert live_data["metadata"]["mode"] == "live"
        assert live_data["metadata"]["old"]["version"] == "8.3.0"
        assert live_data["metadata"]["new"]["version"] == "8.4.2.3"
        assert live_data["summary"]["has_differences"] is True

        by_res = live_data["summary"]["by_resource"]

        # Policies: 1 missing on New, 1 missing on Old, 1 modified, 1 identical (UUID/8.4 noise stripped!)
        assert by_res["policies"]["old"] == 3
        assert by_res["policies"]["new"] == 3
        assert by_res["policies"]["missing_on_new"] == 1
        assert by_res["policies"]["missing_on_old"] == 1
        assert by_res["policies"]["modified"] == 1
        assert by_res["policies"]["identical"] == 1

        # Rule-Lists: 1 missing on New, 1 missing on Old, 0 modified, 1 identical
        assert by_res["rule_lists"]["missing_on_new"] == 1
        assert by_res["rule_lists"]["missing_on_old"] == 1
        assert by_res["rule_lists"]["modified"] == 0
        assert by_res["rule_lists"]["identical"] == 1

        # Rules: 9 old (6 policy + 3 rule-list), 10 new (6 policy + 4 rule-list)
        # Missing on New: 2, Missing on Old: 3, Modified: 3 (1 attr + 2 order swaps), Identical: 4
        assert by_res["rules"]["old"] == 9
        assert by_res["rules"]["new"] == 10
        assert by_res["rules"]["missing_on_new"] == 2
        assert by_res["rules"]["missing_on_old"] == 3
        assert by_res["rules"]["modified"] == 3
        assert by_res["rules"]["identical"] == 4
        assert live_data["summary"]["rules_breakdown"] == {
            "old_policy_rules": 6,
            "old_rule_list_rules": 3,
            "new_policy_rules": 6,
            "new_rule_list_rules": 4,
        }

        rules_detail = live_data["resources"]["rules"]
        # Verify parent rule order drift detected on /Common/internal_east_west
        assert len(rules_detail["parent_order_changes"]) == 1
        poc = rules_detail["parent_order_changes"][0]
        assert poc["parent_full_path"] == "/Common/internal_east_west"
        assert poc["old_order"] == ["rule_alpha", "rule_beta"]
        assert poc["new_order"] == ["rule_beta", "rule_alpha"]

        # Verify modified rule badges & exact diffs
        mod_rules = {m["key"]: m for m in rules_detail["modified"]}
        assert mod_rules["policy:/Common/corp_perimeter_policy::block_ssh_external"]["attributes_changed"] is True
        assert mod_rules["policy:/Common/corp_perimeter_policy::block_ssh_external"]["order_changed"] is False
        assert mod_rules["policy:/Common/internal_east_west::rule_alpha"]["order_changed"] is True
        assert mod_rules["policy:/Common/internal_east_west::rule_alpha"]["old_position"] == 1
        assert mod_rules["policy:/Common/internal_east_west::rule_alpha"]["new_position"] == 2
        assert mod_rules["policy:/Common/internal_east_west::rule_beta"]["order_changed"] is True
        assert mod_rules["policy:/Common/internal_east_west::rule_beta"]["old_position"] == 2
        assert mod_rules["policy:/Common/internal_east_west::rule_beta"]["new_position"] == 1

        # Address-Lists: 1 identical (reordered + object-wrapped + 8.4 empty fields!), 1 modified, 1 missing New, 1 missing Old
        assert by_res["address_lists"]["missing_on_new"] == 1
        assert by_res["address_lists"]["missing_on_old"] == 1
        assert by_res["address_lists"]["modified"] == 1
        assert by_res["address_lists"]["identical"] == 1

        # Port-Lists: 1 identical (reordered + int/object ports!), 1 modified, 1 missing New, 0 missing Old
        assert by_res["port_lists"]["missing_on_new"] == 1
        assert by_res["port_lists"]["missing_on_old"] == 0
        assert by_res["port_lists"]["modified"] == 1
        assert by_res["port_lists"]["identical"] == 1

        # Managed Devices: matched by hostname ignoring machineId/uuid/trustDomainGuid/configSyncState!
        assert by_res["managed_devices"]["missing_on_new"] == 1
        assert by_res["managed_devices"]["missing_on_old"] == 1
        assert by_res["managed_devices"]["modified"] == 1
        assert by_res["managed_devices"]["identical"] == 1

        # 2. Offline --from-snapshots produces identical diff results (zero live servers!)
        proc_offline = _run_cli(["--from-snapshots", str(snap_dir), "--format", "json"])
        assert proc_offline.returncode == 0, proc_offline.stderr
        offline_data = json.loads(proc_offline.stdout)
        assert offline_data["metadata"]["mode"] == "snapshot"
        assert offline_data["summary"] == live_data["summary"]
        assert offline_data["resources"] == live_data["resources"]

        # 3. Text report + Markdown report + --output + --summary-only + --max-diffs
        proc_txt = _run_cli(["--from-snapshots", str(snap_dir), "--format", "text"])
        assert proc_txt.returncode == 0
        assert "BIG-IQ CONFIGURATION MIGRATION DIFF REPORT" in proc_txt.stdout
        assert "EXECUTIVE SUMMARY" in proc_txt.stdout
        assert "Rule Ordering Changes" in proc_txt.stdout
        assert "[ORDER]" in proc_txt.stdout
        assert "[ATTRS]" in proc_txt.stdout
        assert "Missing on New" in proc_txt.stdout
        assert "Missing on Old" in proc_txt.stdout
        assert "Modified" in proc_txt.stdout

        md_out = tmp_path / "diff_report.md"
        proc_md = _run_cli(
            [
                "--from-snapshots",
                str(snap_dir),
                "--format",
                "markdown",
                "-o",
                str(md_out),
                "--max-diffs",
                "1",
            ]
        )
        assert proc_md.returncode == 0
        assert proc_md.stdout == ""
        md_text = md_out.read_text(encoding="utf-8")
        assert "# BIG-IQ Configuration Migration Diff Report" in md_text
        assert "## Executive Summary" in md_text
        assert "### Rule Ordering Changes" in md_text
        assert "... and" in md_text  # max-diffs truncation works

        proc_sum = _run_cli(["--from-snapshots", str(snap_dir), "--summary-only"])
        assert proc_sum.returncode == 0
        assert "EXECUTIVE SUMMARY" in proc_sum.stdout
        assert "Missing on New (" not in proc_sum.stdout

        # 4. Normalization flags: --ignore-rule-order, --ignore-fields, --include-raw-fields, --resources
        proc_no_order = _run_cli(
            [
                "--from-snapshots",
                str(snap_dir),
                "--resources",
                "policies,rules",
                "--ignore-rule-order",
                "--ignore-fields",
                "description",
                "--format",
                "json",
            ]
        )
        assert proc_no_order.returncode == 0
        no_order_data = json.loads(proc_no_order.stdout)
        assert list(no_order_data["resources"].keys()) == ["policies", "rules"]
        # Ignoring description makes /Common/internal_east_west policy identical
        assert no_order_data["summary"]["by_resource"]["policies"]["modified"] == 0
        assert no_order_data["summary"]["by_resource"]["policies"]["identical"] == 2
        # Ignoring rule order reduces modified rules from 3 -> 1 (only block_ssh_external attr diff remains)
        assert no_order_data["summary"]["by_resource"]["rules"]["modified"] == 1
        assert no_order_data["summary"]["by_resource"]["rules"]["identical"] == 6
        assert no_order_data["resources"]["rules"]["parent_order_changes"] == []

        # --include-raw-fields exposes UUID/generation/lastUpdateMicros diffs on previously identical objects
        proc_raw = _run_cli(
            [
                "--from-snapshots",
                str(snap_dir),
                "--resources",
                "policies",
                "--include-raw-fields",
                "--format",
                "json",
            ]
        )
        assert proc_raw.returncode == 0
        raw_data = json.loads(proc_raw.stdout)
        assert raw_data["summary"]["by_resource"]["policies"]["identical"] == 0
        assert raw_data["summary"]["by_resource"]["policies"]["modified"] == 2

        # 5. Identical snapshots -> --exit-code returns 0
        proc_identical = _run_cli(
            [
                "--old-snapshot",
                str(snap_dir / "old_snapshot.json"),
                "--new-snapshot",
                str(snap_dir / "old_snapshot.json"),
                "--exit-code",
            ]
        )
        assert proc_identical.returncode == 0
        assert "IDENTICAL" in proc_identical.stdout
