"""High-level concurrent fetchers, fast count collection, and snapshot persistence."""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Union

from bigiq_client.client import BigIQClient, BigIQError
from bigiq_client.models import (
    ALL_RESOURCES,
    BigIQDeviceInfo,
    BigIQSnapshot,
    CollectionCounts,
    ENDPOINT_ADDRESS_LISTS,
    ENDPOINT_MANAGED_DEVICES,
    ENDPOINT_POLICIES,
    ENDPOINT_PORT_LISTS,
    ENDPOINT_RULE_LISTS,
    FirewallAddressList,
    FirewallPolicy,
    FirewallPortList,
    FirewallRule,
    FirewallRuleList,
    ManagedDevice,
    RESOURCE_ADDRESS_LISTS,
    RESOURCE_MANAGED_DEVICES,
    RESOURCE_POLICIES,
    RESOURCE_PORT_LISTS,
    RESOURCE_RULES,
    RESOURCE_RULE_LISTS,
    canonical_full_path,
    extract_rules_link,
    normalize_resource_name,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

# ProgressCallback(stage, completed, total, detail)
ProgressCallback = Callable[[str, int, Optional[int], str], None]

_PARENT_STUB_SELECT = "id,name,partition,fullPath,rulesReference"


class BigIQFetcher:
    """High-level orchestrator for fast counts and full paginated pulls from a BIG-IQ host."""

    def __init__(
        self,
        client: BigIQClient,
        *,
        workers: Optional[int] = None,
        page_size: Optional[int] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> None:
        self.client = client
        self.workers = workers if workers is not None else client.config.workers
        self.page_size = page_size if page_size is not None else client.config.page_size
        self.progress_cb = progress_cb

    def _emit_progress(
        self,
        stage: str,
        completed: int,
        total: Optional[int],
        detail: str,
    ) -> None:
        if self.progress_cb is not None:
            try:
                self.progress_cb(stage, completed, total, detail)
            except Exception:  # pragma: no cover - never let UI callback abort API pull
                logger.debug("Progress callback raised an exception", exc_info=True)

    # -----------------------------------------------------------------------
    # Device Metadata & Individual Resource Fetchers
    # -----------------------------------------------------------------------

    def fetch_device_info(self) -> BigIQDeviceInfo:
        """Fetch BIG-IQ host/version metadata."""
        self._emit_progress("device_info", 0, 1, f"Querying BIG-IQ info on {self.client.config.display_host}")
        info = self.client.get_device_info()
        self._emit_progress("device_info", 1, 1, f"{info.hostname} v{info.version or 'unknown'}")
        return info

    def fetch_policies(self) -> list[FirewallPolicy]:
        """Paginate all firewall policies."""
        items = self.client.get_all_items(
            ENDPOINT_POLICIES,
            page_size=self.page_size,
            progress_cb=lambda done, tot: self._emit_progress(
                RESOURCE_POLICIES, done, tot, "Fetching firewall policies"
            ),
        )
        return [FirewallPolicy.from_api(item) for item in items]

    def fetch_rule_lists(self) -> list[FirewallRuleList]:
        """Paginate all firewall rule-lists."""
        items = self.client.get_all_items(
            ENDPOINT_RULE_LISTS,
            page_size=self.page_size,
            progress_cb=lambda done, tot: self._emit_progress(
                RESOURCE_RULE_LISTS, done, tot, "Fetching firewall rule-lists"
            ),
        )
        return [FirewallRuleList.from_api(item) for item in items]

    def fetch_address_lists(self) -> list[FirewallAddressList]:
        """Paginate all firewall address-lists."""
        items = self.client.get_all_items(
            ENDPOINT_ADDRESS_LISTS,
            page_size=self.page_size,
            progress_cb=lambda done, tot: self._emit_progress(
                RESOURCE_ADDRESS_LISTS, done, tot, "Fetching firewall address-lists"
            ),
        )
        return [FirewallAddressList.from_api(item) for item in items]

    def fetch_port_lists(self) -> list[FirewallPortList]:
        """Paginate all firewall port-lists."""
        items = self.client.get_all_items(
            ENDPOINT_PORT_LISTS,
            page_size=self.page_size,
            progress_cb=lambda done, tot: self._emit_progress(
                RESOURCE_PORT_LISTS, done, tot, "Fetching firewall port-lists"
            ),
        )
        return [FirewallPortList.from_api(item) for item in items]

    def fetch_managed_devices(self) -> list[ManagedDevice]:
        """Paginate all managed BIG-IP devices."""
        items = self.client.get_all_items(
            ENDPOINT_MANAGED_DEVICES,
            page_size=self.page_size,
            progress_cb=lambda done, tot: self._emit_progress(
                RESOURCE_MANAGED_DEVICES, done, tot, "Fetching managed devices"
            ),
        )
        return [ManagedDevice.from_api(item) for item in items]

    def _fetch_parent_stubs(
        self,
        endpoint: str,
        stage: str,
        detail: str,
    ) -> list[dict[str, Any]]:
        """Fetch lightweight parent stubs ($select=id,name,partition,fullPath,rulesReference)."""
        items = self.client.get_all_items(
            endpoint,
            page_size=self.page_size,
            select=_PARENT_STUB_SELECT,
            progress_cb=lambda done, tot: self._emit_progress(stage, done, tot, detail),
        )
        # Fallback if endpoint returned items missing both id and rulesReference
        if items and not any(
            item.get("id") or isinstance(item.get("rulesReference"), dict) for item in items
        ):
            logger.debug(
                "Stub response from %s lacked id/rulesReference; retrying without $select",
                endpoint,
            )
            items = self.client.get_all_items(
                endpoint,
                page_size=self.page_size,
                progress_cb=lambda done, tot: self._emit_progress(stage, done, tot, detail),
            )
        return items

    def fetch_rules_for_parents(
        self,
        policies: list[FirewallPolicy],
        rule_lists: list[FirewallRuleList],
        *,
        errors: Optional[list[str]] = None,
    ) -> list[FirewallRule]:
        """Concurrently fetch nested firewall rules under all policies and rule-lists.

        Preserves exact per-parent evaluation order (1-based `position`) and
        records non-fatal per-parent errors into `errors` without aborting.
        """
        err_list = errors if errors is not None else []
        tasks: list[tuple[str, str, str, str]] = []  # (parent_type, id, full_path, rules_url)

        for pol in policies:
            url = pol.rules_link or extract_rules_link(pol.raw, ENDPOINT_POLICIES)
            if url:
                tasks.append(("policy", pol.id, pol.canonical_key, url))
            else:
                err_list.append(
                    f"policy {pol.canonical_key}: missing id and rulesReference.link"
                )

        for rl in rule_lists:
            url = rl.rules_link or extract_rules_link(rl.raw, ENDPOINT_RULE_LISTS)
            if url:
                tasks.append(("rule-list", rl.id, rl.canonical_key, url))
            else:
                err_list.append(
                    f"rule-list {rl.canonical_key}: missing id and rulesReference.link"
                )

        total_parents = len(tasks)
        self._emit_progress(
            RESOURCE_RULES,
            0,
            total_parents,
            f"Fetching nested rules across {len(policies)} policies and {len(rule_lists)} rule-lists",
        )
        if total_parents == 0:
            return []

        def _pull_one(
            parent_type: str,
            parent_id: str,
            parent_path: str,
            rules_url: str,
        ) -> list[FirewallRule]:
            raw_rules = self.client.get_all_items(rules_url, page_size=self.page_size)
            return [
                FirewallRule.from_api(
                    rule_item,
                    parent_type=parent_type,
                    parent_id=parent_id,
                    parent_full_path=parent_path,
                    position=idx,
                )
                for idx, rule_item in enumerate(raw_rules, start=1)
            ]

        all_rules: list[FirewallRule] = []
        completed = 0
        max_workers = max(1, min(self.workers, total_parents))

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_map = {
                executor.submit(_pull_one, ptype, pid, ppath, url): (ptype, ppath)
                for ptype, pid, ppath, url in tasks
            }
            for future in as_completed(future_map):
                ptype, ppath = future_map[future]
                completed += 1
                try:
                    all_rules.extend(future.result())
                except Exception as exc:
                    msg = f"{ptype} {ppath} rules pull failed: {exc}"
                    logger.warning(msg)
                    err_list.append(msg)
                self._emit_progress(
                    RESOURCE_RULES,
                    completed,
                    total_parents,
                    f"Fetched rules for {completed}/{total_parents} parents",
                )

        # Deterministic ordering while preserving per-parent evaluation order
        all_rules.sort(key=lambda r: (r.parent_type, r.parent_full_path, r.position))
        return all_rules

    # -----------------------------------------------------------------------
    # Fast Counts Collection (for bigiq_counts.py)
    # -----------------------------------------------------------------------

    def fetch_fast_counts(
        self,
        *,
        include_per_parent: bool = True,
        label: str = "",
    ) -> CollectionCounts:
        """Gather fast counts for all 6 required resource types.

        Uses ?$top=1&$select=id reading totalItems for all 5 top-level collections,
        then paginates minimal policy/rule-list stubs and concurrently counts
        nested /rules sub-collections with bounded ThreadPoolExecutor concurrency.
        """
        started = time.monotonic()
        counts = CollectionCounts(
            host=self.client.config.display_host,
            label=label or self.client.config.label,
            collected_at=utc_now_iso(),
        )

        # 1. Authenticate upfront on the main thread so concurrent workers share a warm token
        self.client.login()

        # 2. Fetch device info (non-fatal if endpoint restricted)
        try:
            counts.device_info = self.fetch_device_info()
        except BigIQError as exc:
            msg = f"device-info query failed: {exc}"
            logger.warning(msg)
            counts.errors.append(msg)

        # 3. Fast top-level counts concurrently ($top=1&$select=id -> totalItems)
        top_level_targets: list[tuple[str, str]] = [
            ("firewall_policies", ENDPOINT_POLICIES),
            ("firewall_rule_lists", ENDPOINT_RULE_LISTS),
            ("firewall_address_lists", ENDPOINT_ADDRESS_LISTS),
            ("firewall_port_lists", ENDPOINT_PORT_LISTS),
            ("managed_devices", ENDPOINT_MANAGED_DEVICES),
        ]
        self._emit_progress("top_level_counts", 0, len(top_level_targets), "Counting top-level collections")

        top_workers = max(1, min(self.workers, len(top_level_targets)))
        done_top = 0
        with ThreadPoolExecutor(max_workers=top_workers) as executor:
            future_to_attr = {
                executor.submit(self.client.get_collection_count, ep): attr
                for attr, ep in top_level_targets
            }
            for future in as_completed(future_to_attr):
                attr = future_to_attr[future]
                done_top += 1
                try:
                    setattr(counts, attr, future.result())
                except Exception as exc:
                    msg = f"{attr} count failed: {exc}"
                    logger.warning(msg)
                    counts.errors.append(msg)
                self._emit_progress(
                    "top_level_counts",
                    done_top,
                    len(top_level_targets),
                    f"Counted {done_top}/{len(top_level_targets)} top-level collections",
                )

        # 4. Paginate minimal parent stubs for policies & rule-lists to count nested rules
        policy_stubs: list[dict[str, Any]] = []
        rule_list_stubs: list[dict[str, Any]] = []
        policies_ok = True
        rule_lists_ok = True

        if counts.firewall_policies != 0:
            try:
                policy_stubs = self._fetch_parent_stubs(
                    ENDPOINT_POLICIES,
                    "policy_stubs",
                    "Enumerating policies for nested rule counts",
                )
                if counts.firewall_policies is None:
                    counts.firewall_policies = len(policy_stubs)
            except Exception as exc:
                policies_ok = False
                msg = f"policy enumeration for rule counts failed: {exc}"
                logger.warning(msg)
                counts.errors.append(msg)

        if counts.firewall_rule_lists != 0:
            try:
                rule_list_stubs = self._fetch_parent_stubs(
                    ENDPOINT_RULE_LISTS,
                    "rule_list_stubs",
                    "Enumerating rule-lists for nested rule counts",
                )
                if counts.firewall_rule_lists is None:
                    counts.firewall_rule_lists = len(rule_list_stubs)
            except Exception as exc:
                rule_lists_ok = False
                msg = f"rule-list enumeration for rule counts failed: {exc}"
                logger.warning(msg)
                counts.errors.append(msg)

        # 5. Concurrent nested rule counting ($top=1&$select=id on each parent's /rules)
        parent_tasks: list[tuple[str, str, str]] = []  # (parent_type, full_path, rules_url)
        for item in policy_stubs:
            ppath = canonical_full_path(item)
            url = extract_rules_link(item, ENDPOINT_POLICIES)
            if url:
                parent_tasks.append(("policy", ppath, url))
            else:
                counts.errors.append(f"policy {ppath}: missing id and rulesReference.link")

        for item in rule_list_stubs:
            ppath = canonical_full_path(item)
            url = extract_rules_link(item, ENDPOINT_RULE_LISTS)
            if url:
                parent_tasks.append(("rule-list", ppath, url))
            else:
                counts.errors.append(f"rule-list {ppath}: missing id and rulesReference.link")

        policy_rules_sum = 0
        rule_list_rules_sum = 0
        total_parents = len(parent_tasks)

        self._emit_progress(
            "nested_rule_counts",
            0,
            total_parents,
            f"Counting nested rules across {len(policy_stubs)} policies and {len(rule_list_stubs)} rule-lists",
        )

        if total_parents > 0:
            max_workers = max(1, min(self.workers, total_parents))
            done_parents = 0
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {
                    executor.submit(self.client.get_collection_count, url): (ptype, ppath)
                    for ptype, ppath, url in parent_tasks
                }
                for future in as_completed(future_map):
                    ptype, ppath = future_map[future]
                    done_parents += 1
                    try:
                        n_rules = future.result()
                        if ptype == "policy":
                            policy_rules_sum += n_rules
                            if include_per_parent:
                                counts.policy_rule_counts[ppath] = n_rules
                        else:
                            rule_list_rules_sum += n_rules
                            if include_per_parent:
                                counts.rule_list_rule_counts[ppath] = n_rules
                    except Exception as exc:
                        msg = f"{ptype} {ppath} rule count failed: {exc}"
                        logger.warning(msg)
                        counts.errors.append(msg)
                    self._emit_progress(
                        "nested_rule_counts",
                        done_parents,
                        total_parents,
                        f"Counted rules in {done_parents}/{total_parents} parents",
                    )

        if policies_ok:
            counts.firewall_rules_in_policies = policy_rules_sum
        if rule_lists_ok:
            counts.firewall_rules_in_rule_lists = rule_list_rules_sum
        if policies_ok or rule_lists_ok:
            counts.firewall_rules_total = (
                (counts.firewall_rules_in_policies or 0)
                + (counts.firewall_rules_in_rule_lists or 0)
            )

        counts.elapsed_seconds = time.monotonic() - started
        return counts

    # -----------------------------------------------------------------------
    # Full Snapshot Pull (for bigiq_diff.py and offline workflows)
    # -----------------------------------------------------------------------

    def fetch_snapshot(
        self,
        *,
        resources: Optional[Iterable[str]] = None,
        label: str = "",
    ) -> BigIQSnapshot:
        """Pull all (or selected) resource collections into a serializable BigIQSnapshot."""
        started = time.monotonic()
        if resources is None:
            selected = list(ALL_RESOURCES)
        else:
            seen: set[str] = set()
            selected = []
            for raw_name in resources:
                canon = normalize_resource_name(raw_name)
                if canon not in seen:
                    seen.add(canon)
                    selected.append(canon)
        selected_set = set(selected)

        snapshot = BigIQSnapshot(
            host=self.client.config.display_host,
            label=label or self.client.config.label,
            collected_at=utc_now_iso(),
            resources_included=selected,
        )

        # Authenticate once up front before spawning concurrent rule fetches
        self.client.login()

        try:
            snapshot.device_info = self.fetch_device_info()
        except BigIQError as exc:
            msg = f"device-info query failed: {exc}"
            logger.warning(msg)
            snapshot.errors.append(msg)

        # Fetch top-level collections cleanly
        if RESOURCE_POLICIES in selected_set:
            try:
                snapshot.policies = self.fetch_policies()
            except Exception as exc:
                msg = f"policies pull failed: {exc}"
                logger.warning(msg)
                snapshot.errors.append(msg)

        if RESOURCE_RULE_LISTS in selected_set:
            try:
                snapshot.rule_lists = self.fetch_rule_lists()
            except Exception as exc:
                msg = f"rule_lists pull failed: {exc}"
                logger.warning(msg)
                snapshot.errors.append(msg)

        if RESOURCE_ADDRESS_LISTS in selected_set:
            try:
                snapshot.address_lists = self.fetch_address_lists()
            except Exception as exc:
                msg = f"address_lists pull failed: {exc}"
                logger.warning(msg)
                snapshot.errors.append(msg)

        if RESOURCE_PORT_LISTS in selected_set:
            try:
                snapshot.port_lists = self.fetch_port_lists()
            except Exception as exc:
                msg = f"port_lists pull failed: {exc}"
                logger.warning(msg)
                snapshot.errors.append(msg)

        if RESOURCE_MANAGED_DEVICES in selected_set:
            try:
                snapshot.managed_devices = self.fetch_managed_devices()
            except Exception as exc:
                msg = f"managed_devices pull failed: {exc}"
                logger.warning(msg)
                snapshot.errors.append(msg)

        # Fetch nested rules if requested (enumerating minimal parent stubs if parents weren't requested)
        if RESOURCE_RULES in selected_set:
            parent_policies = snapshot.policies
            parent_rule_lists = snapshot.rule_lists

            if RESOURCE_POLICIES not in selected_set:
                try:
                    stubs = self._fetch_parent_stubs(
                        ENDPOINT_POLICIES,
                        "policy_stubs",
                        "Enumerating policies for nested rules",
                    )
                    parent_policies = [FirewallPolicy.from_api(s) for s in stubs]
                except Exception as exc:
                    msg = f"policy stub enumeration for rules failed: {exc}"
                    logger.warning(msg)
                    snapshot.errors.append(msg)

            if RESOURCE_RULE_LISTS not in selected_set:
                try:
                    stubs = self._fetch_parent_stubs(
                        ENDPOINT_RULE_LISTS,
                        "rule_list_stubs",
                        "Enumerating rule-lists for nested rules",
                    )
                    parent_rule_lists = [FirewallRuleList.from_api(s) for s in stubs]
                except Exception as exc:
                    msg = f"rule-list stub enumeration for rules failed: {exc}"
                    logger.warning(msg)
                    snapshot.errors.append(msg)

            snapshot.rules = self.fetch_rules_for_parents(
                parent_policies,
                parent_rule_lists,
                errors=snapshot.errors,
            )

        snapshot.elapsed_seconds = time.monotonic() - started
        return snapshot


# ---------------------------------------------------------------------------
# Snapshot Persistence Helpers
# ---------------------------------------------------------------------------


def save_snapshot(snapshot: BigIQSnapshot, path: Union[str, Path]) -> Path:
    """Save a single BigIQSnapshot JSON file atomically."""
    return snapshot.save(path)


def load_snapshot(path: Union[str, Path]) -> BigIQSnapshot:
    """Load a single BigIQSnapshot JSON file."""
    return BigIQSnapshot.load(path)


def save_snapshot_pair(
    old_snapshot: BigIQSnapshot,
    new_snapshot: BigIQSnapshot,
    directory: Union[str, Path],
) -> tuple[Path, Path]:
    """Save Old and New snapshots into a directory as old_snapshot.json & new_snapshot.json."""
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    old_path = old_snapshot.save(out_dir / "old_snapshot.json")
    new_path = new_snapshot.save(out_dir / "new_snapshot.json")
    return old_path, new_path


def load_snapshot_pair(
    directory: Union[str, Path],
) -> tuple[BigIQSnapshot, BigIQSnapshot]:
    """Load old_snapshot.json and new_snapshot.json from a snapshot directory."""
    src_dir = Path(directory)
    old_path = src_dir / "old_snapshot.json"
    new_path = src_dir / "new_snapshot.json"
    if not old_path.is_file():
        raise FileNotFoundError(f"Old BIG-IQ snapshot not found: {old_path}")
    if not new_path.is_file():
        raise FileNotFoundError(f"New BIG-IQ snapshot not found: {new_path}")
    return BigIQSnapshot.load(old_path), BigIQSnapshot.load(new_path)


def counts_from_snapshot(snapshot: BigIQSnapshot) -> CollectionCounts:
    """Compute CollectionCounts offline from a loaded BigIQSnapshot."""
    return snapshot.to_counts()
