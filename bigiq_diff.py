#!/usr/bin/env python3
"""Compare F5 BIG-IQ configurations across Old (v8.3.0) and New (v8.4.2.3) instances.

Pulls all 6 required BIG-IQ resource types via bigiq_client/ (or loads saved JSON
snapshots offline), applies smart cross-version/cross-instance normalization to
eliminate UUID and timestamp noise, and produces a clear migration diff report
highlighting:
  - Objects missing on New BIG-IQ (present on Old, missing on New)
  - Objects missing on Old BIG-IQ (present on New, missing on Old)
  - Objects present on both that differ (field-level and rule-order diffs)

Covered resource types:
  1. Firewall policies
  2. Firewall rule-lists
  3. Firewall rules (matched by parent policy/rule-list + rule name, tracking order & attributes)
  4. Firewall address-lists
  5. Firewall port-lists
  6. Managed devices (matched by hostname / managementAddress / address, ignoring UUID/machineId)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence
from urllib.parse import urlparse

from bigiq_client import (
    ALL_RESOURCES,
    BigIQClient,
    BigIQError,
    BigIQFetcher,
    BigIQSnapshot,
    DEFAULT_NEW_HOST,
    DEFAULT_OLD_HOST,
    FirewallRule,
    RESOURCE_ADDRESS_LISTS,
    RESOURCE_DISPLAY_NAMES,
    RESOURCE_MANAGED_DEVICES,
    RESOURCE_POLICIES,
    RESOURCE_PORT_LISTS,
    RESOURCE_RULES,
    RESOURCE_RULE_LISTS,
    add_connection_args,
    build_config,
    deduplicate_device_keys,
    load_dotenv_file,
    load_snapshot,
    load_snapshot_pair,
    normalize_resource_name,
    save_snapshot_pair,
    utc_now_iso,
)

logger = logging.getLogger("bigiq_diff")

# ---------------------------------------------------------------------------
# Normalization Constants (BIG-IQ 8.3.0 vs 8.4.2.3)
# ---------------------------------------------------------------------------

DEFAULT_IGNORED_FIELDS: frozenset[str] = frozenset(
    {
        # Instance-local UUIDs & links
        "id",
        "uuid",
        "selfLink",
        "machineId",
        "trustDomainGuid",
        "ownerMachineId",
        "groupName",
        # Versioning & timestamps
        "generation",
        "lastUpdateMicros",
        "lastUpdateTime",
        "lastModifiedTime",
        "createdTime",
        "startTime",
        "expirationMicros",
        # REST framework metadata
        "kind",
        "isSubcollection",
        "restFrameworkVersion",
        # Subcollection pointers (rules are diffed in the Firewall Rules section)
        "rulesReference",
        # Volatile managed-device runtime telemetry
        "configSyncState",
        "errors",
        "isClustered",
        "slots",
    }
)

# Fields representing unordered sets in BIG-IQ firewall configurations
ORDER_INSENSITIVE_LIST_FIELDS: frozenset[str] = frozenset(
    {
        "addresses",
        "addressRanges",
        "addressListReferences",
        "fqdns",
        "geo",
        "ports",
        "portRanges",
        "portListReferences",
        "vlans",
        "vlanReferences",
        "icmp",
    }
)

# Keys permitted inside a BIG-IQ reference object alongside "link"
_REFERENCE_WRAPPER_KEYS: frozenset[str] = frozenset(
    {
        "link",
        "isSubcollection",
        "name",
        "fullPath",
        "partition",
        "subPath",
        "kind",
        "id",
        "uuid",
        "generation",
        "lastUpdateMicros",
        "selfLink",
    }
)

_UUID_RE = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32})$"
)

_VOLATILE_PROPERTY_RE = re.compile(
    r"(?:^cm:.*(?:Time|Micros|Timestamp|Date|Updated)|(?:Time|Micros|Timestamp)$)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Diff Data Models
# ---------------------------------------------------------------------------


@dataclass
class NormalizationOptions:
    """Controls how BIG-IQ objects are normalized prior to diff comparison."""

    include_raw_fields: bool = False
    ignore_fields: frozenset[str] = frozenset()
    ignore_rule_order: bool = False

    @property
    def effective_ignored_fields(self) -> frozenset[str]:
        if self.include_raw_fields:
            return self.ignore_fields
        return DEFAULT_IGNORED_FIELDS | self.ignore_fields


@dataclass
class FieldDiff:
    """A single field-level difference between an Old and New object."""

    field: str
    change_type: str  # "changed", "added", "removed"
    old_value: Any = None
    new_value: Any = None
    added_items: Optional[list[Any]] = None
    removed_items: Optional[list[Any]] = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "field": self.field,
            "change_type": self.change_type,
            "old": self.old_value,
            "new": self.new_value,
        }
        if self.added_items is not None:
            payload["added_items"] = self.added_items
        if self.removed_items is not None:
            payload["removed_items"] = self.removed_items
        return payload


@dataclass
class MissingItem:
    """An object present on one BIG-IQ instance and absent on the other."""

    key: str
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "summary": self.summary,
            "details": self.details,
        }


@dataclass
class ModifiedItem:
    """An object present on both Old and New BIG-IQ instances with differences."""

    key: str
    field_diffs: list[FieldDiff] = field(default_factory=list)
    # Optional firewall rule context
    parent_type: str = ""
    parent_full_path: str = ""
    rule_name: str = ""
    order_changed: bool = False
    old_position: Optional[int] = None
    new_position: Optional[int] = None
    attributes_changed: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "key": self.key,
            "field_diffs": [fd.to_dict() for fd in self.field_diffs],
        }
        if self.parent_type:
            payload["parent_type"] = self.parent_type
            payload["parent_full_path"] = self.parent_full_path
            payload["rule_name"] = self.rule_name
            payload["order_changed"] = self.order_changed
            payload["old_position"] = self.old_position
            payload["new_position"] = self.new_position
            payload["attributes_changed"] = self.attributes_changed
        return payload


@dataclass
class ParentOrderChange:
    """Summary of rule evaluation order drift within a shared policy or rule-list."""

    parent_type: str
    parent_full_path: str
    old_order: list[str]
    new_order: list[str]

    @property
    def parent_key(self) -> str:
        return f"{self.parent_type}:{self.parent_full_path}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_type": self.parent_type,
            "parent_full_path": self.parent_full_path,
            "old_order": self.old_order,
            "new_order": self.new_order,
        }


@dataclass
class ResourceDiff:
    """Complete diff results for one of the 6 BIG-IQ resource types."""

    resource: str
    display_name: str
    old_count: int = 0
    new_count: int = 0
    missing_on_new: list[MissingItem] = field(default_factory=list)
    missing_on_old: list[MissingItem] = field(default_factory=list)
    modified: list[ModifiedItem] = field(default_factory=list)
    identical_count: int = 0
    parent_order_changes: list[ParentOrderChange] = field(default_factory=list)

    @property
    def has_differences(self) -> bool:
        return bool(self.missing_on_new or self.missing_on_old or self.modified)

    @property
    def status(self) -> str:
        return "DRIFT" if self.has_differences else "MATCH"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "resource": self.resource,
            "display_name": self.display_name,
            "status": self.status,
            "counts": {
                "old": self.old_count,
                "new": self.new_count,
                "missing_on_new": len(self.missing_on_new),
                "missing_on_old": len(self.missing_on_old),
                "modified": len(self.modified),
                "identical": self.identical_count,
            },
            "missing_on_new": [item.to_dict() for item in self.missing_on_new],
            "missing_on_old": [item.to_dict() for item in self.missing_on_old],
            "modified": [item.to_dict() for item in self.modified],
        }
        if self.resource == RESOURCE_RULES:
            payload["parent_order_changes"] = [
                poc.to_dict() for poc in self.parent_order_changes
            ]
        return payload


@dataclass
class DiffReport:
    """Full Old vs New BIG-IQ migration diff report across selected resources."""

    generated_at: str
    mode: str  # "live" or "snapshot"
    old_host: str
    new_host: str
    old_version: str = ""
    new_version: str = ""
    old_collected_at: str = ""
    new_collected_at: str = ""
    old_elapsed_seconds: float = 0.0
    new_elapsed_seconds: float = 0.0
    old_errors: list[str] = field(default_factory=list)
    new_errors: list[str] = field(default_factory=list)
    resources_compared: list[str] = field(default_factory=list)
    normalization: NormalizationOptions = field(default_factory=NormalizationOptions)
    resource_diffs: dict[str, ResourceDiff] = field(default_factory=dict)
    old_policy_rules: int = 0
    old_rule_list_rules: int = 0
    new_policy_rules: int = 0
    new_rule_list_rules: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def total_old(self) -> int:
        return sum(rd.old_count for rd in self.resource_diffs.values())

    @property
    def total_new(self) -> int:
        return sum(rd.new_count for rd in self.resource_diffs.values())

    @property
    def total_missing_on_new(self) -> int:
        return sum(len(rd.missing_on_new) for rd in self.resource_diffs.values())

    @property
    def total_missing_on_old(self) -> int:
        return sum(len(rd.missing_on_old) for rd in self.resource_diffs.values())

    @property
    def total_modified(self) -> int:
        return sum(len(rd.modified) for rd in self.resource_diffs.values())

    @property
    def total_identical(self) -> int:
        return sum(rd.identical_count for rd in self.resource_diffs.values())

    @property
    def has_differences(self) -> bool:
        return any(rd.has_differences for rd in self.resource_diffs.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": {
                "generated_at": self.generated_at,
                "mode": self.mode,
                "resources": list(self.resources_compared),
                "normalization": {
                    "mode": "raw" if self.normalization.include_raw_fields else "smart",
                    "include_raw_fields": self.normalization.include_raw_fields,
                    "ignore_rule_order": self.normalization.ignore_rule_order,
                    "custom_ignored_fields": sorted(self.normalization.ignore_fields),
                    "effective_ignored_fields": sorted(
                        self.normalization.effective_ignored_fields
                    ),
                },
                "old": {
                    "host": self.old_host,
                    "version": self.old_version,
                    "collected_at": self.old_collected_at,
                    "elapsed_seconds": round(self.old_elapsed_seconds, 3),
                    "errors": list(self.old_errors),
                },
                "new": {
                    "host": self.new_host,
                    "version": self.new_version,
                    "collected_at": self.new_collected_at,
                    "elapsed_seconds": round(self.new_elapsed_seconds, 3),
                    "errors": list(self.new_errors),
                },
                "warnings": list(self.warnings),
            },
            "summary": {
                "has_differences": self.has_differences,
                "status": "DRIFT" if self.has_differences else "MATCH",
                "totals": {
                    "old": self.total_old,
                    "new": self.total_new,
                    "missing_on_new": self.total_missing_on_new,
                    "missing_on_old": self.total_missing_on_old,
                    "modified": self.total_modified,
                    "identical": self.total_identical,
                },
                "rules_breakdown": {
                    "old_policy_rules": self.old_policy_rules,
                    "old_rule_list_rules": self.old_rule_list_rules,
                    "new_policy_rules": self.new_policy_rules,
                    "new_rule_list_rules": self.new_rule_list_rules,
                },
                "by_resource": {
                    res: {
                        "display_name": rd.display_name,
                        "status": rd.status,
                        "old": rd.old_count,
                        "new": rd.new_count,
                        "missing_on_new": len(rd.missing_on_new),
                        "missing_on_old": len(rd.missing_on_old),
                        "modified": len(rd.modified),
                        "identical": rd.identical_count,
                    }
                    for res, rd in self.resource_diffs.items()
                },
            },
            "resources": {
                res: rd.to_dict() for res, rd in self.resource_diffs.items()
            },
        }


# ---------------------------------------------------------------------------
# Smart Normalization Engine (BIG-IQ 8.3.0 vs 8.4.2.3)
# ---------------------------------------------------------------------------


def _is_empty_value(val: Any) -> bool:
    """Return True for empty optional values (None, '', [], {}); preserves False and 0."""
    if val is None:
        return True
    if isinstance(val, (str, list, dict)) and len(val) == 0:
        return True
    return False


def _is_reference_dict(obj: dict[str, Any]) -> bool:
    """Detect a BIG-IQ iControl REST reference object containing a 'link' field."""
    link = obj.get("link")
    if not isinstance(link, str) or not link.strip():
        return False
    return set(obj.keys()).issubset(_REFERENCE_WRAPPER_KEYS)


def resolve_reference_dict(
    ref: dict[str, Any],
    uuid_map: dict[str, str],
) -> str:
    """Resolve a BIG-IQ UUID reference dict to a canonical human-readable path or key.

    Priority:
      1. Lookup final path UUID/ID segment in per-instance uuid_map
      2. Preserve sibling fullPath or /partition/name if present on reference object
      3. Strip https://localhost and query string; mask unresolvable trailing UUID cleanly
    """
    link = str(ref.get("link") or "").strip()
    parsed = urlparse(link)
    clean_path = (parsed.path or link).rstrip("/")
    segments = [seg for seg in clean_path.split("/") if seg]

    if segments:
        tail = segments[-1]
        if tail in uuid_map:
            return uuid_map[tail]
        if tail.lower() in uuid_map:
            return uuid_map[tail.lower()]

    full_path = ref.get("fullPath")
    if isinstance(full_path, str) and full_path.strip():
        return full_path.strip()

    name = str(ref.get("name") or "").strip()
    partition = str(ref.get("partition") or "").strip()
    sub_path = str(ref.get("subPath") or "").strip().strip("/")
    if partition and name:
        if sub_path:
            return f"/{partition}/{sub_path}/{name}"
        return f"/{partition}/{name}"
    if name:
        return name

    if segments and _UUID_RE.match(segments[-1]):
        prefix = "/" + "/".join(segments[:-1])
        return f"{prefix}/<unresolved-uuid>"
    return clean_path or link


def _sort_key_for_item(item: Any, field_name: str = "") -> tuple[int, Any]:
    """Deterministic sort key supporting mixed scalar/dict items and numeric ports."""
    if field_name == "ports" and isinstance(item, str) and item.isdigit():
        return (0, int(item))
    if isinstance(item, (int, float)) and not isinstance(item, bool):
        return (0, item)
    if isinstance(item, str):
        return (1, item)
    return (2, json.dumps(item, sort_keys=True, separators=(",", ":")))


def _canonicalize_set_element(field_name: str, elem: Any) -> Any:
    """Normalize heterogeneous scalar-vs-object entries in BIG-IQ list fields.

    Handles cross-version schema differences between 8.3.0 and 8.4.2.3 such as:
      - addresses: '10.0.0.1' vs {'address': '10.0.0.1'} vs {'name': '10.0.0.1'}
      - ports: 443 vs '443' vs {'port': '443'}
      - addressRanges/portRanges: {'start': 8080, 'end': 8090} -> '8080-8090'
      - fqdns: {'name': 'API.Example.com'} -> 'api.example.com'
      - geo/vlans: single-key dict wrappers unwrapped to string
    """
    if field_name == "addresses":
        if isinstance(elem, str):
            return elem.strip()
        if isinstance(elem, dict) and set(elem.keys()).issubset({"address", "name"}):
            val = elem.get("address") or elem.get("name")
            if isinstance(val, str):
                return val.strip()
        return elem

    if field_name == "ports":
        if isinstance(elem, int) and not isinstance(elem, bool):
            return str(elem)
        if isinstance(elem, str):
            return elem.strip()
        if isinstance(elem, dict) and set(elem.keys()).issubset({"port", "name"}):
            val = elem.get("port") if "port" in elem else elem.get("name")
            if isinstance(val, (int, str)) and not isinstance(val, bool):
                return str(val).strip()
        return elem

    if field_name in {"addressRanges", "portRanges"}:
        if isinstance(elem, dict) and set(elem.keys()) == {"start", "end"}:
            start = str(elem["start"]).strip()
            end = str(elem["end"]).strip()
            return f"{start}-{end}"
        return elem

    if field_name == "fqdns":
        if isinstance(elem, str):
            return elem.strip().lower()
        if isinstance(elem, dict) and set(elem.keys()).issubset({"name", "fqdn"}):
            val = elem.get("fqdn") or elem.get("name")
            if isinstance(val, str):
                return val.strip().lower()
        return elem

    if field_name == "geo":
        if isinstance(elem, str):
            return elem.strip()
        if isinstance(elem, dict) and set(elem.keys()).issubset({"name", "country", "code"}):
            val = elem.get("name") or elem.get("country") or elem.get("code")
            if isinstance(val, str):
                return val.strip()
        return elem

    if field_name == "vlans":
        if isinstance(elem, str):
            return elem.strip()
        if isinstance(elem, dict) and set(elem.keys()).issubset({"name", "fullPath"}):
            val = elem.get("fullPath") or elem.get("name")
            if isinstance(val, str):
                return val.strip()
        return elem

    if field_name == "icmp" and isinstance(elem, dict):
        normalized_icmp: dict[str, Any] = {}
        for k, v in elem.items():
            if k in {"type", "code"} and isinstance(v, str) and v.isdigit():
                normalized_icmp[k] = int(v)
            else:
                normalized_icmp[k] = v
        return normalized_icmp

    return elem


def _should_ignore_key(
    key: str,
    full_path: str,
    ignored_fields: frozenset[str],
    *,
    is_device_properties: bool = False,
    include_raw_fields: bool = False,
) -> bool:
    if key in ignored_fields or full_path in ignored_fields:
        return True
    if not include_raw_fields and is_device_properties and _VOLATILE_PROPERTY_RE.search(key):
        return True
    return False


def normalize_value(
    value: Any,
    *,
    uuid_map: dict[str, str],
    options: NormalizationOptions,
    field_name: str = "",
    path_prefix: str = "",
    resource_type: str = "",
) -> Any:
    """Recursively normalize a BIG-IQ JSON value for noise-free cross-version diffing."""
    ignored = options.effective_ignored_fields
    raw_mode = options.include_raw_fields

    if isinstance(value, dict):
        # Resolve reference objects ({link: "https://localhost/.../<uuid>"}) to canonical paths
        if not raw_mode and _is_reference_dict(value):
            return resolve_reference_dict(value, uuid_map)

        is_dev_props = (
            resource_type == RESOURCE_MANAGED_DEVICES and field_name == "properties"
        )
        out: dict[str, Any] = {}
        for key, subval in value.items():
            sub_path = f"{path_prefix}.{key}" if path_prefix else key
            if _should_ignore_key(
                key,
                sub_path,
                ignored,
                is_device_properties=is_dev_props,
                include_raw_fields=raw_mode,
            ):
                continue

            norm_sub = normalize_value(
                subval,
                uuid_map=uuid_map,
                options=options,
                field_name=key,
                path_prefix=sub_path,
                resource_type=resource_type,
            )
            if not raw_mode and _is_empty_value(norm_sub):
                continue
            out[key] = norm_sub
        return out

    if isinstance(value, list):
        items: list[Any] = []
        for elem in value:
            norm_elem = normalize_value(
                elem,
                uuid_map=uuid_map,
                options=options,
                field_name=field_name,
                path_prefix=path_prefix,
                resource_type=resource_type,
            )
            if not raw_mode:
                norm_elem = _canonicalize_set_element(field_name, norm_elem)
                if _is_empty_value(norm_elem):
                    continue
            items.append(norm_elem)

        if not raw_mode and field_name in ORDER_INSENSITIVE_LIST_FIELDS:
            items.sort(key=lambda x: _sort_key_for_item(x, field_name))
        return items

    if isinstance(value, str) and not raw_mode:
        return value.strip()

    return value


def normalize_object(
    raw: dict[str, Any],
    *,
    uuid_map: dict[str, str],
    options: NormalizationOptions,
    resource_type: str = "",
) -> dict[str, Any]:
    """Normalize a top-level BIG-IQ resource dict prior to diff comparison."""
    normalized = normalize_value(
        raw,
        uuid_map=uuid_map,
        options=options,
        resource_type=resource_type,
    )
    if not isinstance(normalized, dict):
        return {}

    if not options.include_raw_fields and resource_type == RESOURCE_RULES:
        # Unify rule enabled/status representations across BIG-IQ versions
        if "enabled" in normalized:
            enabled_val = normalized.pop("enabled")
            if "status" not in normalized and isinstance(enabled_val, bool):
                normalized["status"] = "enabled" if enabled_val else "disabled"
        # Rule ordering is tracked explicitly via parent ordinal position,
        # avoiding duplicate diffs between 'position' and raw 'order'.
        normalized.pop("order", None)

    return normalized


# ---------------------------------------------------------------------------
# Recursive Field-Level Diff Engine
# ---------------------------------------------------------------------------


def _compute_list_set_delta(
    old_list: list[Any],
    new_list: list[Any],
) -> tuple[list[Any], list[Any]]:
    """Compute multiset-aware (removed_items, added_items) between two lists."""
    def _key(item: Any) -> str:
        return json.dumps(item, sort_keys=True, separators=(",", ":"))

    old_buckets: dict[str, list[Any]] = {}
    for item in old_list:
        old_buckets.setdefault(_key(item), []).append(item)

    new_buckets: dict[str, list[Any]] = {}
    for item in new_list:
        new_buckets.setdefault(_key(item), []).append(item)

    removed: list[Any] = []
    added: list[Any] = []
    for k in sorted(set(old_buckets) | set(new_buckets)):
        old_items = old_buckets.get(k, [])
        new_items = new_buckets.get(k, [])
        if len(old_items) > len(new_items):
            removed.extend(old_items[len(new_items) :])
        elif len(new_items) > len(old_items):
            added.extend(new_items[len(old_items) :])
    return removed, added


def diff_objects(
    old_obj: dict[str, Any],
    new_obj: dict[str, Any],
    *,
    prefix: str = "",
) -> list[FieldDiff]:
    """Recursively compute field-level diffs between two normalized dicts."""
    diffs: list[FieldDiff] = []
    all_keys = sorted(set(old_obj.keys()) | set(new_obj.keys()))

    for key in all_keys:
        path = f"{prefix}.{key}" if prefix else key
        in_old = key in old_obj
        in_new = key in new_obj

        if in_old and not in_new:
            old_val = old_obj[key]
            removed_items = list(old_val) if isinstance(old_val, list) else None
            diffs.append(
                FieldDiff(
                    field=path,
                    change_type="removed",
                    old_value=old_val,
                    new_value=None,
                    removed_items=removed_items,
                )
            )
            continue

        if in_new and not in_old:
            new_val = new_obj[key]
            added_items = list(new_val) if isinstance(new_val, list) else None
            diffs.append(
                FieldDiff(
                    field=path,
                    change_type="added",
                    old_value=None,
                    new_value=new_val,
                    added_items=added_items,
                )
            )
            continue

        old_val = old_obj[key]
        new_val = new_obj[key]
        if old_val == new_val:
            continue

        if isinstance(old_val, dict) and isinstance(new_val, dict):
            diffs.extend(diff_objects(old_val, new_val, prefix=path))
        elif isinstance(old_val, list) and isinstance(new_val, list):
            removed_items, added_items = _compute_list_set_delta(old_val, new_val)
            diffs.append(
                FieldDiff(
                    field=path,
                    change_type="changed",
                    old_value=old_val,
                    new_value=new_val,
                    added_items=added_items if added_items else None,
                    removed_items=removed_items if removed_items else None,
                )
            )
        else:
            diffs.append(
                FieldDiff(
                    field=path,
                    change_type="changed",
                    old_value=old_val,
                    new_value=new_val,
                )
            )

    return diffs


# ---------------------------------------------------------------------------
# Resource Indexing & Comparison Helpers
# ---------------------------------------------------------------------------


def _index_by_key(items: Sequence[Any]) -> dict[str, Any]:
    """Index model objects by canonical_key, disambiguating rare collisions."""
    indexed: dict[str, Any] = {}
    for item in items:
        key = item.canonical_key
        if key in indexed:
            suffix = getattr(item, "id", "") or str(len(indexed) + 1)
            key = f"{key} [{suffix}]"
        indexed[key] = item
    return indexed


def _index_rules(rules: Sequence[FirewallRule]) -> dict[str, FirewallRule]:
    """Index firewall rules by (parent_type, parent_full_path, rule_name)."""
    indexed: dict[str, FirewallRule] = {}
    for rule in rules:
        key = rule.canonical_key
        if key in indexed:
            key = f"{key} [#{rule.position}]"
        indexed[key] = rule
    return indexed


def _summarize_missing_object(
    resource: str,
    obj: Any,
    uuid_map: dict[str, str],
    *,
    missing_parent_paths: Optional[set[tuple[str, str]]] = None,
    missing_side_label: str = "",
) -> tuple[str, dict[str, Any]]:
    """Produce a concise 1-line summary and structured details for a missing object."""
    if resource in {RESOURCE_POLICIES, RESOURCE_RULE_LISTS}:
        desc = getattr(obj, "description", "") or ""
        details = {"name": obj.name, "partition": obj.partition, "full_path": obj.full_path}
        if desc:
            details["description"] = desc
        summary = f'description="{desc}"' if desc else ""
        return summary, details

    if resource == RESOURCE_ADDRESS_LISTS:
        raw = obj.raw or {}
        n_addr = len(raw.get("addresses") or [])
        n_rng = len(raw.get("addressRanges") or [])
        n_ref = len(raw.get("addressListReferences") or [])
        n_fqdn = len(raw.get("fqdns") or [])
        n_geo = len(raw.get("geo") or [])
        parts = []
        if n_addr:
            parts.append(f"{n_addr} addr")
        if n_rng:
            parts.append(f"{n_rng} range")
        if n_ref:
            parts.append(f"{n_ref} ref")
        if n_fqdn:
            parts.append(f"{n_fqdn} fqdn")
        if n_geo:
            parts.append(f"{n_geo} geo")
        summary = ", ".join(parts) if parts else "empty"
        return summary, {
            "addresses": n_addr,
            "address_ranges": n_rng,
            "address_list_references": n_ref,
            "fqdns": n_fqdn,
            "geo": n_geo,
        }

    if resource == RESOURCE_PORT_LISTS:
        raw = obj.raw or {}
        n_ports = len(raw.get("ports") or [])
        n_rng = len(raw.get("portRanges") or [])
        n_ref = len(raw.get("portListReferences") or [])
        parts = []
        if n_ports:
            parts.append(f"{n_ports} port")
        if n_rng:
            parts.append(f"{n_rng} range")
        if n_ref:
            parts.append(f"{n_ref} ref")
        summary = ", ".join(parts) if parts else "empty"
        return summary, {
            "ports": n_ports,
            "port_ranges": n_rng,
            "port_list_references": n_ref,
        }

    if resource == RESOURCE_MANAGED_DEVICES:
        ip = obj.management_address or obj.address or ""
        parts = []
        if ip:
            parts.append(f"ip={ip}")
        if obj.version:
            parts.append(f"v{obj.version}")
        if obj.state:
            parts.append(f"state={obj.state}")
        return ", ".join(parts), {
            "hostname": obj.hostname,
            "management_address": obj.management_address,
            "address": obj.address,
            "version": obj.version,
            "state": obj.state,
        }

    if resource == RESOURCE_RULES:
        parts = [f"pos #{obj.position}"]
        details: dict[str, Any] = {
            "parent_type": obj.parent_type,
            "parent_full_path": obj.parent_full_path,
            "rule_name": obj.name,
            "position": obj.position,
        }
        if obj.is_rule_list_ref:
            ref_target = resolve_reference_dict({"link": obj.rule_list_ref_link}, uuid_map)
            parts.append(f"rule-list={ref_target}")
            details["rule_list_reference"] = ref_target
        else:
            if obj.action:
                parts.append(f"action={obj.action}")
                details["action"] = obj.action
            if obj.ip_protocol:
                parts.append(f"proto={obj.ip_protocol}")
                details["ip_protocol"] = obj.ip_protocol
        if obj.status:
            parts.append(f"status={obj.status}")
            details["status"] = obj.status
        if (
            missing_parent_paths
            and (obj.parent_type, obj.parent_full_path) in missing_parent_paths
        ):
            parts.append(f"parent {obj.parent_type} also missing on {missing_side_label}")
            details["parent_also_missing"] = True
        return ", ".join(parts), details

    return "", {}


def _compare_standard_resource(
    resource: str,
    old_indexed: dict[str, Any],
    new_indexed: dict[str, Any],
    old_uuid_map: dict[str, str],
    new_uuid_map: dict[str, str],
    options: NormalizationOptions,
) -> ResourceDiff:
    """Compare any non-rule resource collection (policies, rule-lists, lists, devices)."""
    rd = ResourceDiff(
        resource=resource,
        display_name=RESOURCE_DISPLAY_NAMES[resource],
        old_count=len(old_indexed),
        new_count=len(new_indexed),
    )

    old_keys = set(old_indexed.keys())
    new_keys = set(new_indexed.keys())

    for key in sorted(old_keys - new_keys):
        summary, details = _summarize_missing_object(resource, old_indexed[key], old_uuid_map)
        rd.missing_on_new.append(MissingItem(key=key, summary=summary, details=details))

    for key in sorted(new_keys - old_keys):
        summary, details = _summarize_missing_object(resource, new_indexed[key], new_uuid_map)
        rd.missing_on_old.append(MissingItem(key=key, summary=summary, details=details))

    for key in sorted(old_keys & new_keys):
        old_norm = normalize_object(
            old_indexed[key].raw,
            uuid_map=old_uuid_map,
            options=options,
            resource_type=resource,
        )
        new_norm = normalize_object(
            new_indexed[key].raw,
            uuid_map=new_uuid_map,
            options=options,
            resource_type=resource,
        )
        field_diffs = diff_objects(old_norm, new_norm)
        if field_diffs:
            rd.modified.append(ModifiedItem(key=key, field_diffs=field_diffs))
        else:
            rd.identical_count += 1

    return rd


def _compare_rules_resource(
    old_rules: Sequence[FirewallRule],
    new_rules: Sequence[FirewallRule],
    old_uuid_map: dict[str, str],
    new_uuid_map: dict[str, str],
    options: NormalizationOptions,
    *,
    missing_parents_on_new: set[tuple[str, str]],
    missing_parents_on_old: set[tuple[str, str]],
) -> ResourceDiff:
    """Compare nested firewall rules by parent + name, tracking order and attributes."""
    old_indexed = _index_rules(old_rules)
    new_indexed = _index_rules(new_rules)

    rd = ResourceDiff(
        resource=RESOURCE_RULES,
        display_name=RESOURCE_DISPLAY_NAMES[RESOURCE_RULES],
        old_count=len(old_indexed),
        new_count=len(new_indexed),
    )

    old_keys = set(old_indexed.keys())
    new_keys = set(new_indexed.keys())

    # Sort missing rules cleanly by (parent_type, parent_full_path, position, name)
    for key in sorted(
        old_keys - new_keys,
        key=lambda k: (
            old_indexed[k].parent_type,
            old_indexed[k].parent_full_path,
            old_indexed[k].position,
            old_indexed[k].name,
        ),
    ):
        summary, details = _summarize_missing_object(
            RESOURCE_RULES,
            old_indexed[key],
            old_uuid_map,
            missing_parent_paths=missing_parents_on_new,
            missing_side_label="New",
        )
        rd.missing_on_new.append(MissingItem(key=key, summary=summary, details=details))

    for key in sorted(
        new_keys - old_keys,
        key=lambda k: (
            new_indexed[k].parent_type,
            new_indexed[k].parent_full_path,
            new_indexed[k].position,
            new_indexed[k].name,
        ),
    ):
        summary, details = _summarize_missing_object(
            RESOURCE_RULES,
            new_indexed[key],
            new_uuid_map,
            missing_parent_paths=missing_parents_on_old,
            missing_side_label="Old",
        )
        rd.missing_on_old.append(MissingItem(key=key, summary=summary, details=details))

    # Build per-parent ordered rule name sequences for parent-level order drift summary
    old_by_parent: dict[tuple[str, str], list[FirewallRule]] = {}
    for r in old_rules:
        old_by_parent.setdefault((r.parent_type, r.parent_full_path), []).append(r)
    new_by_parent: dict[tuple[str, str], list[FirewallRule]] = {}
    for r in new_rules:
        new_by_parent.setdefault((r.parent_type, r.parent_full_path), []).append(r)

    if not options.ignore_rule_order:
        for parent_id in sorted(set(old_by_parent.keys()) & set(new_by_parent.keys())):
            old_seq = [
                r.name for r in sorted(old_by_parent[parent_id], key=lambda x: x.position)
            ]
            new_seq = [
                r.name for r in sorted(new_by_parent[parent_id], key=lambda x: x.position)
            ]
            # Check whether shared rules changed relative order OR absolute positions shifted
            shared = set(old_seq) & set(new_seq)
            old_shared_seq = [n for n in old_seq if n in shared]
            new_shared_seq = [n for n in new_seq if n in shared]
            if old_shared_seq != new_shared_seq or (
                old_seq != new_seq and any(
                    old_indexed.get(f"{parent_id[0]}:{parent_id[1]}::{n}") is not None
                    and new_indexed.get(f"{parent_id[0]}:{parent_id[1]}::{n}") is not None
                    and old_indexed[f"{parent_id[0]}:{parent_id[1]}::{n}"].position
                    != new_indexed[f"{parent_id[0]}:{parent_id[1]}::{n}"].position
                    for n in shared
                )
            ):
                rd.parent_order_changes.append(
                    ParentOrderChange(
                        parent_type=parent_id[0],
                        parent_full_path=parent_id[1],
                        old_order=old_seq,
                        new_order=new_seq,
                    )
                )

    # Compare matched rules (sorted by parent and Old position)
    for key in sorted(
        old_keys & new_keys,
        key=lambda k: (
            old_indexed[k].parent_type,
            old_indexed[k].parent_full_path,
            old_indexed[k].position,
            old_indexed[k].name,
        ),
    ):
        old_rule = old_indexed[key]
        new_rule = new_indexed[key]

        old_norm = normalize_object(
            old_rule.raw,
            uuid_map=old_uuid_map,
            options=options,
            resource_type=RESOURCE_RULES,
        )
        new_norm = normalize_object(
            new_rule.raw,
            uuid_map=new_uuid_map,
            options=options,
            resource_type=RESOURCE_RULES,
        )
        attr_diffs = diff_objects(old_norm, new_norm)

        old_pos = old_rule.position or (old_rule.order or 0)
        new_pos = new_rule.position or (new_rule.order or 0)
        order_changed = (not options.ignore_rule_order) and (old_pos != new_pos)

        all_diffs: list[FieldDiff] = []
        if order_changed:
            all_diffs.append(
                FieldDiff(
                    field="position",
                    change_type="changed",
                    old_value=old_pos,
                    new_value=new_pos,
                )
            )
        all_diffs.extend(attr_diffs)

        if all_diffs:
            rd.modified.append(
                ModifiedItem(
                    key=key,
                    field_diffs=all_diffs,
                    parent_type=old_rule.parent_type,
                    parent_full_path=old_rule.parent_full_path,
                    rule_name=old_rule.name,
                    order_changed=order_changed,
                    old_position=old_pos,
                    new_position=new_pos,
                    attributes_changed=bool(attr_diffs),
                )
            )
        else:
            rd.identical_count += 1

    return rd


def compare_snapshots(
    old_snapshot: BigIQSnapshot,
    new_snapshot: BigIQSnapshot,
    *,
    resources: Optional[Sequence[str]] = None,
    options: Optional[NormalizationOptions] = None,
    mode: str = "live",
) -> DiffReport:
    """Compare Old and New BigIQSnapshots and return a structured DiffReport."""
    opts = options if options is not None else NormalizationOptions()
    warnings: list[str] = []

    if resources is not None:
        selected = [normalize_resource_name(r) for r in resources]
        # Preserve canonical display order and deduplicate
        selected_set = set(selected)
        selected = [r for r in ALL_RESOURCES if r in selected_set]
    else:
        old_inc = set(old_snapshot.resources_included or ALL_RESOURCES)
        new_inc = set(new_snapshot.resources_included or ALL_RESOURCES)
        common = old_inc & new_inc
        selected = [r for r in ALL_RESOURCES if r in common] if common else list(ALL_RESOURCES)

    old_included = set(old_snapshot.resources_included or ALL_RESOURCES)
    new_included = set(new_snapshot.resources_included or ALL_RESOURCES)
    for res in selected:
        if res not in old_included:
            warnings.append(
                f"Resource '{res}' was not included when Old snapshot ({old_snapshot.host}) was captured."
            )
        if res not in new_included:
            warnings.append(
                f"Resource '{res}' was not included when New snapshot ({new_snapshot.host}) was captured."
            )

    old_uuid_map = old_snapshot.build_uuid_map()
    new_uuid_map = new_snapshot.build_uuid_map()

    # Pre-index parents so missing rules can note if their parent is also missing
    old_pol_idx = _index_by_key(old_snapshot.policies)
    new_pol_idx = _index_by_key(new_snapshot.policies)
    old_rl_idx = _index_by_key(old_snapshot.rule_lists)
    new_rl_idx = _index_by_key(new_snapshot.rule_lists)

    missing_parents_on_new: set[tuple[str, str]] = {
        ("policy", k) for k in (set(old_pol_idx) - set(new_pol_idx))
    } | {("rule-list", k) for k in (set(old_rl_idx) - set(new_rl_idx))}
    missing_parents_on_old: set[tuple[str, str]] = {
        ("policy", k) for k in (set(new_pol_idx) - set(old_pol_idx))
    } | {("rule-list", k) for k in (set(new_rl_idx) - set(old_rl_idx))}

    report = DiffReport(
        generated_at=utc_now_iso(),
        mode=mode,
        old_host=old_snapshot.host,
        new_host=new_snapshot.host,
        old_version=old_snapshot.device_info.version if old_snapshot.device_info else "",
        new_version=new_snapshot.device_info.version if new_snapshot.device_info else "",
        old_collected_at=old_snapshot.collected_at,
        new_collected_at=new_snapshot.collected_at,
        old_elapsed_seconds=old_snapshot.elapsed_seconds,
        new_elapsed_seconds=new_snapshot.elapsed_seconds,
        old_errors=list(old_snapshot.errors),
        new_errors=list(new_snapshot.errors),
        resources_compared=selected,
        normalization=opts,
        old_policy_rules=sum(1 for r in old_snapshot.rules if r.parent_type == "policy"),
        old_rule_list_rules=sum(
            1 for r in old_snapshot.rules if r.parent_type == "rule-list"
        ),
        new_policy_rules=sum(1 for r in new_snapshot.rules if r.parent_type == "policy"),
        new_rule_list_rules=sum(
            1 for r in new_snapshot.rules if r.parent_type == "rule-list"
        ),
        warnings=warnings,
    )

    for res in selected:
        if res == RESOURCE_POLICIES:
            report.resource_diffs[res] = _compare_standard_resource(
                res, old_pol_idx, new_pol_idx, old_uuid_map, new_uuid_map, opts
            )
        elif res == RESOURCE_RULE_LISTS:
            report.resource_diffs[res] = _compare_standard_resource(
                res, old_rl_idx, new_rl_idx, old_uuid_map, new_uuid_map, opts
            )
        elif res == RESOURCE_RULES:
            report.resource_diffs[res] = _compare_rules_resource(
                old_snapshot.rules,
                new_snapshot.rules,
                old_uuid_map,
                new_uuid_map,
                opts,
                missing_parents_on_new=missing_parents_on_new,
                missing_parents_on_old=missing_parents_on_old,
            )
        elif res == RESOURCE_ADDRESS_LISTS:
            report.resource_diffs[res] = _compare_standard_resource(
                res,
                _index_by_key(old_snapshot.address_lists),
                _index_by_key(new_snapshot.address_lists),
                old_uuid_map,
                new_uuid_map,
                opts,
            )
        elif res == RESOURCE_PORT_LISTS:
            report.resource_diffs[res] = _compare_standard_resource(
                res,
                _index_by_key(old_snapshot.port_lists),
                _index_by_key(new_snapshot.port_lists),
                old_uuid_map,
                new_uuid_map,
                opts,
            )
        elif res == RESOURCE_MANAGED_DEVICES:
            report.resource_diffs[res] = _compare_standard_resource(
                res,
                deduplicate_device_keys(old_snapshot.managed_devices),
                deduplicate_device_keys(new_snapshot.managed_devices),
                old_uuid_map,
                new_uuid_map,
                opts,
            )

    return report


# ---------------------------------------------------------------------------
# Report Formatters (text, markdown, json)
# ---------------------------------------------------------------------------


def _format_value(val: Any, *, max_len: int = 100) -> str:
    """Format a scalar, list, or dict cleanly for concise before -> after display."""
    if val is None:
        return "<unset>"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        text = repr(val)
    else:
        text = json.dumps(val, sort_keys=True, ensure_ascii=False)
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def _format_field_diff(fd: FieldDiff) -> str:
    """Render one FieldDiff as a concise, human-friendly before -> after line."""
    if fd.field == "position" and fd.change_type == "changed":
        return f"position: #{fd.old_value} -> #{fd.new_value}"

    # Compact set delta for list changes when lists are large or non-trivial
    if (
        fd.change_type == "changed"
        and isinstance(fd.old_value, list)
        and isinstance(fd.new_value, list)
        and (fd.added_items or fd.removed_items)
        and (len(fd.old_value) + len(fd.new_value) > 6)
    ):
        parts: list[str] = []
        if fd.removed_items:
            parts.append(f"-{_format_value(fd.removed_items, max_len=120)}")
        if fd.added_items:
            parts.append(f"+{_format_value(fd.added_items, max_len=120)}")
        return f"{fd.field}: {' '.join(parts)}"

    if fd.change_type == "removed":
        return f"{fd.field}: {_format_value(fd.old_value)} -> <unset>"
    if fd.change_type == "added":
        return f"{fd.field}: <unset> -> {_format_value(fd.new_value)}"
    return f"{fd.field}: {_format_value(fd.old_value)} -> {_format_value(fd.new_value)}"


def _rule_change_badge(item: ModifiedItem) -> str:
    if not item.parent_type:
        return ""
    if item.order_changed and item.attributes_changed:
        return " [ORDER + ATTRS]"
    if item.order_changed:
        return " [ORDER]"
    return " [ATTRS]"


def _format_host_ver(host: str, version: str) -> str:
    return f"{host} (v{version})" if version else host


def _render_ascii_table(headers: list[str], rows: list[list[str]], right_align: set[int]) -> list[str]:
    """Render a clean aligned ASCII table."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def _fmt_row(cells: list[str]) -> str:
        formatted = []
        for i, cell in enumerate(cells):
            if i in right_align:
                formatted.append(cell.rjust(widths[i]))
            else:
                formatted.append(cell.ljust(widths[i]))
        return "| " + " | ".join(formatted) + " |"

    border = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header_sep = "+=" + "=+=".join("=" * w for w in widths) + "=+"

    lines = [border, _fmt_row(headers), header_sep]
    for idx, row in enumerate(rows):
        if idx == len(rows) - 1 and len(rows) > 1:
            lines.append(border)
        lines.append(_fmt_row(row))
    lines.append(border)
    return lines


def render_text_report(
    report: DiffReport,
    *,
    summary_only: bool = False,
    max_diffs: int = 0,
) -> str:
    """Render a clean, readable terminal text report."""
    lines: list[str] = []
    width = 88
    lines.append("=" * width)
    lines.append("BIG-IQ CONFIGURATION MIGRATION DIFF REPORT")
    lines.append("=" * width)
    lines.append(f"Generated (UTC) : {report.generated_at}")
    lines.append(f"Source Mode     : {report.mode}")
    lines.append(
        f"Old BIG-IQ      : {_format_host_ver(report.old_host, report.old_version)}"
        + (f"  [collected {report.old_collected_at}]" if report.old_collected_at else "")
    )
    lines.append(
        f"New BIG-IQ      : {_format_host_ver(report.new_host, report.new_version)}"
        + (f"  [collected {report.new_collected_at}]" if report.new_collected_at else "")
    )
    norm_label = "raw (ephemeral fields included)" if report.normalization.include_raw_fields else "smart (UUIDs/timestamps normalized)"
    if report.normalization.ignore_rule_order:
        norm_label += ", rule order ignored"
    if report.normalization.ignore_fields:
        norm_label += f", extra ignored: {', '.join(sorted(report.normalization.ignore_fields))}"
    lines.append(f"Normalization   : {norm_label}")

    if report.has_differences:
        overall = (
            f"DRIFT DETECTED "
            f"({report.total_missing_on_new} missing on New, "
            f"{report.total_missing_on_old} missing on Old, "
            f"{report.total_modified} modified)"
        )
    else:
        overall = f"IDENTICAL ({report.total_identical} objects matched, 0 differences)"
    lines.append(f"Overall Status  : {overall}")
    lines.append("")

    # Executive Summary Table
    lines.append("EXECUTIVE SUMMARY")
    headers = [
        "Resource Type",
        "Old",
        "New",
        "Missing New",
        "Missing Old",
        "Modified",
        "Identical",
        "Status",
    ]
    rows: list[list[str]] = []
    for res in report.resources_compared:
        rd = report.resource_diffs[res]
        rows.append(
            [
                rd.display_name,
                str(rd.old_count),
                str(rd.new_count),
                str(len(rd.missing_on_new)),
                str(len(rd.missing_on_old)),
                str(len(rd.modified)),
                str(rd.identical_count),
                rd.status,
            ]
        )
    rows.append(
        [
            "TOTAL",
            str(report.total_old),
            str(report.total_new),
            str(report.total_missing_on_new),
            str(report.total_missing_on_old),
            str(report.total_modified),
            str(report.total_identical),
            "DRIFT" if report.has_differences else "MATCH",
        ]
    )
    lines.extend(_render_ascii_table(headers, rows, right_align={1, 2, 3, 4, 5, 6}))

    if RESOURCE_RULES in report.resource_diffs:
        lines.append(
            f"  Firewall Rules Breakdown: "
            f"Old = {report.old_policy_rules} policy rules + {report.old_rule_list_rules} rule-list rules | "
            f"New = {report.new_policy_rules} policy rules + {report.new_rule_list_rules} rule-list rules"
        )
    lines.append("")

    if not summary_only:
        for res in report.resources_compared:
            rd = report.resource_diffs[res]
            lines.append("-" * width)
            lines.append(
                f"{rd.display_name.upper()}  "
                f"[Old: {rd.old_count} | New: {rd.new_count} | "
                f"Missing New: {len(rd.missing_on_new)} | Missing Old: {len(rd.missing_on_old)} | "
                f"Modified: {len(rd.modified)} | Identical: {rd.identical_count}]"
            )
            lines.append("-" * width)

            if not rd.has_differences:
                lines.append("  No differences found (all objects identical).")
                lines.append("")
                continue

            # Parent-level rule ordering summary
            if rd.parent_order_changes:
                lines.append(
                    f"  Rule Ordering Changes ({len(rd.parent_order_changes)} parent(s)):"
                )
                for poc in rd.parent_order_changes:
                    lines.append(f"    * {poc.parent_key}")
                    lines.append(f"        Old order: {', '.join(poc.old_order)}")
                    lines.append(f"        New order: {', '.join(poc.new_order)}")
                lines.append("")

            # Missing on New
            if rd.missing_on_new:
                total_m = len(rd.missing_on_new)
                shown = rd.missing_on_new[:max_diffs] if max_diffs > 0 else rd.missing_on_new
                lines.append(
                    f"  Missing on New ({total_m} — present on Old '{report.old_host}', missing on New '{report.new_host}'):"
                )
                for item in shown:
                    suffix = f"  ({item.summary})" if item.summary else ""
                    lines.append(f"    - {item.key}{suffix}")
                if max_diffs > 0 and total_m > max_diffs:
                    lines.append(f"    ... and {total_m - max_diffs} more (use --max-diffs 0 to show all)")
                lines.append("")

            # Missing on Old
            if rd.missing_on_old:
                total_m = len(rd.missing_on_old)
                shown = rd.missing_on_old[:max_diffs] if max_diffs > 0 else rd.missing_on_old
                lines.append(
                    f"  Missing on Old ({total_m} — present on New '{report.new_host}', missing on Old '{report.old_host}'):"
                )
                for item in shown:
                    suffix = f"  ({item.summary})" if item.summary else ""
                    lines.append(f"    + {item.key}{suffix}")
                if max_diffs > 0 and total_m > max_diffs:
                    lines.append(f"    ... and {total_m - max_diffs} more (use --max-diffs 0 to show all)")
                lines.append("")

            # Modified
            if rd.modified:
                total_mod = len(rd.modified)
                shown = rd.modified[:max_diffs] if max_diffs > 0 else rd.modified
                lines.append(f"  Modified ({total_mod} — present on both, differs):")
                for item in shown:
                    badge = _rule_change_badge(item)
                    lines.append(f"    ~ {item.key}{badge}")
                    for fd in item.field_diffs:
                        lines.append(f"        {_format_field_diff(fd)}")
                if max_diffs > 0 and total_mod > max_diffs:
                    lines.append(f"    ... and {total_mod - max_diffs} more (use --max-diffs 0 to show all)")
                lines.append("")

    # Collection Warnings & Errors
    if report.warnings or report.old_errors or report.new_errors:
        lines.append("-" * width)
        lines.append("COLLECTION WARNINGS & ERRORS")
        lines.append("-" * width)
        for w in report.warnings:
            lines.append(f"  [WARN] {w}")
        for err in report.old_errors:
            lines.append(f"  [OLD {report.old_host}] {err}")
        for err in report.new_errors:
            lines.append(f"  [NEW {report.new_host}] {err}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_markdown_report(
    report: DiffReport,
    *,
    summary_only: bool = False,
    max_diffs: int = 0,
) -> str:
    """Render a clean GitHub-Flavored Markdown report."""
    lines: list[str] = []
    lines.append("# BIG-IQ Configuration Migration Diff Report")
    lines.append("")
    lines.append(f"- **Generated (UTC):** `{report.generated_at}`")
    lines.append(f"- **Source Mode:** `{report.mode}`")
    lines.append(
        f"- **Old BIG-IQ:** `{_format_host_ver(report.old_host, report.old_version)}`"
        + (f" (collected `{report.old_collected_at}`)" if report.old_collected_at else "")
    )
    lines.append(
        f"- **New BIG-IQ:** `{_format_host_ver(report.new_host, report.new_version)}`"
        + (f" (collected `{report.new_collected_at}`)" if report.new_collected_at else "")
    )
    norm_mode = "raw" if report.normalization.include_raw_fields else "smart (UUIDs/timestamps normalized)"
    lines.append(f"- **Normalization:** {norm_mode}")
    status_str = (
        f"**DRIFT DETECTED** ({report.total_missing_on_new} missing on New, "
        f"{report.total_missing_on_old} missing on Old, {report.total_modified} modified)"
        if report.has_differences
        else f"**IDENTICAL** ({report.total_identical} objects matched, 0 differences)"
    )
    lines.append(f"- **Overall Status:** {status_str}")
    lines.append("")

    # Executive Summary Table
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        "| Resource Type | Old | New | Missing on New | Missing on Old | Modified | Identical | Status |"
    )
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |")
    for res in report.resources_compared:
        rd = report.resource_diffs[res]
        lines.append(
            f"| {rd.display_name} | {rd.old_count} | {rd.new_count} | "
            f"{len(rd.missing_on_new)} | {len(rd.missing_on_old)} | "
            f"{len(rd.modified)} | {rd.identical_count} | **{rd.status}** |"
        )
    lines.append(
        f"| **TOTAL** | **{report.total_old}** | **{report.total_new}** | "
        f"**{report.total_missing_on_new}** | **{report.total_missing_on_old}** | "
        f"**{report.total_modified}** | **{report.total_identical}** | "
        f"**{'DRIFT' if report.has_differences else 'MATCH'}** |"
    )
    lines.append("")

    if RESOURCE_RULES in report.resource_diffs:
        lines.append(
            f"> **Firewall Rules Breakdown:** "
            f"Old = {report.old_policy_rules} policy rules + {report.old_rule_list_rules} rule-list rules | "
            f"New = {report.new_policy_rules} policy rules + {report.new_rule_list_rules} rule-list rules"
        )
        lines.append("")

    if not summary_only:
        for res in report.resources_compared:
            rd = report.resource_diffs[res]
            lines.append(f"## {rd.display_name}")
            lines.append("")
            if not rd.has_differences:
                lines.append(
                    f"No differences found ({rd.identical_count} identical objects)."
                )
                lines.append("")
                continue

            if rd.parent_order_changes:
                lines.append(f"### Rule Ordering Changes ({len(rd.parent_order_changes)})")
                lines.append("")
                for poc in rd.parent_order_changes:
                    lines.append(f"- **`{poc.parent_key}`**")
                    lines.append(f"  - Old order: `{', '.join(poc.old_order)}`")
                    lines.append(f"  - New order: `{', '.join(poc.new_order)}`")
                lines.append("")

            if rd.missing_on_new:
                total_m = len(rd.missing_on_new)
                shown = rd.missing_on_new[:max_diffs] if max_diffs > 0 else rd.missing_on_new
                lines.append(
                    f"### Missing on New ({total_m} — present on `{report.old_host}`, missing on `{report.new_host}`)"
                )
                lines.append("")
                for item in shown:
                    suffix = f" — {item.summary}" if item.summary else ""
                    lines.append(f"- `{item.key}`{suffix}")
                if max_diffs > 0 and total_m > max_diffs:
                    lines.append(f"- *... and {total_m - max_diffs} more*")
                lines.append("")

            if rd.missing_on_old:
                total_m = len(rd.missing_on_old)
                shown = rd.missing_on_old[:max_diffs] if max_diffs > 0 else rd.missing_on_old
                lines.append(
                    f"### Missing on Old ({total_m} — present on `{report.new_host}`, missing on `{report.old_host}`)"
                )
                lines.append("")
                for item in shown:
                    suffix = f" — {item.summary}" if item.summary else ""
                    lines.append(f"- `{item.key}`{suffix}")
                if max_diffs > 0 and total_m > max_diffs:
                    lines.append(f"- *... and {total_m - max_diffs} more*")
                lines.append("")

            if rd.modified:
                total_mod = len(rd.modified)
                shown = rd.modified[:max_diffs] if max_diffs > 0 else rd.modified
                lines.append(f"### Modified ({total_mod})")
                lines.append("")
                for item in shown:
                    badge = _rule_change_badge(item)
                    lines.append(f"- **`{item.key}`**{badge}")
                    for fd in item.field_diffs:
                        lines.append(f"  - `{_format_field_diff(fd)}`")
                if max_diffs > 0 and total_mod > max_diffs:
                    lines.append(f"- *... and {total_mod - max_diffs} more*")
                lines.append("")

    if report.warnings or report.old_errors or report.new_errors:
        lines.append("## Collection Warnings & Errors")
        lines.append("")
        for w in report.warnings:
            lines.append(f"- **WARN:** {w}")
        for err in report.old_errors:
            lines.append(f"- **OLD (`{report.old_host}`):** {err}")
        for err in report.new_errors:
            lines.append(f"- **NEW (`{report.new_host}`):** {err}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json_report(report: DiffReport) -> str:
    """Render machine-readable JSON diff output."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Live Progress Reporting to stderr
# ---------------------------------------------------------------------------


class StderrProgressReporter:
    """Thread-safe, throttled progress reporter that writes exclusively to stderr."""

    def __init__(self, prefix: str, *, min_interval: float = 0.25) -> None:
        self.prefix = prefix
        self.min_interval = min_interval
        self._lock = threading.Lock()
        self._last_emit: dict[str, float] = {}

    def __call__(
        self,
        stage: str,
        completed: int,
        total: Optional[int],
        detail: str,
    ) -> None:
        now = time.monotonic()
        is_boundary = completed == 0 or (total is not None and completed >= total)
        with self._lock:
            last = self._last_emit.get(stage, 0.0)
            if not is_boundary and (now - last) < self.min_interval:
                return
            self._last_emit[stage] = now

            if total is not None and total > 0:
                pct = min(100, int((completed / total) * 100))
                count_str = f"{completed}/{total} ({pct}%)"
            else:
                count_str = str(completed)

            sys.stderr.write(f"[{self.prefix}] {stage}: {count_str} - {detail}\n")
            sys.stderr.flush()


# ---------------------------------------------------------------------------
# CLI Argument Parsing & Execution
# ---------------------------------------------------------------------------


def parse_resources_arg(raw_values: Optional[Sequence[str]]) -> Optional[list[str]]:
    """Parse --resources values (comma-separated and/or repeated flags)."""
    if not raw_values:
        return None
    tokens: list[str] = []
    for entry in raw_values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)
    if not tokens:
        return None
    if any(t.lower() == "all" for t in tokens):
        return list(ALL_RESOURCES)

    selected_set = {normalize_resource_name(tok) for tok in tokens}
    return [r for r in ALL_RESOURCES if r in selected_set]


def parse_ignore_fields_arg(raw_values: Optional[Sequence[str]]) -> frozenset[str]:
    """Parse --ignore-fields values (comma-separated and/or repeated flags)."""
    if not raw_values:
        return frozenset()
    fields: set[str] = set()
    for entry in raw_values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                fields.add(cleaned)
    return frozenset(fields)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI ArgumentParser for bigiq_diff.py."""
    parser = argparse.ArgumentParser(
        prog="bigiq_diff.py",
        description=(
            "Compare F5 BIG-IQ firewall policies, rule-lists, rules, address-lists, "
            "port-lists, and managed devices between Old BIG-IQ (v8.3.0) and "
            "New BIG-IQ (v8.4.2.3)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  # Live diff against default customer hosts and save snapshots for offline re-runs\n"
            "  python bigiq_diff.py --insecure --save-snapshots ./snapshots\n\n"
            "  # Re-run offline diff instantly from saved snapshots (filtered to policies & rules)\n"
            "  python bigiq_diff.py --from-snapshots ./snapshots --resources policies,rules\n\n"
            "  # Generate a Markdown report file with CI/automation exit code\n"
            "  python bigiq_diff.py --from-snapshots ./snapshots --format markdown -o diff.md --exit-code\n"
        ),
    )

    target_group = parser.add_argument_group("Target BIG-IQ Hosts")
    target_group.add_argument(
        "--old-host",
        default=None,
        help=f"Old BIG-IQ hostname or URL (env: BIGIQ_OLD_HOST, default: {DEFAULT_OLD_HOST}).",
    )
    target_group.add_argument(
        "--new-host",
        default=None,
        help=f"New BIG-IQ hostname or URL (env: BIGIQ_NEW_HOST, default: {DEFAULT_NEW_HOST}).",
    )

    snap_group = parser.add_argument_group("Offline Snapshots (Scale & Re-Diffing)")
    snap_group.add_argument(
        "--save-snapshots",
        metavar="DIR",
        default=None,
        help="Save live-pulled Old & New snapshots into DIR (old_snapshot.json, new_snapshot.json).",
    )
    snap_group.add_argument(
        "--from-snapshots",
        metavar="DIR",
        default=None,
        help="Run diff offline using old_snapshot.json and new_snapshot.json from DIR.",
    )
    snap_group.add_argument(
        "--old-snapshot",
        metavar="FILE",
        default=None,
        help="Optional explicit Old BIG-IQ snapshot JSON file (use together with --new-snapshot).",
    )
    snap_group.add_argument(
        "--new-snapshot",
        metavar="FILE",
        default=None,
        help="Optional explicit New BIG-IQ snapshot JSON file (use together with --old-snapshot).",
    )

    diff_group = parser.add_argument_group("Scope & Normalization")
    diff_group.add_argument(
        "--resources",
        action="append",
        default=None,
        help=(
            "Comma-separated or repeated resource types to compare "
            "(policies, rule_lists, rules, address_lists, port_lists, managed_devices, or all). "
            "Aliases like rule-lists, address-lists, port-lists, devices are accepted."
        ),
    )
    diff_group.add_argument(
        "--include-raw-fields",
        action="store_true",
        default=False,
        help=(
            "Compare raw API payloads without stripping ephemeral/instance fields "
            "(id, selfLink, generation, lastUpdateMicros, etc.) or resolving UUID links."
        ),
    )
    diff_group.add_argument(
        "--ignore-fields",
        action="append",
        default=None,
        help=(
            "Comma-separated or repeated extra field names or dot-paths to ignore during diffing "
            "(e.g. --ignore-fields description,source.geo)."
        ),
    )
    diff_group.add_argument(
        "--ignore-rule-order",
        action="store_true",
        default=False,
        help="Do not flag firewall rule ordinal position shifts as differences.",
    )

    out_group = parser.add_argument_group("Reporting & Exit Codes")
    out_group.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output report format (default: text).",
    )
    out_group.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        default=None,
        help="Write report output to FILE instead of stdout.",
    )
    out_group.add_argument(
        "--summary-only",
        action="store_true",
        default=False,
        help="Show only the executive summary table (omit per-object diff details).",
    )
    out_group.add_argument(
        "--max-diffs",
        type=int,
        default=0,
        help="Maximum items to print per section in text/markdown output (0 = unlimited).",
    )
    out_group.add_argument(
        "--exit-code",
        action="store_true",
        default=False,
        help="Exit with status 1 if any differences are detected, 0 if identical, 2 on error.",
    )

    add_connection_args(parser)
    return parser


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s [%(name)s] %(message)s",
        stream=sys.stderr,
        force=True,
    )


def _fetch_live_snapshots(
    args: argparse.Namespace,
    selected_resources: Optional[list[str]],
) -> tuple[BigIQSnapshot, BigIQSnapshot]:
    """Authenticate and pull full snapshots from Old and New BIG-IQ hosts."""
    old_host = args.old_host or os.environ.get("BIGIQ_OLD_HOST") or DEFAULT_OLD_HOST
    new_host = args.new_host or os.environ.get("BIGIQ_NEW_HOST") or DEFAULT_NEW_HOST
    prompt = not args.no_prompt

    # Resolve both configs upfront on the main thread before progress lines stream to stderr
    old_cfg = build_config(
        host=old_host,
        role="old",
        label=f"Old {old_host}",
        username=args.old_username or args.username,
        login_provider=args.old_login_provider or args.login_provider,
        insecure=args.insecure,
        ca_bundle=args.ca_bundle,
        connect_timeout=args.connect_timeout,
        read_timeout=args.timeout,
        workers=args.workers,
        page_size=args.page_size,
        prompt=prompt,
    )
    new_cfg = build_config(
        host=new_host,
        role="new",
        label=f"New {new_host}",
        username=args.new_username or args.username,
        login_provider=args.new_login_provider or args.login_provider,
        insecure=args.insecure,
        ca_bundle=args.ca_bundle,
        connect_timeout=args.connect_timeout,
        read_timeout=args.timeout,
        workers=args.workers,
        page_size=args.page_size,
        prompt=prompt,
    )

    if old_cfg.verify_ssl is False:
        sys.stderr.write(
            "WARNING: TLS certificate verification is disabled (--insecure / BIGIQ_INSECURE).\n"
        )
        sys.stderr.flush()

    sys.stderr.write(
        f"Pulling resources from Old BIG-IQ ({old_cfg.display_host}) "
        f"[workers={old_cfg.workers}, page_size={old_cfg.page_size}]...\n"
    )
    sys.stderr.flush()
    old_progress = StderrProgressReporter(f"Old {old_cfg.display_host}")
    with BigIQClient(old_cfg) as old_client:
        old_fetcher = BigIQFetcher(
            old_client,
            workers=old_cfg.workers,
            page_size=old_cfg.page_size,
            progress_cb=old_progress,
        )
        old_snap = old_fetcher.fetch_snapshot(
            resources=selected_resources,
            label=old_cfg.label,
        )
    sys.stderr.write(
        f"Completed Old BIG-IQ ({old_cfg.display_host}) pull in {old_snap.elapsed_seconds:.2f}s.\n"
    )

    sys.stderr.write(
        f"Pulling resources from New BIG-IQ ({new_cfg.display_host}) "
        f"[workers={new_cfg.workers}, page_size={new_cfg.page_size}]...\n"
    )
    sys.stderr.flush()
    new_progress = StderrProgressReporter(f"New {new_cfg.display_host}")
    with BigIQClient(new_cfg) as new_client:
        new_fetcher = BigIQFetcher(
            new_client,
            workers=new_cfg.workers,
            page_size=new_cfg.page_size,
            progress_cb=new_progress,
        )
        new_snap = new_fetcher.fetch_snapshot(
            resources=selected_resources,
            label=new_cfg.label,
        )
    sys.stderr.write(
        f"Completed New BIG-IQ ({new_cfg.display_host}) pull in {new_snap.elapsed_seconds:.2f}s.\n"
    )
    sys.stderr.flush()

    return old_snap, new_snap


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for bigiq_diff.py."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    # Load .env file if explicitly provided or present in cwd
    if args.env_file:
        env_path = Path(args.env_file)
        if not env_path.is_file():
            sys.stderr.write(f"Error: .env file not found: {env_path}\n")
            return 2
        load_dotenv_file(env_path)
    else:
        load_dotenv_file()

    # Validate snapshot flag combinations
    using_pair_dir = bool(args.from_snapshots)
    using_explicit_files = bool(args.old_snapshot or args.new_snapshot)
    if using_pair_dir and using_explicit_files:
        sys.stderr.write(
            "Error: Cannot combine --from-snapshots with --old-snapshot/--new-snapshot.\n"
        )
        return 2
    if using_explicit_files and not (args.old_snapshot and args.new_snapshot):
        sys.stderr.write(
            "Error: Both --old-snapshot and --new-snapshot must be specified together.\n"
        )
        return 2
    if (using_pair_dir or using_explicit_files) and args.save_snapshots:
        sys.stderr.write(
            "Error: --save-snapshots is only used when pulling live data (not with --from-snapshots).\n"
        )
        return 2
    if args.max_diffs < 0:
        sys.stderr.write("Error: --max-diffs must be >= 0.\n")
        return 2

    try:
        selected_resources = parse_resources_arg(args.resources)
        extra_ignored = parse_ignore_fields_arg(args.ignore_fields)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    options = NormalizationOptions(
        include_raw_fields=args.include_raw_fields,
        ignore_fields=extra_ignored,
        ignore_rule_order=args.ignore_rule_order,
    )

    try:
        if using_pair_dir:
            sys.stderr.write(f"Loading snapshots from {args.from_snapshots}...\n")
            sys.stderr.flush()
            old_snap, new_snap = load_snapshot_pair(args.from_snapshots)
            mode = "snapshot"
        elif using_explicit_files:
            sys.stderr.write(
                f"Loading snapshots from {args.old_snapshot} and {args.new_snapshot}...\n"
            )
            sys.stderr.flush()
            old_snap = load_snapshot(args.old_snapshot)
            new_snap = load_snapshot(args.new_snapshot)
            mode = "snapshot"
        else:
            old_snap, new_snap = _fetch_live_snapshots(args, selected_resources)
            mode = "live"
            if args.save_snapshots:
                old_path, new_path = save_snapshot_pair(
                    old_snap, new_snap, args.save_snapshots
                )
                sys.stderr.write(
                    f"Saved snapshots to:\n  Old: {old_path}\n  New: {new_path}\n"
                )
                sys.stderr.flush()
    except (BigIQError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        if args.verbose:
            logger.exception("Fatal error during snapshot acquisition")
        return 2

    report = compare_snapshots(
        old_snap,
        new_snap,
        resources=selected_resources,
        options=options,
        mode=mode,
    )

    if args.format == "json":
        rendered = render_json_report(report)
    elif args.format == "markdown":
        rendered = render_markdown_report(
            report,
            summary_only=args.summary_only,
            max_diffs=args.max_diffs,
        )
    else:
        rendered = render_text_report(
            report,
            summary_only=args.summary_only,
            max_diffs=args.max_diffs,
        )

    if args.output:
        try:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            sys.stderr.write(f"Wrote {args.format} diff report to {out_path}\n")
            sys.stderr.flush()
        except OSError as exc:
            sys.stderr.write(f"Error writing output file {args.output}: {exc}\n")
            return 2
    else:
        sys.stdout.write(rendered)
        sys.stdout.flush()

    if args.exit_code and report.has_differences:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
