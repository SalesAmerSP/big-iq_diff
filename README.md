# F5 BIG-IQ Migration Counts & Diff Toolkit

A production-grade Python toolkit built for F5 Solutions Engineers to validate and audit F5 BIG-IQ Centralized Management migrations — specifically comparing:

- **Old BIG-IQ:** `hxbigiq-as-1p` (v8.3.0)
- **New BIG-IQ:** `bigiq02-d.ashburn` (v8.4.2.3)

It provides two CLI tools backed by a shared, high-performance BIG-IQ REST API client (`bigiq_client/`):

1. **`bigiq_counts.py`** — Fast object count inventory and side-by-side Old vs. New comparison report (using OData `$top=1&$select=id` + `totalItems` with bounded concurrency for nested firewall rules).
2. **`bigiq_diff.py`** — Full configuration diff comparing Old vs. New across all 6 resource types with cross-instance UUID reference resolution, rule-order drift detection, and offline JSON snapshot support for large deployments.

---

## Covered Resource Types & Verified Endpoints

All endpoints are verified against F5 BIG-IQ Centralized Management v8.3.0 and v8.4.x REST APIs (see [docs/bigiq_api_spec.md](docs/bigiq_api_spec.md) for full schemas, auth details, and F5 references):

| # | Resource Type | BIG-IQ REST API Endpoint |
| :-: | :--- | :--- |
| 1 | **Firewall Policies** | `GET /mgmt/cm/firewall/working-config/policies` |
| 2 | **Firewall Rule-Lists** | `GET /mgmt/cm/firewall/working-config/rule-lists` |
| 3 | **Firewall Rules** | Nested sub-collections (no global `/rules` endpoint exists):<br>• `GET /mgmt/cm/firewall/working-config/policies/{id}/rules`<br>• `GET /mgmt/cm/firewall/working-config/rule-lists/{id}/rules` |
| 4 | **Firewall Address-Lists** | `GET /mgmt/cm/firewall/working-config/address-lists` |
| 5 | **Firewall Port-Lists** | `GET /mgmt/cm/firewall/working-config/port-lists` |
| 6 | **Managed Devices** | `GET /mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices` |

BIG-IQ software version and host metadata are queried via `GET /mgmt/shared/identified-devices/config/device-info`.

---

## Quick Start & Installation

Requires **Python 3.9+** (tested on Python 3.14).

```bash
# 1. Create and activate a virtual environment (if not already present)
python3 -m venv .venv
source .venv/bin/activate

# 2. Install runtime dependencies (requests, urllib3)
pip install -r requirements.txt

# Optional: install dev/test dependencies (pytest)
pip install -e ".[dev]"
```

You can also invoke scripts directly via `.venv/bin/python` without activating the environment.

---

## Configuration, Authentication & TLS

### Credentials & `.env` Workflow

Copy `.env.example` to `.env` (never commit `.env` with real credentials):

```bash
cp .env.example .env
```

Credential resolution follows strict precedence:
1. **CLI flags** (`-u/--username`, `--old-username`, `--new-username`, `--login-provider`, etc.)
2. **Role-specific environment variables** (`BIGIQ_OLD_USERNAME`, `BIGIQ_OLD_PASSWORD`, `BIGIQ_OLD_LOGIN_PROVIDER`, `BIGIQ_NEW_*`)
3. **Shared environment variables** (`BIGIQ_USERNAME`, `BIGIQ_PASSWORD`, `BIGIQ_LOGIN_PROVIDER`)
4. **Interactive prompt fallback** (`input()` / `getpass.getpass()`, disabled with `--no-prompt`)

Key `.env` variables (see `.env.example` for the full list):
- `BIGIQ_OLD_HOST=hxbigiq-as-1p`
- `BIGIQ_NEW_HOST=bigiq02-d.ashburn`
- `BIGIQ_USERNAME=admin`
- `BIGIQ_PASSWORD=`
- `BIGIQ_LOGIN_PROVIDER=` *(leave blank for local BIG-IQ accounts)*
- `BIGIQ_CA_BUNDLE=` / `BIGIQ_INSECURE=false`
- `BIGIQ_WORKERS=8` / `BIGIQ_PAGE_SIZE=200` / `BIGIQ_TIMEOUT=60` / `BIGIQ_CONNECT_TIMEOUT=10`

### BIG-IQ Authentication & Token Refresh

- **Local vs. External Accounts:** `loginProviderName` is **omitted by default** when `--login-provider` / `BIGIQ_LOGIN_PROVIDER` is unset, allowing BIG-IQ to use its native local provider. For external providers (LDAP, Active Directory, RADIUS, TACACS+), pass `--login-provider <provider-name>` (matching BIG-IQ System > User Management > Authentication Providers).
- **Automatic Long-Pull Token Handling:** Per **F5 KB K04452074**, BIG-IQ access tokens expire strictly after **5 minutes (300s)** and cannot be extended via PATCH; refresh tokens last **10 hours (36,000s)**. `bigiq_client` automatically tracks token expiration, proactively refreshes via `POST /mgmt/shared/authn/exchange`, handles concurrent `401` (`invalid registered claims`) responses under a thread lock, and transparently falls back to full `POST /mgmt/shared/authn/login` if the 10-hour refresh window expires.

### TLS / SSL Verification

TLS certificate verification is **enabled by default**:
- **Recommended:** `--ca-bundle /path/to/corp-ca.pem` (or `BIGIQ_CA_BUNDLE`)
- **Lab / Self-signed certs:** `-k` / `--insecure` (logs a clear warning and disables TLS verification)

---

## Script 1: `bigiq_counts.py` — Fast Resource Counts

Gathers total counts for all 6 resource types (with an explicit breakdown of **Policy Rules** vs. **Rule-List Rules** under **Firewall Rules (Total)**) and outputs a clean, aligned report. Progress is streamed to `stderr` so `stdout` stays clean for redirection or piping.

### Common Usage Examples

```bash
# Side-by-side comparison of Old (hxbigiq-as-1p) vs New (bigiq02-d.ashburn)
.venv/bin/python bigiq_counts.py -u admin --ca-bundle /path/to/ca.pem

# Compare with self-signed certs + per-policy / per-rule-list rule count breakdown
.venv/bin/python bigiq_counts.py -u admin -k --per-parent

# Single BIG-IQ inventory count
.venv/bin/python bigiq_counts.py --host hxbigiq-as-1p -u admin -k
.venv/bin/python bigiq_counts.py --old-only -u admin -k
.venv/bin/python bigiq_counts.py --new-only -u admin -k

# Export Markdown, JSON, or CSV reports to a file
.venv/bin/python bigiq_counts.py -u admin -k -f markdown -o migration_counts.md
.venv/bin/python bigiq_counts.py -u admin -k -f json -o migration_counts.json
.venv/bin/python bigiq_counts.py -u admin -k -f csv -o migration_counts.csv

# Offline counts from previously saved snapshots (instant, zero API calls)
.venv/bin/python bigiq_counts.py --from-snapshots ./snapshots --per-parent
.venv/bin/python bigiq_counts.py --from-snapshot ./snapshots/old_snapshot.json -f table
```

### Key CLI Options (`bigiq_counts.py`)

| Flag | Description |
| :--- | :--- |
| `--host <host>` | Count a single BIG-IQ host |
| `--old-host <host>` / `--new-host <host>` | Override Old (`hxbigiq-as-1p`) / New (`bigiq02-d.ashburn`) hosts |
| `--old-only` / `--new-only` | Count only the Old or New BIG-IQ host |
| `--from-snapshots <dir>` | Load `old_snapshot.json` and `new_snapshot.json` offline |
| `--from-snapshot <file>` | Load a single snapshot JSON file offline |
| `--old-snapshot <file>` / `--new-snapshot <file>` | Load explicit Old and New snapshot files |
| `-f, --format {table,markdown,json,csv}` | Output format (default: `table`) |
| `-o, --output <file>` | Write report to file instead of `stdout` |
| `--per-parent` | Include per-policy and per-rule-list rule count tables (discrepancies sorted first) |
| `--ascii` | Use plain ASCII box characters instead of Unicode |
| `-q, --quiet` | Suppress live progress messages on `stderr` |
| `--exit-code` | Exit `0` if counts match, `2` if any drift exists, `1` on errors |
| `--fail-on-error` | Exit `1` if any partial collection/parent errors occurred |

---

## Script 2: `bigiq_diff.py` — Migration Configuration Diff

Pulls all 6 resource types from Old (`hxbigiq-as-1p`, v8.3.0) and New (`bigiq02-d.ashburn`, v8.4.2.3), normalizes instance-local noise, and reports:
- **Executive Summary Table** (Old count, New count, Missing on New, Missing on Old, Modified, Identical, Status)
- **Missing on New** (present on Old BIG-IQ, absent on New BIG-IQ)
- **Missing on Old** (present on New BIG-IQ, absent on Old BIG-IQ)
- **Modified Objects** (field-level `before -> after` diffs, compact `-removed / +added` set deltas, and firewall rule `[ORDER]` / `[ATTRS]` / `[ORDER + ATTRS]` badges)

### Recommended Workflow for Large Customer Deployments

Pull both BIG-IQ instances **once** and save offline snapshots, then re-run diffs, format exports, or targeted resource filters instantaneously without re-querying the live BIG-IQ APIs:

```bash
# Step 1: Pull live data once, save snapshots, and write a full Markdown report
.venv/bin/python bigiq_diff.py -u admin -k \
  --save-snapshots ./snapshots \
  --format markdown \
  --output migration_diff.md

# Step 2: Re-run offline diffs instantly (e.g., rules & policies only, or JSON for automation)
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --resources policies,rules
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --format json -o migration_diff.json
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --summary-only

# Step 3: Also generate counts offline from the same snapshot directory
.venv/bin/python bigiq_counts.py --from-snapshots ./snapshots --per-parent
```

### Additional Examples

```bash
# Live diff with custom CA bundle and tuned concurrency/page size
.venv/bin/python bigiq_diff.py -u admin --ca-bundle /path/to/ca.pem --workers 6 --page-size 200

# Use separate credentials / LDAP provider on New BIG-IQ
.venv/bin/python bigiq_diff.py \
  --old-username admin \
  --new-username netops --new-login-provider corp-ldap \
  -k --save-snapshots ./snapshots

# Ignore additional custom fields or rule ordering changes
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --ignore-fields description,source.vlans
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --ignore-rule-order

# CI / Automation exit code mode (0 = identical, 1 = drift found, 2 = error)
.venv/bin/python bigiq_diff.py --from-snapshots ./snapshots --exit-code
```

### Smart Cross-Version Normalization (v8.3.0 vs. v8.4.2.3)

To highlight **real configuration drift** instead of cross-instance UUID noise, `bigiq_diff.py` automatically:
- **Matches objects semantically:** `fullPath` (fallback `/{partition}/{name}`) for policies, rule-lists, address-lists, and port-lists; `(parent_type, parent_full_path, rule_name)` for firewall rules; and `hostname` (fallback `managementAddress` / `address`) for managed devices regardless of differing `machineId`/`uuid`.
- **Strips ephemeral/instance-local fields** by default (`id`, `uuid`, `selfLink`, `machineId`, `trustDomainGuid`, `ownerMachineId`, `groupName`, `generation`, `lastUpdateMicros`, timestamp fields, `kind`, `isSubcollection`, `restFrameworkVersion`, `rulesReference`, volatile device telemetry) and empty optional defaults (`null`, `""`, `[]`, `{}`). Use `--include-raw-fields` to inspect raw fields or `--ignore-fields` to ignore additional fields/dot-paths.
- **Resolves UUID reference links:** Builds a per-BIG-IQ UUID lookup map (`snapshot.build_uuid_map()`) so `ruleListReference`, `addressListReferences`, `portListReferences`, and `deviceReference` links are compared by canonical human-readable paths (e.g., `/Common/corp_internal_nets`) instead of instance-specific UUIDs.
- **Respects order semantics:** Preserves strict evaluation order (`position`) for firewall rules (flagging per-parent rule ordering shifts) while sorting order-insensitive sets (`addresses`, `addressRanges`, `addressListReferences`, `ports`, `portRanges`, `portListReferences`, `fqdns`, `geo`, `vlans`, `icmp`).

### Key CLI Options (`bigiq_diff.py`)

| Flag | Description |
| :--- | :--- |
| `--old-host <host>` / `--new-host <host>` | Override Old (`hxbigiq-as-1p`) / New (`bigiq02-d.ashburn`) hosts |
| `--save-snapshots <dir>` | Save pulled live data to `<dir>/old_snapshot.json` and `new_snapshot.json` |
| `--from-snapshots <dir>` | Load snapshot pair from `<dir>` offline |
| `--old-snapshot <file>` / `--new-snapshot <file>` | Load explicit Old and New snapshot JSON files |
| `--resources <list>` | Filter resources (comma-separated or repeatable: `policies`, `rule_lists`, `rules`, `address_lists`, `port_lists`, `managed_devices`, `all`, plus hyphenated aliases) |
| `--include-raw-fields` | Disable default ephemeral field stripping |
| `--ignore-fields <list>` | Additional field names or dot-paths to ignore |
| `--ignore-rule-order` | Suppress rule-order position diffs |
| `--format {text,markdown,json}` | Output format (default: `text`) |
| `-o, --output <file>` | Write report to file instead of `stdout` |
| `--summary-only` | Show only the executive summary table |
| `--max-diffs <N>` | Limit displayed modified/missing items per section |
| `--exit-code` | Exit `0` identical, `1` drift detected, `2` error |

---

## Performance & Large-Dataset Tuning

Both tools share connection/performance flags via `add_connection_args`:

| Flag | Default | Guidance |
| :--- | :---: | :--- |
| `--workers` | `8` | Concurrent threads for nested `/rules` calls. Keep in `4–10` range on production BIG-IQ to stay safely within Apache `httpd` `max-clients` and `restjavad` JVM heap limits (a warning is logged if `> 16`). |
| `--page-size` | `200` | OData `$top` page size for full pulls. Lower to `50–100` if objects are very large or BIG-IQ memory is constrained. |
| `--timeout` | `60` | Per-request HTTP read timeout in seconds. |
| `--connect-timeout` | `10` | TCP/TLS connection timeout in seconds. |

- **Automatic retries:** Transient HTTP `429`, `500`, `502`, `503`, `504` and network/timeout errors are retried with exponential backoff + jitter (honoring `Retry-After` headers).
- **No `expandSubcollections=true`:** Nested rules are fetched via bounded-concurrency pagination per parent rather than giant unpaginated expansions that can trigger `restjavad` OOM errors.

---

## Troubleshooting

| Symptom | Likely Cause & Fix |
| :--- | :--- |
| `loginProviderName is invalid` during login | Remove `--login-provider` / leave `BIGIQ_LOGIN_PROVIDER` blank for local accounts, or verify the exact provider name via `GET /mgmt/cm/system/authn/providers/login` for LDAP/RADIUS/AD accounts. |
| `401 Unauthorized` / `invalid registered claims` | Access tokens expire every 5 minutes on BIG-IQ. `bigiq_client` automatically refreshes via `/mgmt/shared/authn/exchange` and re-logs in if needed; run with `-v` to inspect auth refresh logs. |
| `SSLCertVerificationError` | Pass your enterprise CA chain via `--ca-bundle /path/to/ca.pem`, or use `-k/--insecure` for self-signed lab certificates. |
| `502` / `503` / `429` or slow responses on huge BIG-IQ | Lower concurrency (`--workers 4`) and page size (`--page-size 100`), increase `--timeout 120`, and save snapshots with `--save-snapshots ./snapshots` so subsequent diffs run offline. |
| `PARTIAL` status in `bigiq_counts.py` | One or more individual policy/rule-list `/rules` sub-queries failed while the rest succeeded. Inspect the **Warnings / Errors** section at the bottom of the report and re-run with `-v` for details. |

---

## Running Tests

The test suite runs entirely offline using a realistic local mock BIG-IQ HTTP server simulating both **BIG-IQ v8.3.0** and **BIG-IQ v8.4.2.3** (including JWT auth, 401 token refresh/re-login, multi-page `$top`/`$skip` pagination, 429/503 retries, concurrent nested rule pulls, snapshot persistence, and CLI end-to-end reports):

```bash
.venv/bin/pytest -v
```

Verified result: **35 passed, 0 failed**.

---

## Project Structure

```text
big-iq_diff/
├── bigiq_client/           # Shared BIG-IQ REST API client package
│   ├── __init__.py
│   ├── config.py           # CLI args, .env loader, credentials, TLS config
│   ├── client.py           # Session pooling, JWT auth/refresh, retries, OData pagination
│   ├── fetchers.py         # Fast counts, concurrent nested rule fetchers, JSON snapshots
│   └── models.py           # Typed models for all 6 resources + UUID map builder
├── bigiq_counts.py         # CLI tool: fast counts & side-by-side comparison report
├── bigiq_diff.py           # CLI tool: full normalized migration diff & snapshot manager
├── docs/
│   └── bigiq_api_spec.md   # Verified BIG-IQ 8.3.0 & 8.4.2.3 REST API specification
├── tests/                  # Pytest suite + local mock BIG-IQ 8.3.0 / 8.4.2.3 servers
├── .env.example            # Environment variable template
├── requirements.txt        # Runtime dependencies
├── pyproject.toml          # Project & pytest configuration
└── README.md               # This file
```
