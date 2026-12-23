# os-daed — Native OPNsense (FreeBSD 15.1) Rust DAED Plugin

[简体中文](README.md) | **English**

`os-daed` integrates **Rust DAED** natively into **OPNsense (FreeBSD 15.1 / OPNsense 26.7+)** using **PF kernel direct bypass** and a high-throughput **FreeBSD TUN (`kqueue` + `smoltcp`)** data plane — enabling either a single-box **OPNsense All-in-One transparent proxy router** (replacing sidecar Linux `daed` VMs) or a clean, reproducible standalone OPNsense plugin.

---

## Highlights (`v3.14.0`)

- **Static Rule Conflict Linter (`daed_lint.py`)**: Automatically catches DNS/routing asymmetry (preventing PF `<daed_route4>` hijacking), rules shadowed by an earlier `geosite:cn` match, and overseas App Store subscription/billing split-brain.
- **Route Tracer 2.0 & LAN DoH/DoT Bypass Detection**: Distinguishes router-host DNS cache from managed-client overseas DNS resolution to eliminate false-positive PF bypass verdicts, and flags LAN devices bypassing transparent DNS via external DoH/DoT (`853/443`) across **13 diagnostic checks**.
- **Seamless OPNsense SSO & No-Cache API**: Automatically mints a short-lived same-origin session token for the embedded console and disables proxy caching on `/daed-ui/api`.
- **Native OPNsense 26.7 Dashboard Widget & Health API**: Add the native **Rust DAED** widget right on the OPNsense lobby dashboard (`/api/daed/service/health`, zero heavy scans) with `syslog` alerting from the fail-open watchdog.
- **Surgical Stale WAN PF State Sweep**: Automatically cleans leaked un-NATted outbound RFC1918 WAN states (`pfctl -k id`) and retired PPPoE WAN IP states on `bootup`/`newwanip` without ever flushing global PF states, backed by the 11th diagnostic check (**WAN State Hygiene**).
- **4-Layer End-to-End Route Tracer**: Enter any domain or IPv4 in **Diagnostics** for a read-only trace across **Client Scope → DNS Policy & A Record → PF Kernel Bypass → DAED Routing Rule**.
- **Native FreeBSD Data Plane (`x86-64-v2` universal)**: Runs directly on OPNsense with zero sidecar VM and zero one-arm hairpinning. Uses `kqueue`, 64-shard `smoltcp` TCP stacks, adaptive receive windows, bounded async TX worker, and PF `<daed_direct>` / `<daed_route4>` kernel bypass tables.
- **No-SSH Safe Hot-Upgrade & Instant Rollback**:
  - Upload a `.pkg` directly from your browser, check HTTPS GitHub Releases / custom static `pkg(8)` repos with strict **SHA-256 verification**, or stage a local `/tmp/*.pkg`.
  - Automatically archives the live package (`pkg create`) and takes an online `sqlite3.backup()` snapshot of `daed.db`, then installs via `pkg add -I -f` **without restarting OPNsense WebGUI or flushing global PF states**.
  - Runs an independent **180-second rollback watchdog**; if unconfirmed or readiness/PF verification fails, rolls back automatically while preserving your live `daed.db`. Supports selecting any archived version from a dropdown for one-click rollback.
- **Visual LAN Host Picker & Admin Lockout Protection**:
  - Automatically discovers LAN IPv4 hosts from FreeBSD ARP, Kea DHCPv4, ISC `dhcpd`, and OPNsense `config.xml` static mappings.
  - Highlights your **current admin browser IP** (`This Device`), warns before pulling your management session into an untested scope, and provides a one-click **Exclude This Device** shortcut alongside 60-second scope trials.
- **Smooth Linux `daed` Migration & Local Unbound Loop Guard**:
  - Import your existing Linux `.dae` or `.json` backup directly in the console; one click in **General** adapts Linux NIC names (`eth*`, `ens*`, `br-*`, `pppoe-*`) to your OPNsense interfaces while leaving nodes, subscriptions, DNS, and routing rules untouched.
  - Built-in **10-point Diagnostics** includes **Local Unbound Coordination** to detect circular DNS forwarding loops between OPNsense Unbound and DAED.
- **Resilient Outbound H2 & XHTTP Pooling**: Immediately retires stalled or connection-errored HTTP/2 and XHTTP `xmux` physical carriers under lossy transpacific links using standard RFC 9113 semantics.
- **Bilingual UI (English / Simplified Chinese) & First-Time Guide**: Automatically switches the outer OPNsense interface to English on non-Chinese OPNsense installations, with a dismissible 3-step onboarding checklist on first setup.
- **Cross-Platform Static FreeBSD `pkg(8)` v2 Repo Generator**: Generate ready-to-host FreeBSD `pkg` repositories (`meta.pkg`, `packagesite.pkg`, `data.pkg`, `os-daed.conf`, `SHA256SUMS`) with pure Python stdlib on Windows, Linux, or FreeBSD.

---

## Quick Start

### 1. Install on OPNsense

**Option A — First-time install from `.pkg`**
```sh
pkg add -f os-daed-3.12.0.pkg
pkg info os-daed
```

**Option B — Subscribe to a static `pkg(8)` repository**
```sh
fetch -o /usr/local/etc/pkg/repos/os-daed.conf https://<your-repo-host>/os-daed.conf
pkg update -r os-daed
pkg install -r os-daed os-daed
```

**Option C — Upgrade an existing live router (Recommended, Zero WebGUI Reload)**
Open **Services → Rust DAED → Diagnostics → Safe Upgrade & Rollback**:
1. Click **Upload .pkg** (or **Check Updates** → **Download & Verify**);
2. Click **Preflight & Trial (180s)**;
3. Verify connectivity on managed devices and click **Confirm Upgrade** within 180 seconds (otherwise it auto-rolls back cleanly).

### 2. First-Time Safe Rollout (3 Steps)
1. **Console Setup**: Open **Services → Rust DAED → Overview** (default scope is **Observe Only** — zero impact on LAN traffic), create your console account, and import subscriptions or a Linux `.dae`/`.json` backup.
2. **Verify Interfaces & Unbound**: Open **General** to verify managed LAN interfaces (if migrating from Linux `daed`, click **Adapt to OPNsense Interfaces**), and open **Diagnostics** to confirm all 10 checks pass (including **Local Unbound Coordination**).
3. **Exclude Admin Host & Run 60s Trial**: In **General → Interception Scope**, click **Exclude This Device** to keep your management PC on the existing gateway, switch to **Selected Hosts** or **All LAN**, click **Preflight & Trial**, test new connections, and click **Confirm Scope**.

### 3. Clean Uninstall
```sh
# Stops daemon, flushes the `daed` PF anchor, and preserves /usr/local/etc/daed/daed.db
pkg delete -y os-daed
```

---

## Build, Static Repo & Verification

```sh
# 1. Run all Python unit & boundary tests (PF, upgrade/rollback, host discovery, migration, repo)
python3 -m unittest discover -s tests -p "test_*.py" -v

# 2. Optional: run Playwright browser regressions (light/dark, bilingual, mobile 312px..desktop)
python3 tests/console_browser.py
python3 tests/console_features.py
python3 tests/console_chinaroute.py
python3 tests/console_import.py
python3 tests/console_latency.py

# 3. Build a reproducible FreeBSD .pkg (supply daed-freebsd-amd64 & daed-web.tar.gz)
SOURCE_DATE_EPOCH=1798012800 python3 scripts/build-opnsense-pkg.py

# 4. Generate a static FreeBSD pkg(8) v2 repository + client os-daed.conf + SHA256SUMS
python3 scripts/build-pkg-repo.py os-daed-3.12.0.pkg --out dist/pkg-repo --base-url https://example.invalid/os-daed

# 5. Dry-run manifest verification without compiled binary/web assets
python3 scripts/build-opnsense-pkg.py --skip-binary --skip-web --out os-daed-dryrun.pkg
```

---

## Troubleshooting Cheat Sheet

| Symptom | Where to Check | Quick Action |
| :--- | :--- | :--- |
| Want to test safely without touching admin PC | **General → Interception Scope** | Click **Exclude This Device** (`This Device` badge) before running the 60s trial |
| Migrated from Linux `daed` and interface fails | **General → Check Linux Migration** | Click **Adapt to OPNsense Interfaces** (auto-backs up `daed.db`) |
| DNS loops or timeouts with OPNsense Unbound | **Diagnostics → Local Unbound Coordination** | Ensure DAED upstream and Unbound Query Forwarding do not point at each other |
| 10GbE / ConnectX throughput stutter | **General → 10GbE LRO / TOE Guard** | Enable LRO/TOE disable guard; verify `LRO OFF` in **Diagnostics → NICs** |
| Need instant downgrade after an upgrade | **Diagnostics → Safe Upgrade & Rollback** | Pick any archived `.pkg` from the dropdown and click **Rollback** (`daed.db` preserved) |

---

## Documentation Index

- [3.14.0 Static Rule Conflict Linter, Route Tracer 2.0 & DoH/DoT Detector (ZH)](docs/release-3.14.0.md)
- [3.13.0 Native Dashboard Widget, Stale WAN State Sweep & Route Tracer (ZH)](docs/release-3.13.0.md)
- [3.12.0 No-SSH Upgrade Loop, LAN Host Picker & Verification Report (ZH)](docs/release-3.12.0.md)
- [All-in-One Migration, Safe Hot-Upgrade & Static pkg Repo Guide (ZH)](docs/all-in-one-and-upgrade-3.11.0.md)
- [3.10.0 Multi-Core TX Worker & Queue Performance (ZH)](docs/performance-3.10.0.md)
- [FreeBSD TUN vs Linux TCX/Netkit Architecture (ZH)](docs/datapath.md)
- [Current Status & Verification Matrix (ZH)](STATUS.md)
