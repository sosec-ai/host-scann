# HostScan Console (`system-vuln-scanner`)

## What this project is

A **local host security assessment tool** with a web dashboard. It runs **on the machine where you start it** and performs read-only checks (ports, listening services, SSH config hints, kernel/sysctl posture, etc.). The UI is **inspired by** professional scanners (sidebar, templates, vulnerability table, policies) but this is **not** Nessus/Tenable and does not use their plugins or feeds.

A second integration connects to the **NIST National Vulnerability Database (NVD)** so you can look up **real CVE records and official CVSS** by CVE ID or keyword—separate from the local scan findings.

**Typical use:** quick posture review of a Linux workstation or server you control, plus manual CVE research via NVD.

---

## What is implemented (done)

### Core scanning

- **Templates:** `full`, `quick`, `network`, `compliance`—each runs a defined subset of modules (port probe, `ss` listeners, SSH/filesystem checks, system posture).
- **Policy:** configurable port-scan bind address, whether to include informational severity, max saved scans on disk, default template.
- **Persistence:** scan history stored under XDG data dir (`~/.local/share/hostscan`) or `HOSTSCAN_DATA_DIR`.
- **API:** FastAPI routes for templates, policy, scans CRUD, and `POST /api/scan` with `{ template, persist }`.

### Web UI

- **Scan results:** sortable table (plugin-style id, severity, name, family, local CVSS estimate), severity filters, row expand for synopsis/solution/evidence, JSON export.
- **My Scans:** list/open/delete saved scans.
- **Scan Templates:** cards with module lists; “Use template” selects the toolbar template.
- **Plugin families:** static descriptions of local scanner modules.
- **Policies:** form to load/save policy (GET/PUT `/api/policy`).
- **CVE / NVD:** lookup by CVE ID, keyword search, detail view with official CVSS when NVD provides it; optional `NVD_API_KEY` for higher API rate limits.

### NVD integration

- `GET /api/nvd/status`, `/api/nvd/cve/{id}`, `/api/nvd/search`
- Client-side rate limiting to respect NVD public limits.

---

## What is not done / limitations

- **No authenticated or remote network scanning** like a full enterprise scanner; loopback (or configured bind) port checks and local OS reads only.
- **No automatic CVE assignment** for findings: local checks do not map to CVEs unless you correlate them yourself or use **CVE / NVD** manually.
- **“CVSS (est.)” in the results table** is a **severity mapping**, not NVD/OSV official scores.
- **No exploit DB, EPSS, or vendor advisories** wired in—only NVD for CVE/CVSS text lookup.
- **Plugin families / templates** in the sidebar are partly **static** (families metadata; templates are code-defined, not user-authored files).
- **Single-user / single-process:** no multi-tenant auth or distributed workers.

---

## Next plans to implement (suggested roadmap)

Ordered roughly by impact vs. effort:

1. **CVE hints on findings**  
   - Parse CVE IDs from titles/descriptions (regex) and show “Lookup on NVD” links, or optional batch NVD enrich (rate-limited).

2. **Software inventory + OSV (optional)**  
   - Detect installed packages (e.g. `dpkg`/`rpm` or language lockfiles) and query **OSV** for known CVEs—still local, complementary to NVD.

3. **Export formats**  
   - CSV and SARIF for CI/integration.

4. **Scan scheduling & CLI**  
   - Cron-friendly CLI (`hostscan run --template full --output report.json`) and optional periodic scans from the UI.

5. **Stronger checks (still local)**  
   - Sudoers hints, world-writable files in sensitive paths, container socket exposure, firewall rule summary where readable.

6. **Tests & packaging**  
   - Pytest for NVD client parsing (fixtures), engine template selection, and CI workflow.

7. **Documentation**  
   - Keep this file updated as features land; optional architecture diagram in-repo if the codebase grows.

---

## How to run

```bash
cd system-vuln-scanner
pip install -e .   # or: pip install fastapi uvicorn pydantic
export PYTHONPATH=src
python -m system_vuln_scanner --host 127.0.0.1 --port 8765
```

Optional:

```bash
export NVD_API_KEY="..."           # NVD API key (higher rate limits)
export HOSTSCAN_DATA_DIR="..."    # override scan storage directory
```

Open `http://127.0.0.1:8765`.

---

## Legal / attribution

- **NVD** data is subject to [NIST’s terms](https://nvd.nist.gov/general/termsofuse); this project only queries the public API.
- Not affiliated with Tenable, Nessus, or other commercial scanner vendors.
