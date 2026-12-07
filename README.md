<div align="center">

<img src="assets/logo.svg" alt="LogSieve v1.0.0 - Dark SOC Threat Hunting & Digital Forensics Engine" width="820" />

### High-Speed Threat Hunting &amp; Digital Forensics Log Analyzer

Zero-dependency Python 3.9+ streaming log analyzer, multi-stage attack correlator, STIX 2.1 exporter, and hardened localhost Dark SOC Workbench by **GloSecLab** (`Ro0t_GSL`).

[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](https://www.python.org/)
[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](pyproject.toml)
[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](logsieve/hunters/mitre.py)
[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](logsieve/io/report_exporter.py)
[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](tests/)
[<p align="center">
  <img src="assets/badges/python.svg" alt="Python 3.9+">
  <img src="assets/badges/dependencies.svg" alt="Zero Dependencies">
  <img src="assets/badges/mitre.svg" alt="MITRE ATT&CK">
  <img src="assets/badges/stix.svg" alt="STIX 2.1">
  <img src="assets/badges/tests.svg" alt="Tests 20/20 Passing">
  <img src="assets/badges/vendor.svg" alt="Vendor GloSecLab">
</p>
](https://github.com/gloseclab-dev/logsieve)

</div>

---

## Screenshots Gallery

<p align="center">
  <strong>Interactive Dark SOC Threat Hunting Workbench (<code>127.0.0.1:8877</code>)</strong><br />
  <em>Click-to-browse &amp; drag-and-drop ingestion, live SSE telemetry, KPI cards, attack spike timeline, and risk-ranked attacker table.</em><br /><br />
  <img src="assets/soc-dashboard.png" alt="LogSieve Dark SOC Workbench" width="92%" />
</p>

<p align="center">
  <strong>CLI Threat Hunting &amp; Multi-Stage Attack Correlation</strong><br />
  <em>Chronological attack chain reconstruction, MITRE ATT&amp;CK tagging, risk scoring (0–100), and STIX 2.1 export.</em><br /><br />
  <img src="assets/cli-hunt.png" alt="LogSieve CLI Multi-Stage Attack Correlation" width="88%" />
</p>

---

## Key Capabilities

- **Zero-Memory-Bloat `.gz` &amp; Plain-Text Streaming:** Generator-based ingestion (`gzip.open` and line-by-line file streaming) processes multi-gigabyte logs and recursive directories without exhausting RAM.
- **Automatic Log Format Detection:** Samples initial lines to classify **Nginx**, **Apache** (Common &amp; Combined), **Linux `auth.log` / `secure`** (SSH &amp; `sudo`), and **JSON / NDJSON** with malformed-line tolerance.
- **Iterative URL Decoding &amp; Threat Hunting:** Multi-pass URL decoding uncovers obfuscated indicators across **SQLi**, **XSS**, **LFI / Path Traversal**, **RCE / Log4Shell JNDI**, **WebShells**, **Brute-Force**, and **Sensitive File Recon** (`/.env`, `/.git`, backups).
- **Behavioral Anomaly &amp; Burst Detection:** Flags `401/403/404` scanning bursts, single-IP `5xx` server error spikes, SSH/web brute-force bursts, post-failure SSH logins, and automated scanner User-Agents (`sqlmap`, `nikto`, `ffuf`, `masscan`, `curl`).
- **Multi-Stage Attack Chain Correlation:** Groups events chronologically per `src_ip` to reconstruct kill-chain progression (`Recon -> Exploit Attempt -> 200 OK Post-Exploit`) and compute a bounded `0–100` risk score.
- **MITRE ATT&amp;CK &amp; Multi-Format Reporting:** Maps detections to `T1190`, `T1110`, `T1059`, `T1505.003`, and `T1595`, persists investigations in **SQLite**, and exports **JSON**, **CSV**, **STIX 2.1**, and **Markdown** incident reports.
- **Hardened Localhost Dark SOC Workbench (`--web`):** Zero external JS/CSS CDNs, strict `127.0.0.1` binding, `Host`-header DNS-rebinding validation, per-session cryptographic `X-LogSieve-Token` enforcement, CSP headers, `textContent`-only DOM rendering, drag-and-drop file upload (`.gz` supported), live SSE streaming, and SQLite history switching.

---

## Architecture

```mermaid
flowchart LR
    A["Log Streams (.log, .gz, dirs, UI Dropzone)"] --> B["Streaming Parsers &amp; Auto-Detector (Nginx, Apache, Auth, JSONL)"]
    B --> C["Threat Hunters &amp; Anomaly Engine (Rules, URL Decode, Bursts)"]
    C --> D["Per-IP Chronological Correlator (Attack Chains, 0-100 Score, MITRE)"]
    D --> E["SQLite TimelineDB (~/.logsieve/investigations.db)"]
    D --> F["Report Exporters (JSON, CSV, STIX 2.1, Markdown)"]
    D --> G["Hardened Dark SOC UI (127.0.0.1 + SSE + Token Auth)"]
```

---

## Quickstart

### Installation

```bash
git clone https://github.com/gloseclab-dev/logsieve.git
cd logsieve
pip install -e .
```

### Common Workflows

```bash
# Stream a gzipped Nginx access log and print Dark SOC summary
logsieve -f access.log.gz --hunt all --min-score 30

# Recursively ingest a log directory and export a STIX 2.1 bundle
logsieve -d /var/log/nginx --format auto --export stix -o report.stix.json

# Focus on a single source IP in auth.log and write a Markdown incident report
logsieve -f auth.log --ip 198.51.100.77 --export md -o incident.md

# Launch the hardened Dark SOC Workbench in standalone mode (or preloaded with -f)
logsieve --web --web-port 8877
logsieve -f access.log.gz --web --no-browser
```

---

## CLI Reference

| Flag | Default | Description |
|---|---|---|
| `-f`, `--file` | `None` | Path to a single log file (plain text or `.gz` compressed). |
| `-d`, `--dir` | `None` | Directory of log files to ingest recursively. |
| `--format` | `auto` | Force log parser (`auto`, `nginx`, `apache`, `auth`, `jsonl`). |
| `--hunt` | `all` | Filter findings by category (`all`, `sqli`, `xss`, `lfi`, `rce`, `bruteforce`, `recon`, `webshell`). |
| `--min-score` | `30` | Minimum attacker risk score threshold (`0–100`). |
| `--ip` | `None` | Focus the investigation on a specific source IP address. |
| `--web` | `False` | Launch the hardened localhost Dark SOC Threat Hunting Workbench. |
| `--web-port` | `8877` | Port for the localhost Dark SOC Workbench (`127.0.0.1`). |
| `--no-browser` | `False` | Do not automatically open the web browser when `--web` is set. |
| `--export` | `None` | Export report format (`json`, `csv`, `stix`, `md`). |
| `-o`, `--output` | `stdout` | Output file path when `--export` is specified. |
| `--db` | `~/.logsieve/investigations.db` | SQLite database path for persisting investigations and IOCs. |
| `--no-color` | `False` | Disable TrueColor ANSI output and render the pure-ASCII banner. |
| `--version` | — | Display LogSieve version and vendor metadata. |

---

## Development &amp; Testing

Run the full test suite with strict warning checks (`-W error`):

```bash
python -W error -m unittest discover -s tests -v
```

---

## Authorized &amp; Defensive Use Notice

LogSieve is designed exclusively for **defensive security operations**, **digital forensics and incident response (DFIR)**, **SOC triage**, and **authorized log auditing**. It performs read-only analysis of log artifacts and does not perform active network scanning or exploitation. Always ensure you have proper authorization before ingesting, storing, or exporting production telemetry containing sensitive system or user metadata.

---

<div align="center">
  <sub>Built by <strong>GloSecLab</strong> (<code>Ro0t_GSL</code>) &middot; MIT License</sub>
</div>
