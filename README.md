# LogSieve v1.0 (`logsieve`)

High-Speed Threat Hunting & Digital Forensics Log Analyzer by **GloSecLab** (`Ro0t_GSL`), built exclusively with Python 3.9+ standard library modules (zero external runtime dependencies and zero external web CDNs).

## CLI Usage

```bash
logsieve -f access.log.gz --hunt all --min-score 30
logsieve -d /var/log/nginx --format auto --export stix -o report.stix.json
logsieve -f auth.log --ip 198.51.100.77 --export md -o incident.md
logsieve -f access.log --web --web-port 8877 --no-browser
logsieve --web
```

## Hardened Dark SOC Threat Hunting Workbench (`--web`)

- Binds strictly to `127.0.0.1` (`--web-port`, default `8877`).
- Validates `Host` headers (`127.0.0.1` / `localhost` only) to block DNS rebinding.
- Enforces per-session cryptographic `X-LogSieve-Token` on `POST` routes (`/api/hunt`, `/api/hunt/stop`, `/api/export`).
- Streams live hunt progress, throughput (`lines/sec`), and alerts over Server-Sent Events (`/api/stream`).
- Supports SQLite investigation history (`/api/investigations`), attacker chain drill-down, live findings filtering, and one-click `JSON`, `CSV`, `STIX 2.1`, and `Markdown` exports.
