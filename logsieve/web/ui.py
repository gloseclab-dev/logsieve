"""Self-contained zero-CDN Dark SOC Threat Hunting Workbench HTML/CSS/JS."""

from __future__ import annotations

import html

from logsieve.io.report_exporter import investigation_to_dict, safe_json_for_html
from logsieve.models import InvestigationResult


def render_workbench_html(
    result: InvestigationResult,
    *,
    session_token: str = "",
) -> str:
    """Render the interactive Dark SOC Workbench HTML with embedded session token and safe JSON."""
    safe_token = html.escape(session_token, quote=True)
    safe_inv_id = html.escape(result.investigation_id, quote=True)
    initial_json = safe_json_for_html(investigation_to_dict(result))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="logsieve-token" content="{safe_token}" />
  <title>LogSieve v1.0 // Dark SOC Threat Hunting Workbench</title>
  <style>
    :root {{
      --bg: #070b12;
      --bg-elev: #0d1420;
      --card: #111a29;
      --border: #1e2d44;
      --text: #e2e8f0;
      --muted: #8ca0b8;
      --cyan: #22d3ee;
      --emerald: #10b981;
      --amber: #f59e0b;
      --rose: #f43f5e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: radial-gradient(circle at top right, #0e1a2f 0%, var(--bg) 55%);
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
      font-size: 13px;
      line-height: 1.45;
    }}
    .shell {{ max-width: 1440px; margin: 0 auto; padding: 20px 24px 40px; }}
    header.topbar {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 14px; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 18px;
    }}
    .brand h1 {{ margin: 0; font-size: 20px; letter-spacing: 0.6px; color: var(--cyan); }}
    .brand h1 span.red {{ color: var(--rose); }}
    .brand .sub {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
    .toolbar {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
    .pill {{
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px;
      border-radius: 999px; border: 1px solid var(--border); background: var(--bg-elev);
      font-size: 12px; color: var(--muted);
    }}
    .pill.live {{ border-color: var(--emerald); color: var(--emerald); }}
    .pill.busy {{ border-color: var(--amber); color: var(--amber); }}
    select, input, textarea, button {{
      font-family: inherit; font-size: 12px; color: var(--text);
      background: var(--bg-elev); border: 1px solid var(--border); border-radius: 6px;
      padding: 7px 10px;
    }}
    input:focus, select:focus, textarea:focus {{ outline: 1px solid var(--cyan); border-color: var(--cyan); }}
    button {{ cursor: pointer; font-weight: 600; transition: border-color 0.15s, background 0.15s; }}
    button.primary {{ background: #0e3a4d; border-color: var(--cyan); color: #cffafe; }}
    button.primary:hover {{ background: #155e75; }}
    button.danger {{ background: #4c1121; border-color: var(--rose); color: #fecdd3; }}
    button.danger:hover {{ background: #881337; }}
    button.ghost:hover {{ border-color: var(--cyan); color: var(--cyan); }}

    .panel {{
      background: var(--card); border: 1px solid var(--border); border-radius: 8px;
      padding: 14px 16px; margin-bottom: 18px;
    }}
    .hunt-grid {{
      display: grid; grid-template-columns: 2.2fr 1fr 1fr 110px 1fr auto auto; gap: 10px; align-items: end;
    }}
    .field label {{ display: block; color: var(--muted); font-size: 11px; margin-bottom: 4px; text-transform: uppercase; }}
    .dropzone {{
      border: 1.5px dashed #2a4365; border-radius: 8px; background: #09111c;
      padding: 12px 14px; cursor: pointer; transition: border-color 0.15s, background 0.15s, box-shadow 0.15s;
    }}
    .dropzone:hover, .dropzone:focus {{
      border-color: var(--cyan); background: #0c1828; outline: none;
    }}
    .dropzone.dragover {{
      border-color: var(--emerald); background: #0b2224;
      box-shadow: 0 0 0 2px rgba(16, 185, 129, 0.25), 0 0 18px rgba(34, 211, 238, 0.2);
    }}
    .dropzone-head {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
    .dropzone-title {{ color: var(--cyan); font-weight: 700; font-size: 12px; }}
    .dropzone-sub {{ color: var(--muted); font-size: 11px; margin-top: 2px; }}
    .file-chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
    .file-chip {{
      display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px;
      border-radius: 5px; background: #102437; border: 1px solid var(--cyan); color: #cffafe; font-size: 11px;
    }}
    .chip-clear {{
      background: transparent; border: none; color: var(--rose); padding: 0 3px;
      font-size: 14px; line-height: 1; font-weight: 700;
    }}
    .chip-clear:hover {{ color: #fda4af; }}
    .path-toggle-row {{ margin-top: 8px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .path-toggle-btn {{
      background: transparent; border: none; padding: 0; color: var(--muted);
      font-size: 11px; text-decoration: underline;
    }}
    .path-toggle-btn:hover {{ color: var(--cyan); }}
    .server-path-wrap {{ margin-top: 6px; }}
    .server-path-wrap input {{ width: 100%; max-width: 560px; }}
    .raw-box {{ margin-top: 10px; display: grid; grid-template-columns: 1fr 340px; gap: 12px; }}
    .raw-box textarea {{ width: 100%; min-height: 66px; resize: vertical; }}
    .sse-box {{
      background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px;
      max-height: 92px; overflow-y: auto; font-size: 11px;
    }}
    .sse-line {{ margin-bottom: 3px; color: var(--muted); }}
    .sse-line.alert {{ color: var(--rose); }}
    .sse-line.ok {{ color: var(--emerald); }}

    .kpi-grid {{
      display: grid; grid-template-columns: repeat(4, minmax(180px, 1fr)); gap: 14px; margin-bottom: 18px;
    }}
    .kpi {{
      background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px;
      border-top: 2px solid var(--cyan);
    }}
    .kpi.warn {{ border-top-color: var(--amber); }}
    .kpi.crit {{ border-top-color: var(--rose); }}
    .kpi.ok {{ border-top-color: var(--emerald); }}
    .kpi .label {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
    .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 6px; color: #f8fafc; }}

    .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
    .tab-btn {{
      background: var(--bg-elev); border: 1px solid var(--border); color: var(--muted);
      padding: 8px 14px; border-radius: 6px;
    }}
    .tab-btn.active {{ background: #0f293d; border-color: var(--cyan); color: var(--cyan); }}
    .tab-pane {{ display: none; }}
    .tab-pane.active {{ display: block; }}

    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ color: var(--cyan); background: #0b121e; font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; }}
    tr.clickable {{ cursor: pointer; }}
    tr.clickable:hover {{ background: #162235; }}

    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
    .sev-critical {{ background: #5b1021; color: #fecdd3; border: 1px solid #f43f5e; }}
    .sev-high {{ background: #4a2508; color: #fde68a; border: 1px solid #f59e0b; }}
    .sev-medium {{ background: #1e3a4c; color: #a5f3fc; border: 1px solid #22d3ee; }}
    .sev-low, .sev-info {{ background: #132c24; color: #a7f3d0; border: 1px solid #10b981; }}
    .tag {{
      display: inline-block; padding: 2px 6px; margin: 1px 3px 1px 0; border-radius: 4px;
      background: #132033; border: 1px solid var(--border); color: var(--cyan); font-size: 11px;
    }}

    .chart-wrap {{
      display: flex; align-items: flex-end; gap: 6px; height: 140px; padding: 12px 8px 4px;
      background: var(--bg); border: 1px solid var(--border); border-radius: 6px; overflow-x: auto;
    }}
    .bar-col {{ display: flex; flex-direction: column; align-items: center; min-width: 38px; flex: 1; }}
    .bar {{
      width: 100%; max-width: 32px; background: linear-gradient(180deg, var(--rose), var(--amber));
      border-radius: 3px 3px 0 0; min-height: 4px;
    }}
    .bar-lbl {{ font-size: 10px; color: var(--muted); margin-top: 4px; white-space: nowrap; }}
    .bar-cnt {{ font-size: 10px; color: var(--text); margin-bottom: 3px; }}

    .drill-layout {{ display: grid; grid-template-columns: 290px 1fr; gap: 16px; }}
    .ip-item {{
      padding: 9px 10px; border: 1px solid var(--border); border-radius: 6px; margin-bottom: 8px;
      cursor: pointer; background: var(--bg-elev); display: flex; justify-content: space-between; align-items: center;
    }}
    .ip-item.active {{ border-color: var(--cyan); background: #0f2536; }}
    .chain-step {{
      border-left: 2px solid var(--cyan); padding: 6px 0 10px 14px; margin-left: 6px; position: relative;
    }}
    .chain-step::before {{
      content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--cyan);
      position: absolute; left: -5px; top: 10px;
    }}
    .filter-row {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; align-items: center; }}
    .ioc-grid {{ display: grid; grid-template-columns: repeat(2, minmax(260px, 1fr)); gap: 14px; }}
    .ioc-list {{
      max-height: 220px; overflow-y: auto; background: var(--bg); border: 1px solid var(--border);
      border-radius: 6px; padding: 8px 10px;
    }}
    .ioc-item {{ padding: 3px 0; border-bottom: 1px dashed #182334; word-break: break-all; }}
    .export-bar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; }}
    @media (max-width: 1024px) {{
      .hunt-grid, .raw-box, .kpi-grid, .drill-layout, .ioc-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <h1>LOG<span class="red">SIEVE</span> v1.0 // DARK SOC CONSOLE</h1>
        <div class="sub">Threat Hunting Workbench &middot; GloSecLab (Ro0t_GSL) &middot; Active ID: <span id="active-inv-id">{safe_inv_id}</span></div>
      </div>
      <div class="toolbar">
        <span id="hunt-status-pill" class="pill live">IDLE</span>
        <span id="throughput-pill" class="pill">0.0 lines/sec</span>
        <select id="history-select" title="Investigation History">
          <option value="">-- Investigation History --</option>
        </select>
        <button id="refresh-history-btn" class="ghost" type="button">Refresh History</button>
      </div>
    </header>

    <section class="panel">
      <div class="hunt-grid">
        <div class="field">
          <label>Target Log Files (Click or Drag &amp; Drop)</label>
          <div id="log-dropzone" class="dropzone" role="button" tabindex="0" aria-label="Click or drag and drop log files">
            <input id="log-file-input" type="file" accept=".log,.txt,.json,.jsonl,.ndjson,.gz,text/plain,application/gzip" multiple style="display:none" />
            <div class="dropzone-head">
              <div>
                <div class="dropzone-title">Click to browse or drag &amp; drop log files here</div>
                <div class="dropzone-sub">Supports .log, .txt, .json, .jsonl, .ndjson, .gz (single or multiple files)</div>
              </div>
              <button id="clear-files-btn" class="chip-clear" type="button" title="Clear selected files" style="display:none">&times;</button>
            </div>
            <div id="selected-files-list" class="file-chips"></div>
          </div>
        </div>
        <div class="field">
          <label for="hunt-format">Parser Format</label>
          <select id="hunt-format">
            <option value="auto">auto</option>
            <option value="nginx">nginx</option>
            <option value="apache">apache</option>
            <option value="auth">auth</option>
            <option value="jsonl">jsonl</option>
          </select>
        </div>
        <div class="field">
          <label for="hunt-category">Hunt Filter</label>
          <select id="hunt-category">
            <option value="all">all</option>
            <option value="sqli">sqli</option>
            <option value="xss">xss</option>
            <option value="lfi">lfi</option>
            <option value="rce">rce</option>
            <option value="webshell">webshell</option>
            <option value="bruteforce">bruteforce</option>
            <option value="recon">recon</option>
          </select>
        </div>
        <div class="field">
          <label for="hunt-min-score">Min Score</label>
          <input id="hunt-min-score" type="number" min="0" max="100" value="30" />
        </div>
        <div class="field">
          <label for="hunt-ip">Source IP Filter</label>
          <input id="hunt-ip" type="text" placeholder="optional IP" />
        </div>
        <button id="start-hunt-btn" class="primary" type="button">Launch Hunt</button>
        <button id="stop-hunt-btn" class="danger" type="button">Stop</button>
      </div>
      <div class="path-toggle-row">
        <button id="toggle-server-path-btn" class="path-toggle-btn" type="button">Or enter server path / directory...</button>
      </div>
      <div id="server-path-wrap" class="server-path-wrap" style="display:none">
        <input id="hunt-path" type="text" placeholder="Server path or directory (e.g. C:\\logs\\nginx or /var/log/nginx)" />
      </div>
      <div class="raw-box">
        <div class="field">
          <label for="hunt-raw">Or Paste Raw Log Lines</label>
          <textarea id="hunt-raw" placeholder="Paste Apache/Nginx, Linux auth.log, or JSONL log lines here..."></textarea>
        </div>
        <div class="field">
          <label>Live SSE Telemetry &amp; Alerts</label>
          <div id="sse-feed" class="sse-box"></div>
        </div>
      </div>
    </section>

    <section class="kpi-grid">
      <div class="kpi"><div class="label">Total Events Parsed</div><div id="kpi-events" class="val">0</div></div>
      <div class="kpi warn"><div class="label">Matched Findings</div><div id="kpi-findings" class="val">0</div></div>
      <div class="kpi crit"><div class="label">Critical / High Attackers</div><div id="kpi-high-attackers" class="val">0</div></div>
      <div class="kpi ok"><div class="label">Peak Risk Score (0-100)</div><div id="kpi-peak-score" class="val">0</div></div>
    </section>

    <nav class="tabs">
      <button class="tab-btn active" data-tab="overview" type="button">1. Overview &amp; Attack Timeline</button>
      <button class="tab-btn" data-tab="drilldown" type="button">2. Attacker Drill-Down &amp; Chains</button>
      <button class="tab-btn" data-tab="findings" type="button">3. Live Findings Table</button>
      <button class="tab-btn" data-tab="export" type="button">4. IOCs &amp; Report Export</button>
    </nav>

    <section id="tab-overview" class="tab-pane active">
      <div class="panel">
        <div style="margin-bottom:8px;color:var(--cyan);font-weight:700;">Attack Spike Timeline (Findings per Time Bucket)</div>
        <div id="timeline-chart" class="chart-wrap"></div>
      </div>
      <div class="panel">
        <div style="margin-bottom:8px;color:var(--cyan);font-weight:700;">Top Attacker IPs Ranked by Risk Score (click an IP to inspect attack chain)</div>
        <table>
          <thead>
            <tr>
              <th>Source IP</th><th>Risk Score</th><th>Severity</th><th>Events</th><th>Findings</th><th>Categories</th><th>MITRE ATT&amp;CK</th>
            </tr>
          </thead>
          <tbody id="overview-attackers-body"></tbody>
        </table>
      </div>
    </section>

    <section id="tab-drilldown" class="tab-pane">
      <div class="drill-layout">
        <div class="panel">
          <div style="margin-bottom:10px;color:var(--cyan);font-weight:700;">Flagged Source IPs</div>
          <div id="drill-ip-list"></div>
        </div>
        <div class="panel">
          <div id="drill-detail-header" style="margin-bottom:12px;color:var(--cyan);font-weight:700;">Select a source IP</div>
          <div id="drill-mitre-tags" style="margin-bottom:12px;"></div>
          <div style="margin-bottom:6px;color:var(--muted);font-size:11px;text-transform:uppercase;">Chronological Multi-Stage Attack Chain</div>
          <div id="drill-chain"></div>
          <div style="margin:14px 0 6px;color:var(--muted);font-size:11px;text-transform:uppercase;">Decoded Payloads &amp; Indicators</div>
          <div id="drill-indicators"></div>
        </div>
      </div>
    </section>

    <section id="tab-findings" class="tab-pane">
      <div class="panel">
        <div class="filter-row">
          <input id="findings-search" type="text" placeholder="Search IP, path, indicator, rule, user-agent..." style="min-width:280px;flex:1;" />
          <select id="findings-cat-filter">
            <option value="all">All Categories</option>
            <option value="sqli">SQLi</option>
            <option value="xss">XSS</option>
            <option value="lfi">LFI</option>
            <option value="rce">RCE</option>
            <option value="webshell">WebShell</option>
            <option value="bruteforce">Brute-Force</option>
            <option value="recon">Recon</option>
          </select>
          <select id="findings-status-filter">
            <option value="all">All HTTP Statuses</option>
            <option value="200">200 OK</option>
            <option value="401">401 Unauthorized</option>
            <option value="403">403 Forbidden</option>
            <option value="404">404 Not Found</option>
            <option value="500">500 Server Error</option>
            <option value="4xx">4xx Client Errors</option>
            <option value="5xx">5xx Server Errors</option>
          </select>
        </div>
        <table>
          <thead>
            <tr>
              <th>Timestamp</th><th>Source IP</th><th>Category</th><th>Severity</th><th>HTTP</th><th>MITRE</th><th>Rule / Title</th><th>Indicator / Path</th>
            </tr>
          </thead>
          <tbody id="findings-body"></tbody>
        </table>
      </div>
    </section>

    <section id="tab-export" class="tab-pane">
      <div class="panel">
        <div style="margin-bottom:10px;color:var(--cyan);font-weight:700;">One-Click Forensic Report Export</div>
        <div class="export-bar">
          <button class="primary export-btn" data-fmt="json" type="button">Download JSON</button>
          <button class="primary export-btn" data-fmt="csv" type="button">Download CSV</button>
          <button class="primary export-btn" data-fmt="stix" type="button">Download STIX 2.1</button>
          <button class="primary export-btn" data-fmt="md" type="button">Download Markdown</button>
        </div>
        <div id="ioc-container" class="ioc-grid"></div>
      </div>
    </section>
  </div>

  <script id="initial-investigation" type="application/json">{initial_json}</script>
  <script>
    (function () {{
      "use strict";
      const tokenMeta = document.querySelector('meta[name="logsieve-token"]');
      const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
      let state = JSON.parse(document.getElementById("initial-investigation").textContent || "{{}}");
      let selectedIp = null;
      let selectedFiles = [];

      function formatBytes(bytes) {{
        if (!bytes || bytes < 1024) return String(bytes || 0) + " B";
        const units = ["KB", "MB", "GB"];
        let val = bytes / 1024;
        let idx = 0;
        while (val >= 1024 && idx < units.length - 1) {{
          val /= 1024;
          idx += 1;
        }}
        return val.toFixed(1) + " " + units[idx];
      }}

      function renderSelectedFiles() {{
        const listEl = document.getElementById("selected-files-list");
        const clearBtn = document.getElementById("clear-files-btn");
        clearEl(listEl);
        clearBtn.style.display = selectedFiles.length ? "inline-block" : "none";
        selectedFiles.forEach((file, idx) => {{
          const chip = document.createElement("span");
          chip.className = "file-chip";
          chip.appendChild(elText("span", file.name + " (" + formatBytes(file.size) + ")"));
          const rm = document.createElement("button");
          rm.type = "button";
          rm.className = "chip-clear";
          rm.title = "Remove file";
          rm.textContent = "\u00d7";
          rm.addEventListener("click", (ev) => {{
            ev.stopPropagation();
            selectedFiles.splice(idx, 1);
            renderSelectedFiles();
          }});
          chip.appendChild(rm);
          listEl.appendChild(chip);
        }});
      }}

      function addFiles(fileList) {{
        Array.from(fileList || []).forEach((file) => {{
          const exists = selectedFiles.some((f) => f.name === file.name && f.size === file.size && f.lastModified === file.lastModified);
          if (!exists) selectedFiles.push(file);
        }});
        renderSelectedFiles();
      }}

      function clearEl(el) {{
        while (el.firstChild) {{ el.removeChild(el.firstChild); }}
      }}

      function elText(tag, text, cls) {{
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        node.textContent = text == null ? "" : String(text);
        return node;
      }}

      function appendSseLine(text, kind) {{
        const feed = document.getElementById("sse-feed");
        const row = elText("div", text, "sse-line" + (kind ? " " + kind : ""));
        feed.prepend(row);
        while (feed.childNodes.length > 60) {{
          feed.removeChild(feed.lastChild);
        }}
      }}

      function switchTab(tabName) {{
        document.querySelectorAll(".tab-btn").forEach((b) => {{
          b.classList.toggle("active", b.getAttribute("data-tab") === tabName);
        }});
        document.querySelectorAll(".tab-pane").forEach((p) => {{
          p.classList.toggle("active", p.id === "tab-" + tabName);
        }});
      }}

      document.querySelectorAll(".tab-btn").forEach((btn) => {{
        btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
      }});

      function renderAll() {{
        const summary = state.summary || {{}};
        const profiles = state.attacker_profiles || [];
        const findings = state.findings || [];

        document.getElementById("active-inv-id").textContent = state.investigation_id || "none";
        document.getElementById("kpi-events").textContent = String(summary.total_events || 0);
        document.getElementById("kpi-findings").textContent = String(summary.total_findings || 0);

        const critHigh = profiles.filter((p) => p.severity === "critical" || p.severity === "high").length;
        const peakScore = profiles.reduce((m, p) => Math.max(m, Number(p.risk_score || 0)), 0);
        document.getElementById("kpi-high-attackers").textContent = String(critHigh);
        document.getElementById("kpi-peak-score").textContent = String(peakScore);

        if (!selectedIp && profiles.length > 0) {{
          selectedIp = profiles[0].src_ip;
        }} else if (selectedIp && !profiles.some((p) => p.src_ip === selectedIp)) {{
          selectedIp = profiles.length > 0 ? profiles[0].src_ip : null;
        }}

        renderTimelineChart(findings);
        renderOverviewAttackers(profiles);
        renderDrilldown(profiles);
        renderFindingsTable(findings);
        renderIocs(state.iocs || {{}});
      }}

      function renderTimelineChart(findings) {{
        const wrap = document.getElementById("timeline-chart");
        clearEl(wrap);
        if (!findings.length) {{
          wrap.appendChild(elText("div", "No findings to chart.", "sub"));
          return;
        }}
        const buckets = new Map();
        findings.forEach((f) => {{
          const ts = String(f.timestamp || "");
          const key = ts.length >= 16 ? ts.slice(11, 16) : ts || "unknown";
          buckets.set(key, (buckets.get(key) || 0) + 1);
        }});
        const entries = Array.from(buckets.entries()).slice(0, 24);
        const maxVal = entries.reduce((m, e) => Math.max(m, e[1]), 1);
        entries.forEach(([label, count]) => {{
          const col = document.createElement("div");
          col.className = "bar-col";
          col.appendChild(elText("div", String(count), "bar-cnt"));
          const bar = document.createElement("div");
          bar.className = "bar";
          bar.style.height = Math.max(6, Math.round((count / maxVal) * 95)) + "px";
          col.appendChild(bar);
          col.appendChild(elText("div", label, "bar-lbl"));
          wrap.appendChild(col);
        }});
      }}

      function renderOverviewAttackers(profiles) {{
        const tbody = document.getElementById("overview-attackers-body");
        clearEl(tbody);
        if (!profiles.length) {{
          const tr = document.createElement("tr");
          const td = elText("td", "No source IPs met the minimum risk score threshold.");
          td.colSpan = 7;
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }}
        profiles.forEach((p) => {{
          const tr = document.createElement("tr");
          tr.className = "clickable";
          tr.addEventListener("click", () => {{
            selectedIp = p.src_ip;
            renderDrilldown(state.attacker_profiles || []);
            switchTab("drilldown");
          }});
          tr.appendChild(elText("td", p.src_ip));
          tr.appendChild(elText("td", String(p.risk_score) + "/100"));
          const sevTd = document.createElement("td");
          sevTd.appendChild(elText("span", String(p.severity || "").toUpperCase(), "badge sev-" + (p.severity || "info")));
          tr.appendChild(sevTd);
          tr.appendChild(elText("td", String(p.event_count || 0)));
          tr.appendChild(elText("td", String(p.finding_count || 0)));
          tr.appendChild(elText("td", (p.categories || []).join(", ")));
          tr.appendChild(elText("td", (p.mitre_techniques || []).join(", ")));
          tbody.appendChild(tr);
        }});
      }}

      function renderDrilldown(profiles) {{
        const listEl = document.getElementById("drill-ip-list");
        const headerEl = document.getElementById("drill-detail-header");
        const mitreEl = document.getElementById("drill-mitre-tags");
        const chainEl = document.getElementById("drill-chain");
        const indEl = document.getElementById("drill-indicators");
        clearEl(listEl); clearEl(mitreEl); clearEl(chainEl); clearEl(indEl);

        if (!profiles.length) {{
          headerEl.textContent = "No flagged attacker profiles available.";
          return;
        }}

        profiles.forEach((p) => {{
          const item = document.createElement("div");
          item.className = "ip-item" + (p.src_ip === selectedIp ? " active" : "");
          item.addEventListener("click", () => {{
            selectedIp = p.src_ip;
            renderDrilldown(profiles);
          }});
          item.appendChild(elText("span", p.src_ip));
          item.appendChild(elText("span", String(p.risk_score) + "/100", "badge sev-" + (p.severity || "info")));
          listEl.appendChild(item);
        }});

        const active = profiles.find((p) => p.src_ip === selectedIp) || profiles[0];
        headerEl.textContent = active.src_ip + " — Risk " + active.risk_score + "/100 (" + String(active.severity || "").toUpperCase() + ")";

        (active.mitre_techniques || []).forEach((tech) => {{
          mitreEl.appendChild(elText("span", tech, "tag"));
        }});

        (active.attack_chain || []).forEach((s) => {{
          const step = document.createElement("div");
          step.className = "chain-step";
          step.appendChild(elText("div", String(s.timestamp || "") + " — " + String(s.stage || "")));
          step.appendChild(elText("div", String(s.description || ""), "sub"));
          chainEl.appendChild(step);
        }});

        const ipFindings = (state.findings || []).filter((f) => f.src_ip === active.src_ip);
        if (!ipFindings.length) {{
          indEl.appendChild(elText("div", "No finding indicators recorded.", "sub"));
        }} else {{
          ipFindings.forEach((f) => {{
            const row = document.createElement("div");
            row.className = "ioc-item";
            row.appendChild(elText("span", "[" + f.category + "] ", "tag"));
            row.appendChild(elText("span", (f.indicator || "") + (f.path ? " (" + f.path + ")" : "")));
            indEl.appendChild(row);
          }});
        }}
      }}

      function renderFindingsTable(findings) {{
        const tbody = document.getElementById("findings-body");
        clearEl(tbody);
        const query = (document.getElementById("findings-search").value || "").trim().toLowerCase();
        const catFilter = document.getElementById("findings-cat-filter").value;
        const statusFilter = document.getElementById("findings-status-filter").value;

        const filtered = findings.filter((f) => {{
          if (catFilter !== "all" && f.category !== catFilter) return false;
          const st = Number(f.status || 0);
          if (statusFilter === "4xx" && !(st >= 400 && st < 500)) return false;
          else if (statusFilter === "5xx" && !(st >= 500 && st < 600)) return false;
          else if (statusFilter !== "all" && statusFilter !== "4xx" && statusFilter !== "5xx" && String(st) !== statusFilter) return false;
          if (query) {{
            const hay = [f.src_ip, f.category, f.rule_id, f.title, f.indicator, f.path, f.user_agent, f.description].join(" ").toLowerCase();
            if (!hay.includes(query)) return false;
          }}
          return true;
        }});

        if (!filtered.length) {{
          const tr = document.createElement("tr");
          const td = elText("td", "No findings match the current filters.");
          td.colSpan = 8;
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }}

        filtered.slice(0, 500).forEach((f) => {{
          const tr = document.createElement("tr");
          tr.appendChild(elText("td", f.timestamp || ""));
          tr.appendChild(elText("td", f.src_ip || ""));
          tr.appendChild(elText("td", f.category || ""));
          const sevTd = document.createElement("td");
          sevTd.appendChild(elText("span", String(f.severity || "").toUpperCase(), "badge sev-" + (f.severity || "info")));
          tr.appendChild(sevTd);
          tr.appendChild(elText("td", f.status ? String(f.status) : "-"));
          tr.appendChild(elText("td", f.mitre_id || ""));
          tr.appendChild(elText("td", (f.rule_id || "") + " " + (f.title || "")));
          tr.appendChild(elText("td", (f.indicator || "") + (f.path ? " | " + f.path : "")));
          tbody.appendChild(tr);
        }});
      }}

      function renderIocs(iocs) {{
        const wrap = document.getElementById("ioc-container");
        clearEl(wrap);
        Object.keys(iocs).forEach((iocType) => {{
          const vals = iocs[iocType] || [];
          const box = document.createElement("div");
          box.appendChild(elText("div", iocType.toUpperCase() + " (" + vals.length + ")", "label"));
          const list = document.createElement("div");
          list.className = "ioc-list";
          if (!vals.length) {{
            list.appendChild(elText("div", "None", "sub"));
          }} else {{
            vals.forEach((v) => list.appendChild(elText("div", v, "ioc-item")));
          }}
          box.appendChild(list);
          wrap.appendChild(box);
        }});
      }}

      async function refreshHistory() {{
        const res = await fetch("/api/investigations");
        if (!res.ok) return;
        const data = await res.json();
        const sel = document.getElementById("history-select");
        clearEl(sel);
        sel.appendChild(elText("option", "-- Investigation History --")).value = "";
        (data.investigations || []).forEach((inv) => {{
          const opt = document.createElement("option");
          opt.value = inv.id;
          opt.textContent = inv.id + " (" + inv.total_events + " ev / " + inv.total_findings + " findings)";
          if (inv.id === state.investigation_id) opt.selected = true;
          sel.appendChild(opt);
        }});
      }}

      async function loadCurrentInvestigation() {{
        const res = await fetch("/api/investigation");
        if (!res.ok) return;
        state = await res.json();
        renderAll();
        refreshHistory();
      }}

      document.getElementById("history-select").addEventListener("change", async (e) => {{
        const invId = e.target.value;
        if (!invId) return;
        const res = await fetch("/api/investigations/" + encodeURIComponent(invId));
        if (res.ok) {{
          state = await res.json();
          selectedIp = null;
          renderAll();
          appendSseLine("Loaded investigation " + invId, "ok");
        }}
      }});

      document.getElementById("refresh-history-btn").addEventListener("click", refreshHistory);
      document.getElementById("findings-search").addEventListener("input", () => renderFindingsTable(state.findings || []));
      document.getElementById("findings-cat-filter").addEventListener("change", () => renderFindingsTable(state.findings || []));
      document.getElementById("findings-status-filter").addEventListener("change", () => renderFindingsTable(state.findings || []));

      const dropzone = document.getElementById("log-dropzone");
      const fileInput = document.getElementById("log-file-input");

      dropzone.addEventListener("click", () => fileInput.click());
      dropzone.addEventListener("keydown", (ev) => {{
        if (ev.key === "Enter" || ev.key === " ") {{
          ev.preventDefault();
          fileInput.click();
        }}
      }});
      fileInput.addEventListener("change", () => {{
        addFiles(fileInput.files);
        fileInput.value = "";
      }});
      document.getElementById("clear-files-btn").addEventListener("click", (ev) => {{
        ev.stopPropagation();
        selectedFiles = [];
        fileInput.value = "";
        renderSelectedFiles();
      }});

      ["dragenter", "dragover"].forEach((evtName) => {{
        dropzone.addEventListener(evtName, (ev) => {{
          ev.preventDefault();
          ev.stopPropagation();
          dropzone.classList.add("dragover");
        }});
      }});
      ["dragleave", "drop"].forEach((evtName) => {{
        dropzone.addEventListener(evtName, (ev) => {{
          ev.preventDefault();
          ev.stopPropagation();
          if (evtName === "drop" && ev.dataTransfer && ev.dataTransfer.files) {{
            addFiles(ev.dataTransfer.files);
          }}
          dropzone.classList.remove("dragover");
        }});
      }});

      document.getElementById("toggle-server-path-btn").addEventListener("click", () => {{
        const wrap = document.getElementById("server-path-wrap");
        const visible = wrap.style.display !== "none";
        wrap.style.display = visible ? "none" : "block";
      }});

      document.getElementById("start-hunt-btn").addEventListener("click", async () => {{
        const sourcePath = document.getElementById("hunt-path").value;
        const rawLogs = document.getElementById("hunt-raw").value;
        const logFormat = document.getElementById("hunt-format").value;
        const huntCategory = document.getElementById("hunt-category").value;
        const minScore = Number(document.getElementById("hunt-min-score").value || 30);
        const targetIp = document.getElementById("hunt-ip").value;

        let res;
        if (selectedFiles.length > 0) {{
          const form = new FormData();
          selectedFiles.forEach((file) => form.append("files", file, file.name));
          form.append("source_path", sourcePath);
          form.append("raw_logs", rawLogs);
          form.append("log_format", logFormat);
          form.append("hunt_category", huntCategory);
          form.append("min_score", String(minScore));
          form.append("target_ip", targetIp);
          res = await fetch("/api/hunt", {{
            method: "POST",
            headers: {{ "X-LogSieve-Token": SESSION_TOKEN }},
            body: form
          }});
        }} else {{
          const payload = {{
            source_path: sourcePath,
            raw_logs: rawLogs,
            log_format: logFormat,
            hunt_category: huntCategory,
            min_score: minScore,
            target_ip: targetIp
          }};
          res = await fetch("/api/hunt", {{
            method: "POST",
            headers: {{
              "Content-Type": "application/json",
              "X-LogSieve-Token": SESSION_TOKEN
            }},
            body: JSON.stringify(payload)
          }});
        }}
        const data = await res.json();
        if (!res.ok) {{
          appendSseLine("Hunt error: " + (data.error || res.status), "alert");
          return;
        }}
        appendSseLine("Started hunt job " + data.job_id, "ok");
      }});

      document.getElementById("stop-hunt-btn").addEventListener("click", async () => {{
        const res = await fetch("/api/hunt/stop", {{
          method: "POST",
          headers: {{ "X-LogSieve-Token": SESSION_TOKEN }}
        }});
        if (res.ok) appendSseLine("Requested hunt cancellation.", "alert");
      }});

      document.querySelectorAll(".export-btn").forEach((btn) => {{
        btn.addEventListener("click", async () => {{
          const fmt = btn.getAttribute("data-fmt");
          const res = await fetch("/api/export", {{
            method: "POST",
            headers: {{
              "Content-Type": "application/json",
              "X-LogSieve-Token": SESSION_TOKEN
            }},
            body: JSON.stringify({{ format: fmt, investigation_id: state.investigation_id }})
          }});
          if (!res.ok) {{
            appendSseLine("Export failed (" + res.status + ")", "alert");
            return;
          }}
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "logsieve-" + (state.investigation_id || "report") + "." + (fmt === "stix" ? "stix.json" : fmt);
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        }});
      }});

      function connectSse() {{
        const es = new EventSource("/api/stream");
        es.addEventListener("status", (ev) => {{
          const st = JSON.parse(ev.data);
          const pill = document.getElementById("hunt-status-pill");
          pill.textContent = st.running ? "HUNTING" : "IDLE";
          pill.className = "pill " + (st.running ? "busy" : "live");
          document.getElementById("throughput-pill").textContent = String(st.lines_per_sec || 0) + " lines/sec";
        }});
        es.addEventListener("progress", (ev) => {{
          const p = JSON.parse(ev.data);
          document.getElementById("throughput-pill").textContent = String(p.lines_per_sec || 0) + " lines/sec";
          appendSseLine("Processed " + p.events_processed + " events (" + p.lines_per_sec + " lines/sec)");
        }});
        es.addEventListener("alert", (ev) => {{
          const a = JSON.parse(ev.data);
          appendSseLine("[" + String(a.severity || "").toUpperCase() + "] " + a.src_ip + " " + a.title + " (" + a.indicator + ")", "alert");
        }});
        es.addEventListener("complete", (ev) => {{
          const c = JSON.parse(ev.data);
          appendSseLine("Hunt complete: " + c.total_events + " events, " + c.total_findings + " findings", "ok");
          loadCurrentInvestigation();
        }});
        es.addEventListener("cancelled", (ev) => {{
          const c = JSON.parse(ev.data);
          appendSseLine("Hunt cancelled at " + c.events_processed + " events.", "alert");
        }});
        es.addEventListener("error", (ev) => {{
          if (ev.data) {{
            try {{
              const err = JSON.parse(ev.data);
              appendSseLine("Error: " + err.message, "alert");
            }} catch (_e) {{}}
          }}
        }});
      }}

      renderAll();
      refreshHistory();
      connectSse();
    }})();
  </script>
</body>
</html>
"""
