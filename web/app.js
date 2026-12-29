let appState = null;
let selectedEventIdx = 0;

const $ = (id) => document.getElementById(id);

function setLoading(show, text = "Running forensic analysis pipeline...") {
  $("loading-text").textContent = text;
  $("loading-bar").classList.toggle("hidden", !show);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ---------------------------------------------------------
// Tab Navigation
// ---------------------------------------------------------
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`panel-${btn.dataset.tab}`).classList.add("active");
  });
});

// ---------------------------------------------------------
// Topbar Actions
// ---------------------------------------------------------
$("btn-demo").addEventListener("click", async () => {
  await runScan("/api/scan/demo", { method: "POST" }, "Scanning built-in demo attack case...");
});

$("btn-toggle-folder").addEventListener("click", () => {
  $("folder-bar").classList.toggle("hidden");
});

$("btn-close-folder").addEventListener("click", () => {
  $("folder-bar").classList.add("hidden");
});

$("btn-run-folder").addEventListener("click", async () => {
  const folderPath = $("folder-path-input").value.trim();
  if (!folderPath) return;
  $("folder-bar").classList.add("hidden");
  await runScan(
    "/api/scan/folder",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ folder_path: folderPath }),
    },
    `Scanning local folder: ${folderPath}...`
  );
});

$("evtx-upload-input").addEventListener("change", async (e) => {
  const files = e.target.files;
  if (!files || !files.length) return;
  const fd = new FormData();
  for (const f of files) fd.append("files", f);
  await runScan("/api/scan/upload", { method: "POST", body: fd }, `Uploading & scanning ${files.length} log file(s)...`);
  e.target.value = "";
});

async function runScan(url, options, loadingMsg) {
  setLoading(true, loadingMsg);
  try {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Scan failed");
    appState = data;
    selectedEventIdx = 0;
    renderAll();
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    setLoading(false);
  }
}

// ---------------------------------------------------------
// Render State
// ---------------------------------------------------------
function renderAll() {
  if (!appState) return;

  const sourceTag = appState.is_demo ? "Demo Sample" : "Custom Evidence";
  $("case-meta").textContent = `${appState.case_id}  |  ${sourceTag}  |  ${appState.analysis_latency_ms} ms`;

  // Verdict banner
  const banner = $("verdict-banner");
  banner.className = "verdict-banner";
  let cls = "clean", tag = "CLEAR", msg = `${appState.total_events} events scanned with no high-severity threats detected.`;
  if (appState.critical_alerts > 0) {
    cls = "critical";
    tag = "CRITICAL";
    msg = `${appState.critical_alerts} critical and ${appState.high_alerts} high-risk process anomalies detected across ${appState.total_events} events. Immediate containment recommended.`;
  } else if (appState.high_alerts > 0) {
    cls = "high";
    tag = "HIGH RISK";
    msg = `${appState.high_alerts} suspicious processes flagged across ${appState.total_events} events.`;
  } else if (appState.medium_alerts > 0) {
    cls = "medium";
    tag = "MODERATE";
    msg = `${appState.medium_alerts} unusual events observed; no critical threats.`;
  }
  banner.classList.add(cls);
  banner.innerHTML = `<span class="pill ${tag === "HIGH RISK" ? "HIGH" : tag}">${tag}</span><span>${escapeHtml(msg)}</span>`;

  // KPIs
  $("kpi-events").textContent = appState.total_events;
  $("kpi-critical").textContent = appState.critical_alerts;
  $("kpi-high").textContent = appState.high_alerts;
  $("kpi-mem").textContent = appState.memory_injections;

  renderEventsTable();
  renderGraph();
  renderPlaybooks();
  if (appState.events && appState.events.length > 0) {
    inspectEvent(0);
  } else {
    $("inspector-body").innerHTML = `<p class="muted">No process creation events found.</p>`;
  }
}

function renderEventsTable() {
  const tbody = $("events-tbody");
  tbody.innerHTML = "";
  const events = appState.events || [];
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No events loaded.</td></tr>`;
    return;
  }

  events.slice(0, 50).forEach((ev, idx) => {
    const tr = document.createElement("tr");
    if (idx === selectedEventIdx) tr.classList.add("selected");
    const riskPct = Math.round((ev.risk_score || 0) * 100);
    tr.innerHTML = `
      <td><span class="pill ${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
      <td class="mono-sm">${riskPct}%</td>
      <td><strong>${escapeHtml(ev.image_name)}</strong></td>
      <td class="mono-sm">${ev.pid}</td>
      <td class="cmd-cell" title="${escapeHtml(ev.command_line)}">${escapeHtml(ev.command_line)}</td>
    `;
    tr.addEventListener("click", () => {
      selectedEventIdx = idx;
      renderEventsTable();
      inspectEvent(idx);
    });
    tbody.appendChild(tr);
  });
}

async function inspectEvent(idx) {
  const ev = appState.events[idx];
  if (!ev) return;
  $("inspector-pid").textContent = `PID ${ev.pid} · EventRecordID ${ev.event_record_id ?? "N/A"}`;

  let html = `
    <div><span class="pill ${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span>
    <span class="mono-sm" style="margin-left:8px;">Risk: ${Math.round((ev.risk_score || 0) * 100)}%</span></div>
    <pre>${escapeHtml(ev.command_line)}</pre>
    <div class="mono-sm" style="margin-bottom:10px;">User: ${escapeHtml(ev.user)} | Parent: ${escapeHtml(ev.parent_image_name || "N/A")} (PPID ${ev.ppid})</div>
    <div id="xai-box"><span class="muted">Computing SHAP feature attribution...</span></div>
  `;
  $("inspector-body").innerHTML = html;

  try {
    const res = await fetch("/api/xai/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_index: idx }),
    });
    if (!res.ok) throw new Error("XAI unavailable");
    const xai = await res.json();
    const rows = (xai.attributions || []).map((a) => {
      const pos = a.shapley_value > 0;
      const sign = pos ? "+" : "";
      return `
        <div class="attr-row">
          <span>${escapeHtml(a.evidence_description || a.feature)}</span>
          <span class="attr-score ${pos ? "attr-pos" : "attr-neg"}">${sign}${Number(a.shapley_value).toFixed(3)}</span>
        </div>
      `;
    }).join("");
    $("xai-box").innerHTML = `<div style="font-weight:600;margin-bottom:6px;font-size:12.5px;">Why Flagged (SHAP Attribution)</div>${rows}`;
  } catch {
    $("xai-box").innerHTML = `<span class="muted">SHAP attribution unavailable for this event.</span>`;
  }
}

// ---------------------------------------------------------
// Simple Interactive SVG Process Tree
// ---------------------------------------------------------
function renderGraph() {
  const svg = $("dag-svg");
  const { nodes = [], edges = [] } = appState.graph || {};
  svg.innerHTML = "";
  if (!nodes.length) {
    svg.innerHTML = `<text x="20" y="36" fill="#8b949e" font-size="13">No process graph data available.</text>`;
    return;
  }

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const inDegree = new Map(nodes.map((n) => [n.id, 0]));
  const children = new Map(nodes.map((n) => [n.id, []]));
  edges.forEach((e) => {
    if (nodeMap.has(e.source) && nodeMap.has(e.target)) {
      children.get(e.source).push(e.target);
      inDegree.set(e.target, (inDegree.get(e.target) || 0) + 1);
    }
  });

  // BFS layering
  const levels = [];
  const visited = new Set();
  let queue = nodes.filter((n) => inDegree.get(n.id) === 0).map((n) => n.id);
  if (!queue.length) queue = [nodes[0].id];

  while (queue.length) {
    levels.push(queue);
    queue.forEach((id) => visited.add(id));
    const next = [];
    queue.forEach((id) => {
      (children.get(id) || []).forEach((cid) => {
        if (!visited.has(cid) && !next.includes(cid)) next.push(cid);
      });
    });
    queue = next;
  }
  const leftovers = nodes.filter((n) => !visited.has(n.id)).map((n) => n.id);
  if (leftovers.length) levels.push(leftovers);

  const colW = 210;
  const rowH = 68;
  const width = Math.max(900, levels.length * colW + 80);
  const maxRows = Math.max(...levels.map((l) => l.length), 1);
  const height = Math.max(420, maxRows * rowH + 60);
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("height", height);

  const pos = new Map();
  levels.forEach((lvl, li) => {
    lvl.forEach((id, ri) => {
      pos.set(id, { x: 40 + li * colW, y: 36 + ri * rowH });
    });
  });

  // Draw edges
  edges.forEach((e) => {
    const p1 = pos.get(e.source);
    const p2 = pos.get(e.target);
    if (!p1 || !p2) return;
    const isInj = e.edge_type === "inject";
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", p1.x + 150);
    line.setAttribute("y1", p1.y + 20);
    line.setAttribute("x2", p2.x);
    line.setAttribute("y2", p2.y + 20);
    line.setAttribute("stroke", isInj ? "#ef4444" : "#334155");
    line.setAttribute("stroke-width", isInj ? "2" : "1.5");
    if (isInj) line.setAttribute("stroke-dasharray", "4 3");
    svg.appendChild(line);
  });

  const sevColor = { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", BENIGN: "#10b981" };

  // Draw nodes
  nodes.forEach((n) => {
    const p = pos.get(n.id);
    if (!p) return;
    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.style.cursor = "pointer";
    const color = sevColor[n.severity] || "#10b981";

    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", p.x);
    rect.setAttribute("y", p.y);
    rect.setAttribute("width", 150);
    rect.setAttribute("height", 40);
    rect.setAttribute("rx", 4);
    rect.setAttribute("fill", "#11161f");
    rect.setAttribute("stroke", color);
    rect.setAttribute("stroke-width", "1.5");

    const title = document.createElementNS("http://www.w3.org/2000/svg", "text");
    title.setAttribute("x", p.x + 10);
    title.setAttribute("y", p.y + 17);
    title.setAttribute("fill", "#f0f6fc");
    title.setAttribute("font-size", "12");
    title.setAttribute("font-weight", "600");
    title.textContent = n.label.slice(0, 18);

    const sub = document.createElementNS("http://www.w3.org/2000/svg", "text");
    sub.setAttribute("x", p.x + 10);
    sub.setAttribute("y", p.y + 32);
    sub.setAttribute("fill", "#8b949e");
    sub.setAttribute("font-size", "10.5");
    sub.setAttribute("font-family", "JetBrains Mono, monospace");
    sub.textContent = `PID ${n.pid} · ${Math.round(n.risk_score * 100)}%`;

    g.appendChild(rect);
    g.appendChild(title);
    g.appendChild(sub);
    g.addEventListener("click", () => {
      $("graph-detail").innerHTML = `
        <span class="pill ${escapeHtml(n.severity)}">${escapeHtml(n.severity)}</span>
        <strong style="margin-left:8px;">${escapeHtml(n.label)}</strong>
        <span class="mono-sm" style="margin-left:8px;">PID ${n.pid} | PPID ${n.ppid} | Risk ${Math.round(n.risk_score * 100)}%</span>
        <div class="mono-sm" style="margin-top:6px;">${escapeHtml(n.command_line || "No command line")}</div>
      `;
    });
    svg.appendChild(g);
  });
}

// ---------------------------------------------------------
// Playbooks
// ---------------------------------------------------------
function renderPlaybooks() {
  const container = $("playbooks-list");
  const pbs = appState.playbooks || [];
  if (!pbs.length) {
    container.innerHTML = `<div class="card muted">No incident response playbooks triggered.</div>`;
    return;
  }

  const phaseLabels = [
    ["1_preparation", "1. Preparation & Preservation"],
    ["2_identification", "2. Identification & Scoping"],
    ["3_containment", "3. Containment"],
    ["4_eradication", "4. Eradication"],
    ["5_recovery", "5. Recovery & Hardening"],
  ];

  container.innerHTML = pbs.map((pb) => {
    const phasesHtml = phaseLabels.map(([k, label]) => {
      const steps = (pb.phases && pb.phases[k]) || [];
      if (!steps.length) return "";
      const items = steps.map((s) => `<label class="pb-step"><input type="checkbox" /> <span>${escapeHtml(s)}</span></label>`).join("");
      return `<div class="pb-phase"><h4>${label}</h4>${items}</div>`;
    }).join("");

    return `
      <div class="card">
        <div class="card-header">
          <h2>[${escapeHtml(pb.playbook_id)}] ${escapeHtml(pb.title)}</h2>
          <span class="mono-sm">${escapeHtml(pb.priority)} · ${escapeHtml((pb.mitre_ids || []).join(", "))}</span>
        </div>
        <div class="muted" style="font-size:12.5px;margin-bottom:8px;">Trigger: ${escapeHtml(pb.trigger_summary)}</div>
        ${phasesHtml}
      </div>
    `;
  }).join("");
}

// ---------------------------------------------------------
// Static Malware Lab
// ---------------------------------------------------------
$("btn-malware-demo").addEventListener("click", async () => {
  await runMalware("/api/malware/demo", { method: "POST" });
});

$("btn-malware-path").addEventListener("click", async () => {
  const fp = $("malware-path-input").value.trim();
  if (!fp) return;
  await runMalware("/api/malware/path", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_path: fp }),
  });
});

$("malware-upload-input").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append("file", f);
  await runMalware("/api/malware/upload", { method: "POST", body: fd });
  e.target.value = "";
});

async function runMalware(url, options) {
  setLoading(true, "Running zero-execution static malware analysis...");
  try {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Analysis failed");
    renderMalwareReport(data);
  } catch (err) {
    alert(`Malware Lab Error: ${err.message}`);
  } finally {
    setLoading(false);
  }
}

function renderMalwareReport(r) {
  const sev = r.severity || "LOW";
  const cls = sev === "CRITICAL" ? "critical" : sev === "HIGH" ? "high" : sev === "MEDIUM" ? "medium" : "clean";
  const rules = (r.rules_triggered || []).map((x) => `<li><strong>${escapeHtml(x.rule)}</strong> (${escapeHtml(x.severity)}) — ${escapeHtml(x.description)}</li>`).join("");
  const apis = (r.detected_apis || []).slice(0, 15).map((a) => `<li><code>${escapeHtml(a.api)}</code> — ${escapeHtml(a.category)} (${escapeHtml(a.mitre_id)})</li>`).join("");

  $("malware-result").innerHTML = `
    <div class="verdict-banner ${cls}">
      <span class="pill ${escapeHtml(sev)}">${escapeHtml(sev)}</span>
      <span><strong>${escapeHtml(r.verdict)}</strong> — Risk Score: <strong>${Number(r.risk_score).toFixed(1)} / 100</strong> | ${escapeHtml(r.filename)} (${escapeHtml(r.file_type)})</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Risk Score</div><div class="kpi-value">${Number(r.risk_score).toFixed(1)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Shannon Entropy</div><div class="kpi-value">${Number(r.overall_entropy).toFixed(2)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Rules Triggered</div><div class="kpi-value">${(r.rules_triggered || []).length}</div></div>
      <div class="kpi-card"><div class="kpi-label">Suspicious APIs</div><div class="kpi-value">${(r.detected_apis || []).length}</div></div>
    </div>
    <div class="card mb-16">
      <div class="card-header"><h2>Cryptographic Hashes</h2></div>
      <div class="mono-sm">SHA-256: ${escapeHtml(r.hashes?.sha256 || "N/A")}</div>
      <div class="mono-sm">BLAKE3:  ${escapeHtml(r.hashes?.blake3 || "N/A")}</div>
      <div class="mono-sm">MD5:     ${escapeHtml(r.hashes?.md5 || "N/A")}</div>
    </div>
    <div class="split-layout">
      <div class="card">
        <div class="card-header"><h2>Triggered Rules</h2></div>
        <ul>${rules || "<li class='muted'>None</li>"}</ul>
      </div>
      <div class="card">
        <div class="card-header"><h2>Suspicious Windows APIs</h2></div>
        <ul>${apis || "<li class='muted'>None</li>"}</ul>
      </div>
    </div>
  `;
}

// ---------------------------------------------------------
// Copilot
// ---------------------------------------------------------
document.querySelectorAll(".chip").forEach((c) => {
  c.addEventListener("click", () => {
    $("copilot-input").value = c.dataset.q;
    askCopilot(c.dataset.q);
  });
});

$("btn-copilot-ask").addEventListener("click", () => {
  const q = $("copilot-input").value.trim();
  if (q) askCopilot(q);
});

$("copilot-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    const q = $("copilot-input").value.trim();
    if (q) askCopilot(q);
  }
});

async function askCopilot(query) {
  $("copilot-answer").innerHTML = `<span class="muted">Querying forensic RAG & telemetry...</span>`;
  try {
    const res = await fetch("/api/copilot/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query }),
    });
    const data = await res.json();
    $("copilot-answer").textContent = data.answer || "No response.";
  } catch (err) {
    $("copilot-answer").textContent = `Error: ${err.message}`;
  }
}

// ---------------------------------------------------------
// Initial Load
// ---------------------------------------------------------
(async function init() {
  setLoading(true, "Loading forensic workspace...");
  try {
    const res = await fetch("/api/state");
    appState = await res.json();
    renderAll();
  } catch (err) {
    $("case-meta").textContent = "Failed to load state";
  } finally {
    setLoading(false);
  }
})();
