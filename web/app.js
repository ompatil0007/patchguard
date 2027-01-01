/* PatchGuard console — offline, dependency-free.
   API: GET /api/health · GET /api/stats · POST /api/review {diff}
        POST /api/scan {path} · POST /api/train · GET /api/models
        POST /api/agents/run {diff}                                        */
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var SEVERITIES = ["critical", "high", "medium", "low", "info"];
  var SEV_WEIGHT = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  var state = {
    findings: [], agents: [], models: [], stats: null, health: null,
    verdict: "", risk: null, summary: "", source: "IDLE",
    confidence: null, durationMs: null, demo: false, lastPayload: null
  };

  /* ── helpers ─────────────────────────────────────────────── */
  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function pick(obj, keys) {
    if (!obj || typeof obj !== "object") return undefined;
    for (var i = 0; i < keys.length; i++) {
      if (obj[keys[i]] !== undefined && obj[keys[i]] !== null && obj[keys[i]] !== "") return obj[keys[i]];
    }
    return undefined;
  }
  function asArray(v) {
    if (Array.isArray(v)) return v;
    if (v && typeof v === "object") {
      return Object.keys(v).map(function (k) {
        var item = v[k];
        if (item && typeof item === "object" && !Array.isArray(item)) {
          var copy = {}; for (var p in item) copy[p] = item[p];
          if (!copy.name) copy.name = k;
          return copy;
        }
        return { name: k, value: item };
      });
    }
    return [];
  }
  function num(v) {
    if (typeof v === "number" && isFinite(v)) return v;
    if (typeof v === "string" && v.trim() !== "" && isFinite(Number(v))) return Number(v);
    if (v && typeof v === "object") return num(pick(v, ["score", "value", "risk", "level"]));
    return null;
  }
  function pct(v) { /* 0–1 or 0–100 → 0–100 */
    var n = num(v); if (n === null) return null;
    if (n > 0 && n <= 1) n = n * 100;
    return Math.max(0, Math.min(100, Math.round(n)));
  }
  function titleCase(s) {
    return String(s || "").replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim()
      .replace(/\b\w/g, function (c) { return c.toUpperCase(); });
  }
  function fmtVal(v) {
    if (v === undefined || v === null || v === "") return "—";
    if (typeof v === "boolean") return v ? "Yes" : "No";
    if (typeof v === "number") return Number.isInteger(v) ? String(v) : v.toFixed(3).replace(/0+$/, "").replace(/\.$/, "");
    if (Array.isArray(v)) return v.length + " item" + (v.length === 1 ? "" : "s");
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }
  function toast(title, body) {
    var el = document.createElement("div");
    el.className = "toast";
    el.innerHTML = "<div><strong>" + esc(title) + "</strong><span>" + esc(body || "") + "</span></div>" +
      '<button type="button" aria-label="Dismiss notification">×</button>';
    el.querySelector("button").addEventListener("click", function () { el.remove(); });
    $("toastStack").appendChild(el);
    setTimeout(function () { if (el.parentNode) el.remove(); }, 6500);
  }
  function setStatus(id, msg, kind) {
    var el = $(id); el.textContent = msg || "";
    el.className = "run-status" + (kind ? " " + kind : "");
  }
  function setLoading(btn, on, label) {
    if (!btn) return;
    if (on) { btn.dataset.label = btn.innerHTML; btn.classList.add("is-loading"); btn.disabled = true; if (label) btn.innerHTML = esc(label); }
    else { btn.classList.remove("is-loading"); btn.disabled = false; if (btn.dataset.label) btn.innerHTML = btn.dataset.label; }
  }

  /* ── API ─────────────────────────────────────────────────── */
  function api(path, options) {
    options = options || {};
    var ctrl = ("AbortController" in window) ? new AbortController() : null;
    var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, options.timeout || 120000) : null;
    var init = { method: options.method || "GET", headers: { "Accept": "application/json" } };
    if (ctrl) init.signal = ctrl.signal;
    if (options.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    var started = performance.now();
    return fetch(path, init).then(function (res) {
      if (timer) clearTimeout(timer);
      return res.text().then(function (text) {
        var data = null;
        if (text) { try { data = JSON.parse(text); } catch (e) { data = { message: text }; } }
        if (!res.ok) {
          var detail = data && pick(data, ["detail", "message", "error", "title"]);
          if (detail && typeof detail === "object") detail = JSON.stringify(detail);
          throw new Error((detail || ("HTTP " + res.status)) + "  (" + path + ")");
        }
        return { data: data || {}, ms: Math.round(performance.now() - started) };
      });
    }).catch(function (err) {
      if (timer) clearTimeout(timer);
      if (err && err.name === "AbortError") throw new Error("Request timed out (" + path + "). The backend may still be working.");
      throw err;
    });
  }

  /* ── normalisation (tolerant of backend shape drift) ─────── */
  function normSeverity(v) {
    var s = String(v || "info").toLowerCase();
    if (s.indexOf("crit") > -1 || s === "blocker") return "critical";
    if (s.indexOf("high") > -1 || s === "major" || s === "error") return "high";
    if (s.indexOf("med") > -1 || s.indexOf("moderate") > -1 || s === "warning" || s === "warn") return "medium";
    if (s.indexOf("low") > -1 || s === "minor") return "low";
    return "info";
  }
  function normFinding(f, idx) {
    if (typeof f === "string") f = { title: f };
    f = f || {};
    var loc = pick(f, ["location", "where"]) || {};
    if (typeof loc === "string") loc = { file: loc };
    return {
      id: pick(f, ["id", "rule_id", "rule", "code"]) || ("F-" + (idx + 1)),
      title: pick(f, ["title", "name", "message", "summary", "issue", "check"]) || "Untitled finding",
      severity: normSeverity(pick(f, ["severity", "level", "priority", "risk_level"])),
      description: pick(f, ["description", "detail", "details", "explanation", "reason", "body"]) || "",
      recommendation: pick(f, ["recommendation", "fix", "remediation", "suggestion", "advice", "mitigation"]) || "",
      file: pick(f, ["file", "path", "filename", "file_path"]) || loc.file || loc.path || "",
      line: pick(f, ["line", "line_number", "lineno", "start_line"]) || loc.line || "",
      category: titleCase(pick(f, ["category", "type", "kind", "cwe", "owasp"]) || "General"),
      rule: pick(f, ["rule", "rule_id", "check_id", "code", "cwe"]) || "",
      confidence: pct(pick(f, ["confidence", "score", "probability", "certainty"])),
      snippet: pick(f, ["snippet", "code_snippet", "evidence", "context"]) || "",
      agent: pick(f, ["agent", "source", "detector", "model"]) || ""
    };
  }
  function extractFindings(data) {
    if (!data || typeof data !== "object") return [];
    var direct = pick(data, ["findings", "issues", "vulnerabilities", "results", "alerts", "violations", "problems"]);
    if (Array.isArray(direct) && direct.length && typeof direct[0] === "object" &&
        (direct[0].severity || direct[0].title || direct[0].message || direct[0].file || direct[0].rule)) {
      return direct.map(normFinding);
    }
    if (data.data && typeof data.data === "object") {
      var nested = extractFindings(data.data); if (nested.length) return nested;
    }
    var agents = extractAgents(data), out = [];
    agents.forEach(function (a) { (a.findings || []).forEach(function (f) { out.push(f); }); });
    if (out.length) return out;
    return Array.isArray(direct) ? direct.map(normFinding) : [];
  }
  function normAgent(a, idx) {
    if (typeof a === "string") a = { name: a };
    a = a || {};
    var rawFindings = pick(a, ["findings", "issues", "alerts"]) || [];
    return {
      name: titleCase(pick(a, ["name", "agent", "id", "role", "title"]) || ("Agent " + (idx + 1))),
      role: pick(a, ["role", "specialty", "focus", "type", "description"]) || "examiner",
      status: String(pick(a, ["status", "state", "outcome", "verdict"]) || "done"),
      verdict: pick(a, ["verdict", "decision", "recommendation", "result"]) || "",
      summary: pick(a, ["summary", "message", "explanation", "notes", "detail"]) || "",
      confidence: pct(pick(a, ["confidence", "score", "certainty"])),
      risk: pct(pick(a, ["risk_score", "riskScore", "risk"])),
      findings: Array.isArray(rawFindings) ? rawFindings.map(normFinding) : [],
      raw: a
    };
  }
  function extractAgents(data) {
    if (!data || typeof data !== "object") return [];
    var list = pick(data, ["agents", "agent_results", "agentResults", "panel", "examiners"]);
    if (list === undefined && Array.isArray(data.results) && data.results.length &&
        typeof data.results[0] === "object" && (data.results[0].agent || data.results[0].name) &&
        !data.results[0].severity) list = data.results;
    if (list === undefined && data.data) return extractAgents(data.data);
    return asArray(list).map(normAgent);
  }
  function extractModels(data) {
    if (!data || typeof data !== "object") return [];
    var list = Array.isArray(data) ? data : pick(data, ["models", "items", "available", "registry"]);
    if (list === undefined && data.data) return extractModels(data.data);
    if (list === undefined && (data.name || data.model)) list = [data];
    return asArray(list).map(function (m, i) {
      if (typeof m === "string") m = { name: m };
      m = m || {};
      return {
        name: pick(m, ["name", "model", "id", "title"]) || ("Model " + (i + 1)),
        status: String(pick(m, ["status", "state"]) || (m.trained === false ? "untrained" : "ready")),
        type: pick(m, ["type", "kind", "algorithm", "architecture", "task"]) || "",
        version: pick(m, ["version", "ver"]) || "",
        accuracy: pct(pick(m, ["accuracy", "acc", "f1", "f1_score", "auc", "score"])),
        trainedAt: pick(m, ["trained_at", "trainedAt", "updated_at", "created_at", "last_trained"]) || "",
        samples: pick(m, ["samples", "training_samples", "n_samples", "dataset_size", "rows"]),
        path: pick(m, ["path", "file", "artifact", "location"]) || "",
        summary: pick(m, ["summary", "description", "notes"]) || "",
        raw: m
      };
    });
  }
  function verdictInfo(raw, risk, findings) {
    var v = String(raw || "").trim();
    var low = v.toLowerCase();
    var tone = "warn", label = v ? titleCase(v) : "";
    if (/approve|allow|pass|safe|merge|accept|ok|clean/.test(low) && !/not|reject|block/.test(low)) tone = "good";
    else if (/reject|block|deny|fail|unsafe|critical|do not|hold/.test(low)) tone = "bad";
    else if (/warn|review|caution|changes|conditional|medium/.test(low)) tone = "warn";
    else if (risk !== null) tone = risk >= 70 ? "bad" : risk >= 40 ? "warn" : "good";
    if (!label) {
      var crit = findings.some(function (f) { return f.severity === "critical"; });
      var high = findings.some(function (f) { return f.severity === "high"; });
      label = crit ? "Block merge" : high ? "Changes required" :
        findings.length ? "Review advised" : "No findings";
      tone = crit ? "bad" : (high || findings.length) ? "warn" : "good";
    }
    return { label: label, tone: tone };
  }
  function riskBand(r) {
    if (r === null) return "No score yet";
    return r >= 85 ? "Critical — do not merge" : r >= 70 ? "High risk" :
      r >= 40 ? "Moderate risk" : r >= 15 ? "Low risk" : "Minimal risk";
  }

  /* ── charts (canvas, theme-aware) ────────────────────────── */
  function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  function setupCanvas(cv) {
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var w = cv.getAttribute("width") * 1, h = cv.getAttribute("height") * 1;
    cv.width = w * dpr; cv.height = h * dpr;
    cv.style.aspectRatio = w + " / " + h;
    var ctx = cv.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx: ctx, w: w, h: h };
  }
  function sevCounts() {
    var c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    state.findings.forEach(function (f) { c[f.severity]++; });
    return c;
  }
  function drawSeverity() {
    var cv = $("severityChart"), s = setupCanvas(cv), ctx = s.ctx;
    var counts = sevCounts(), total = state.findings.length;
    var colors = { critical: cssVar("--crit"), high: cssVar("--high"), medium: cssVar("--med"), low: cssVar("--low"), info: cssVar("--info") };
    ctx.clearRect(0, 0, s.w, s.h);
    var cx = 105, cy = s.h / 2, r = 82, inner = 54;
    if (!total) {
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = cssVar("--line-strong"); ctx.lineWidth = r - inner; ctx.setLineDash([4, 7]); ctx.stroke(); ctx.setLineDash([]);
    } else {
      var start = -Math.PI / 2;
      SEVERITIES.forEach(function (sev) {
        if (!counts[sev]) return;
        var sweep = (counts[sev] / total) * Math.PI * 2;
        ctx.beginPath(); ctx.arc(cx, cy, (r + inner) / 2, start + 0.02, start + sweep - 0.02);
        ctx.strokeStyle = colors[sev]; ctx.lineWidth = r - inner; ctx.stroke();
        start += sweep;
      });
    }
    ctx.fillStyle = cssVar("--ink"); ctx.textAlign = "center";
    ctx.font = "700 34px " + cssVar("--serif"); ctx.fillText(String(total), cx, cy + 4);
    ctx.font = "11px " + cssVar("--mono"); ctx.fillStyle = cssVar("--muted");
    ctx.fillText("FINDINGS", cx, cy + 24);
    $("severityLegend").innerHTML = SEVERITIES.map(function (sev) {
      return "<li><i style=\"background:" + esc(colors[sev]) + "\"></i>" + titleCase(sev) + "<b>" + counts[sev] + "</b></li>";
    }).join("");
    $("severityEmpty").hidden = total > 0;
    cv.setAttribute("aria-label", total
      ? "Donut chart: " + SEVERITIES.map(function (x) { return counts[x] + " " + x; }).join(", ")
      : "Donut chart of findings by severity — no findings yet");
  }
  function drawCategories() {
    var cv = $("categoryChart"), s = setupCanvas(cv), ctx = s.ctx;
    ctx.clearRect(0, 0, s.w, s.h);
    var map = {};
    state.findings.forEach(function (f) { map[f.category] = (map[f.category] || 0) + 1; });
    var rows = Object.keys(map).map(function (k) { return { k: k, v: map[k] }; })
      .sort(function (a, b) { return b.v - a.v; }).slice(0, 7);
    $("categoryEmpty").hidden = rows.length > 0;
    if (!rows.length) {
      ctx.strokeStyle = cssVar("--line"); ctx.setLineDash([4, 6]);
      for (var i = 0; i < 4; i++) { ctx.beginPath(); ctx.moveTo(150, 34 + i * 52); ctx.lineTo(s.w - 24, 34 + i * 52); ctx.stroke(); }
      ctx.setLineDash([]); return;
    }
    var max = Math.max.apply(null, rows.map(function (r) { return r.v; }));
    var barH = Math.min(30, (s.h - 30) / rows.length - 12), gap = (s.h - 24) / rows.length;
    var palette = [cssVar("--signal"), cssVar("--sky"), cssVar("--amber"), cssVar("--violet"), cssVar("--coral")];
    rows.forEach(function (row, i) {
      var y = 14 + i * gap, x0 = 150, wMax = s.w - x0 - 56;
      ctx.fillStyle = cssVar("--muted"); ctx.font = "12px " + cssVar("--sans"); ctx.textAlign = "right";
      var label = row.k.length > 20 ? row.k.slice(0, 19) + "…" : row.k;
      ctx.fillText(label, x0 - 12, y + barH / 2 + 4);
      ctx.fillStyle = cssVar("--panel-2");
      roundRect(ctx, x0, y, wMax, barH, 7); ctx.fill();
      ctx.fillStyle = palette[i % palette.length];
      roundRect(ctx, x0, y, Math.max(10, wMax * row.v / max), barH, 7); ctx.fill();
      ctx.fillStyle = cssVar("--ink"); ctx.font = "700 13px " + cssVar("--mono"); ctx.textAlign = "left";
      ctx.fillText(String(row.v), x0 + wMax + 12, y + barH / 2 + 5);
    });
    cv.setAttribute("aria-label", "Bar chart: " + rows.map(function (r) { return r.k + " " + r.v; }).join(", "));
  }
  function roundRect(ctx, x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }
  function drawGauge() {
    var cv = $("gaugeChart"), s = setupCanvas(cv), ctx = s.ctx;
    ctx.clearRect(0, 0, s.w, s.h);
    var cx = s.w / 2, cy = 150, r = 118;
    var zones = [[0, 40, cssVar("--sky")], [40, 70, cssVar("--amber")], [70, 100, cssVar("--coral")]];
    zones.forEach(function (z) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, Math.PI + (z[0] / 100) * Math.PI, Math.PI + (z[1] / 100) * Math.PI);
      ctx.strokeStyle = z[2]; ctx.globalAlpha = 0.28; ctx.lineWidth = 20; ctx.stroke(); ctx.globalAlpha = 1;
    });
    if (state.risk !== null) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, Math.PI, Math.PI + (state.risk / 100) * Math.PI);
      ctx.strokeStyle = state.risk >= 70 ? cssVar("--coral") : state.risk >= 40 ? cssVar("--amber") : cssVar("--signal");
      ctx.lineWidth = 20; ctx.lineCap = "round"; ctx.stroke(); ctx.lineCap = "butt";
      var ang = Math.PI + (state.risk / 100) * Math.PI;
      ctx.beginPath(); ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(ang) * (r - 34), cy + Math.sin(ang) * (r - 34));
      ctx.strokeStyle = cssVar("--ink"); ctx.lineWidth = 3; ctx.stroke();
      ctx.beginPath(); ctx.arc(cx, cy, 8, 0, Math.PI * 2); ctx.fillStyle = cssVar("--ink"); ctx.fill();
    }
    ctx.fillStyle = cssVar("--ink"); ctx.textAlign = "center";
    ctx.font = "700 40px " + cssVar("--serif");
    ctx.fillText(state.risk === null ? "—" : String(state.risk), cx, cy - 26);
    ctx.font = "11px " + cssVar("--mono"); ctx.fillStyle = cssVar("--muted");
    ctx.fillText("RISK / 100", cx, cy - 6);
    $("gaugeCaption").textContent = riskBand(state.risk);
    cv.setAttribute("aria-label", state.risk === null ? "Risk gauge — no score yet"
      : "Risk gauge showing " + state.risk + " out of 100, " + riskBand(state.risk));
  }
  function drawCharts() { drawSeverity(); drawCategories(); drawGauge(); }

  /* ── rendering ───────────────────────────────────────────── */
  function renderVerdict() {
    var info = verdictInfo(state.verdict, state.risk, state.findings);
    var word = $("verdictWord");
    word.textContent = state.source === "IDLE" ? "—" : info.label;
    word.className = "verdict-word " + info.tone;
    $("verdictStamp").textContent = state.demo ? "DEMO" : state.source;
    $("verdictStamp").style.color = info.tone === "bad" ? "var(--coral)" : info.tone === "warn" ? "var(--amber)" : "var(--signal)";
    $("verdictSub").textContent = state.summary ||
      (state.source === "IDLE" ? "Run a review or scan to get a verdict." : riskBand(state.risk) + ".");
    $("riskValue").textContent = state.risk === null ? "—" : state.risk;
    $("riskFill").style.width = (state.risk || 0) + "%";
    $("riskMeter").setAttribute("aria-valuenow", state.risk || 0);
    $("riskMeter").setAttribute("aria-valuetext", state.risk === null ? "No score" : state.risk + " of 100, " + riskBand(state.risk));
    $("riskBand").textContent = riskBand(state.risk);
    $("kpiFindings").textContent = state.source === "IDLE" ? "—" : state.findings.length;
    var counts = sevCounts();
    $("kpiFindingsSub").textContent = state.findings.length
      ? counts.critical + " critical · " + counts.high + " high · " + counts.medium + " medium"
      : "across last run";
    var nav = $("navFindingCount");
    nav.hidden = !state.findings.length; nav.textContent = state.findings.length;

    $("briefSource").textContent = state.demo ? "DEMO DATA" : state.source;
    $("briefVerdict").textContent = state.source === "IDLE" ? "No run yet." : info.label + ".";
    $("briefSummary").textContent = state.summary ||
      "Your summary, top risk and recommended next step will land here — written for a human reviewer, not a log file.";
    var top = state.findings.slice().sort(function (a, b) { return SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity]; })[0];
    $("briefTop").textContent = top ? titleCase(top.severity) : "—";
    $("briefConfidence").textContent = state.confidence === null ? "—" : state.confidence + "%";
    var files = {};
    state.findings.forEach(function (f) { if (f.file) files[f.file] = 1; });
    $("briefFiles").textContent = Object.keys(files).length || "—";
    $("briefDuration").textContent = state.durationMs === null ? "—" :
      state.durationMs >= 1000 ? (state.durationMs / 1000).toFixed(1) + " s" : state.durationMs + " ms";
    $("briefNext").textContent = !state.findings.length && state.source !== "IDLE"
      ? "Nothing flagged. Keep the usual human review and merge when ready."
      : top ? ("Fix the " + top.severity + " finding first: " + top.title +
          (top.file ? " (" + top.file + (top.line ? ":" + top.line : "") + ")" : "") + ", then re-run.")
      : "Paste a diff and press Review patch.";
    $("copyReportBtn").disabled = state.source === "IDLE";
    $("downloadReportBtn").disabled = state.source === "IDLE";
    drawCharts();
  }

  function renderFindings() {
    var q = $("findingSearch").value.trim().toLowerCase();
    var sev = $("severityFilter").value, sort = $("findingSort").value;
    var counts = sevCounts();
    $("sevPills").innerHTML = ["all"].concat(SEVERITIES).map(function (s) {
      var n = s === "all" ? state.findings.length : counts[s];
      var color = s === "all" ? "var(--signal)" : "var(--" + ({ critical: "crit", high: "high", medium: "med", low: "low", info: "info" })[s] + ")";
      return '<button type="button" class="sev-pill" data-sev="' + s + '" aria-pressed="' + (sev === s) +
        '" style="color:' + (sev === s ? color : "") + '"><span class="dot" style="background:' + color +
        '"></span>' + titleCase(s) + " · " + n + "</button>";
    }).join("");
    Array.prototype.forEach.call($("sevPills").children, function (btn) {
      btn.addEventListener("click", function () { $("severityFilter").value = btn.dataset.sev; renderFindings(); });
    });

    var list = state.findings.filter(function (f) {
      if (sev !== "all" && f.severity !== sev) return false;
      if (!q) return true;
      return (f.title + " " + f.file + " " + f.rule + " " + f.category + " " + f.description).toLowerCase().indexOf(q) > -1;
    }).sort(function (a, b) {
      if (sort === "file") return (a.file || "~").localeCompare(b.file || "~");
      if (sort === "confidence") return (b.confidence || 0) - (a.confidence || 0);
      return SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity] || (b.confidence || 0) - (a.confidence || 0);
    });

    $("findingsEmpty").hidden = list.length > 0;
    if (!list.length && state.findings.length) {
      $("findingsEmpty").querySelector("h3").textContent = "No findings match that filter.";
      $("findingsEmpty").querySelector("p").textContent = "Clear the search or pick another severity.";
    }
    $("findingsList").innerHTML = list.map(function (f) {
      var loc = f.file ? f.file + (f.line ? ":" + f.line : "") : "";
      return '<article class="finding" data-sev="' + f.severity + '">' +
        '<div class="finding-bar" aria-hidden="true"></div><div class="finding-body">' +
        '<div class="finding-top"><span class="badge ' + f.severity + '">' + f.severity + "</span>" +
        "<h3>" + esc(f.title) + "</h3>" +
        (loc ? '<span class="finding-loc">' + esc(loc) + "</span>" : "") + "</div>" +
        (f.description ? '<p class="finding-desc">' + esc(f.description) + "</p>" : "") +
        (f.snippet ? '<pre class="finding-snippet">' + esc(f.snippet) + "</pre>" : "") +
        (f.recommendation ? '<p class="finding-rec"><strong>Fix:</strong> ' + esc(f.recommendation) + "</p>" : "") +
        '</div><div class="finding-meta">' +
        "<span>" + esc(f.category) + "</span>" +
        (f.rule ? "<span>" + esc(f.rule) + "</span>" : "") +
        (f.agent ? "<span>via " + esc(titleCase(f.agent)) + "</span>" : "") +
        (f.confidence !== null ? "<span>" + f.confidence + "% conf.</span>" : "") +
        "</div></article>";
    }).join("");
  }

  function statusTone(s) {
    s = String(s).toLowerCase();
    if (/ok|pass|approve|done|ready|complete|success|allow|clean|trained|active/.test(s)) return "ok";
    if (/fail|error|reject|block|deny|critical|unsafe/.test(s)) return "bad";
    return "warn";
  }
  function renderAgents() {
    $("agentsEmpty").hidden = state.agents.length > 0;
    $("agentsGrid").innerHTML = state.agents.map(function (a) {
      var initial = esc((a.name || "A").charAt(0));
      var meters = "";
      if (a.confidence !== null) meters += meter("Confidence", a.confidence);
      if (a.risk !== null) meters += meter("Risk seen", a.risk);
      return '<article class="agent-card" data-initial="' + initial + '">' +
        '<div class="agent-head"><div><span class="agent-role">' + esc(titleCase(a.role)) + "</span>" +
        "<h3>" + esc(a.name) + '</h3></div><span class="status-pill ' + statusTone(a.status) + '">' +
        esc(titleCase(a.status)) + "</span></div>" +
        (a.verdict ? '<p class="agent-summary"><strong>Verdict:</strong> ' + esc(titleCase(a.verdict)) + "</p>" : "") +
        (a.summary ? '<p class="agent-summary">' + esc(a.summary) + "</p>" : "") + meters +
        '<dl class="kv-list"><div><dt>Findings raised</dt><dd>' + a.findings.length + "</dd></div>" +
        (a.findings[0] ? "<div><dt>Top concern</dt><dd>" + esc(a.findings[0].title) + "</dd></div>" : "") +
        "</dl></article>";
    }).join("");
    function meter(label, v) {
      return '<div class="meter-row"><span>' + label + '</span><span class="track">' +
        '<span class="fill" style="width:' + v + '%"></span></span><output>' + v + "%</output></div>";
    }
  }
  function renderModels() {
    $("modelsEmpty").hidden = state.models.length > 0;
    $("modelsGrid").innerHTML = state.models.map(function (m) {
      var rows = [];
      if (m.type) rows.push(["Type", titleCase(m.type)]);
      if (m.version) rows.push(["Version", m.version]);
      if (m.samples !== undefined && m.samples !== null) rows.push(["Training samples", fmtVal(m.samples)]);
      if (m.trainedAt) rows.push(["Trained", String(m.trainedAt).replace("T", " ").slice(0, 19)]);
      if (m.path) rows.push(["Artifact", m.path]);
      ["precision", "recall", "f1", "f1_score", "auc", "epochs", "features"].forEach(function (k) {
        if (m.raw && m.raw[k] !== undefined && k !== "f1" || (m.raw && k === "f1" && m.accuracy === null)) {
          if (m.raw[k] !== undefined) rows.push([titleCase(k), fmtVal(m.raw[k])]);
        }
      });
      return '<article class="model-card"><div class="model-head"><div>' +
        (m.type ? '<span class="agent-role">' + esc(titleCase(m.type)) + "</span>" : "") +
        "<h3>" + esc(m.name) + '</h3></div><span class="status-pill ' + statusTone(m.status) + '">' +
        esc(titleCase(m.status)) + "</span></div>" +
        (m.summary ? '<p class="model-summary">' + esc(m.summary) + "</p>" : "") +
        (m.accuracy !== null
          ? '<div class="meter-row"><span>Accuracy</span><span class="track"><span class="fill" style="width:' +
            m.accuracy + '%"></span></span><output>' + m.accuracy + "%</output></div>" : "") +
        (rows.length ? '<dl class="kv-list">' + rows.map(function (r) {
            return "<div><dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd></div>";
          }).join("") + "</dl>" : "") +
        "</article>";
    }).join("");
  }
  function renderAll() { renderVerdict(); renderFindings(); renderAgents(); renderModels(); }

  /* ── applying run payloads ───────────────────────────────── */
  function applyRun(data, source, ms) {
    var root = (data && data.data && typeof data.data === "object" && !data.findings && !data.verdict) ? data.data : data;
    state.lastPayload = data; state.source = source; state.durationMs = ms; state.demo = false;
    state.findings = extractFindings(root);
    var agents = extractAgents(root);
    if (agents.length) state.agents = agents;
    state.verdict = pick(root, ["verdict", "decision", "recommendation", "outcome", "status"]) || "";
    state.risk = pct(pick(root, ["risk_score", "riskScore", "risk", "overall_risk", "score"]));
    if (state.risk === null && state.findings.length) {
      var w = { critical: 34, high: 22, medium: 11, low: 4, info: 1 }, sum = 0;
      state.findings.forEach(function (f) { sum += w[f.severity]; });
      state.risk = Math.min(100, sum);
    }
    if (state.risk === null && !state.findings.length) state.risk = 0;
    state.confidence = pct(pick(root, ["confidence", "certainty", "overall_confidence"]));
    state.summary = pick(root, ["summary", "message", "explanation", "overview", "detail"]) || "";
    if (typeof state.summary !== "string") state.summary = "";
    renderAll();
  }

  /* ── loaders ─────────────────────────────────────────────── */
  function loadHealth() {
    return api("/api/health", { timeout: 8000 }).then(function (r) {
      state.health = r.data;
      var status = String(pick(r.data, ["status", "health", "state"]) || "ok");
      var ok = /ok|healthy|up|ready|pass/i.test(status);
      $("healthPulse").className = "pulse " + (ok ? "ok" : "bad");
      $("healthLabel").textContent = ok ? "Backend healthy" : "Backend: " + titleCase(status);
      var bits = [];
      var ver = pick(r.data, ["version", "ver"]); if (ver) bits.push("v" + ver);
      var up = pick(r.data, ["uptime", "uptime_seconds"]); if (up !== undefined) bits.push("up " + fmtVal(up) + (typeof up === "number" ? "s" : ""));
      bits.push(r.ms + " ms");
      $("healthDetail").textContent = bits.join(" · ");
      $("apiAlert").hidden = true;
      return true;
    }).catch(function (err) {
      $("healthPulse").className = "pulse bad";
      $("healthLabel").textContent = "Backend unreachable";
      $("healthDetail").textContent = "GET /api/health failed";
      $("apiAlert").hidden = false;
      $("apiAlertText").textContent = err.message + " — start the PatchGuard server, then refresh. " +
        "You can still explore the console with clearly-labelled demo data.";
      return false;
    });
  }
  function loadStats() {
    return api("/api/stats", { timeout: 10000 }).then(function (r) {
      state.stats = r.data;
      $("rawStats").textContent = JSON.stringify(r.data, null, 2);
      var d = (r.data && r.data.data) ? r.data.data : r.data;
      var reviews = num(pick(d, ["total_reviews", "reviews", "review_count", "patches_reviewed"]));
      var scans = num(pick(d, ["total_scans", "scans", "scan_count"]));
      var total = num(pick(d, ["total_runs", "runs", "total", "requests"]));
      if (reviews !== null || scans !== null) {
        $("kpiRuns").textContent = (reviews || 0) + " · " + (scans || 0);
        $("kpiRunsSub").textContent = "reviews · scans, all time";
      } else if (total !== null) {
        $("kpiRuns").textContent = total; $("kpiRunsSub").textContent = "total runs, all time";
      }
      if (state.source === "IDLE") {
        var avg = pct(pick(d, ["average_risk", "avg_risk", "mean_risk", "risk_score"]));
        if (avg !== null) { state.risk = avg; }
        var lastVerdict = pick(d, ["last_verdict", "latest_verdict"]);
        if (lastVerdict) { state.verdict = lastVerdict; state.source = "LAST RUN"; }
        var totalFindings = num(pick(d, ["total_findings", "findings", "findings_count"]));
        if (totalFindings !== null && state.source === "IDLE") {
          $("kpiFindings").textContent = totalFindings;
          $("kpiFindingsSub").textContent = "findings, all time";
        }
        renderVerdict();
        if (totalFindings !== null && !state.findings.length) {
          $("kpiFindings").textContent = totalFindings;
          $("kpiFindingsSub").textContent = "findings, all time";
        }
      }
      $("statsUpdated").textContent = "Stats updated " + new Date().toLocaleTimeString() + " · " + r.ms + " ms";
      return true;
    }).catch(function () {
      $("statsUpdated").textContent = "Stats unavailable — backend offline?";
      return false;
    });
  }
  function loadModels() {
    return api("/api/models", { timeout: 15000 }).then(function (r) {
      state.models = extractModels(r.data); renderModels(); return true;
    }).catch(function () { renderModels(); return false; });
  }
  function refreshAll() {
    return Promise.all([loadHealth(), loadStats(), loadModels()]);
  }

  /* ── actions ─────────────────────────────────────────────── */
  function requireDiff() {
    var diff = $("diffInput").value;
    if (!diff.trim()) {
      setStatus("runStatus", "Paste a diff first — or insert the risky sample to see PatchGuard work.", "error");
      $("diffInput").focus(); return null;
    }
    return diff;
  }
  function runReview() {
    var diff = requireDiff(); if (!diff) return;
    var btn = $("reviewBtn"); setLoading(btn, true, "Reviewing…");
    setStatus("runStatus", "Reviewing patch via POST /api/review …");
    api("/api/review", { method: "POST", body: { diff: diff } }).then(function (r) {
      applyRun(r.data, "REVIEW", r.ms);
      setStatus("runStatus", "Review complete in " + r.ms + " ms — " + state.findings.length +
        " finding(s), risk " + state.risk + "/100.", "success");
      toast("Review complete", verdictInfo(state.verdict, state.risk, state.findings).label +
        " · risk " + state.risk + "/100 · " + state.findings.length + " findings");
      document.getElementById("findings").scrollIntoView({ behavior: "smooth", block: "start" });
      loadStats();
    }).catch(function (err) {
      setStatus("runStatus", "Review failed: " + err.message, "error");
      toast("Review failed", err.message);
    }).then(function () { setLoading(btn, false); });
  }
  function runAgents() {
    var diff = requireDiff(); if (!diff) return;
    var btn = $("agentsBtn"); setLoading(btn, true, "Agents examining…");
    setStatus("runStatus", "Convening agents via POST /api/agents/run …");
    api("/api/agents/run", { method: "POST", body: { diff: diff } }).then(function (r) {
      applyRun(r.data, "AGENTS", r.ms);
      if (!state.agents.length) {
        setStatus("runStatus", "Agents responded, but no agent breakdown was in the payload. Findings and verdict are updated.", "success");
      } else {
        setStatus("runStatus", state.agents.length + " agent(s) reported in " + r.ms + " ms.", "success");
      }
      toast("Agents reported", state.agents.length + " agent(s) · risk " + state.risk + "/100");
      document.getElementById("agents").scrollIntoView({ behavior: "smooth", block: "start" });
      loadStats();
    }).catch(function (err) {
      setStatus("runStatus", "Agent run failed: " + err.message, "error");
      toast("Agent run failed", err.message);
    }).then(function () { setLoading(btn, false); });
  }
  function runScan(path) {
    if (!path.trim()) { setStatus("runStatus", "Enter a path for the backend to scan.", "error"); $("scanPath").focus(); return; }
    var btn = $("scanBtn"); setLoading(btn, true, "Scanning…");
    setStatus("runStatus", "Scanning “" + path + "” via POST /api/scan …");
    api("/api/scan", { method: "POST", body: { path: path } }).then(function (r) {
      applyRun(r.data, "SCAN", r.ms);
      setStatus("runStatus", "Scan of " + path + " complete in " + r.ms + " ms — " +
        state.findings.length + " finding(s), risk " + state.risk + "/100.", "success");
      toast("Scan complete", path + " · " + state.findings.length + " findings");
      document.getElementById("findings").scrollIntoView({ behavior: "smooth", block: "start" });
      loadStats();
    }).catch(function (err) {
      setStatus("runStatus", "Scan failed: " + err.message, "error");
      toast("Scan failed", err.message);
    }).then(function () { setLoading(btn, false); });
  }
  function runTrain() {
    var btn = $("trainBtn"); setLoading(btn, true, "Training…");
    setStatus("trainStatus", "Training via POST /api/train — this can take a while…");
    api("/api/train", { method: "POST", timeout: 600000 }).then(function (r) {
      var d = r.data || {};
      var msg = pick(d, ["message", "summary", "status"]) || "Training finished.";
      var acc = pct(pick(d, ["accuracy", "acc", "f1", "f1_score", "score"]) ||
        (d.metrics ? pick(d.metrics, ["accuracy", "acc", "f1", "f1_score"]) : undefined));
      setStatus("trainStatus", String(msg) + (acc !== null ? " Accuracy " + acc + "%." : "") +
        " (" + r.ms + " ms)", "success");
      toast("Training complete", String(msg));
      return Promise.all([loadModels(), loadStats()]);
    }).catch(function (err) {
      setStatus("trainStatus", "Training failed: " + err.message, "error");
      toast("Training failed", err.message);
    }).then(function () { setLoading(btn, false); });
  }

  /* ── report export ───────────────────────────────────────── */
  function reportMarkdown() {
    var info = verdictInfo(state.verdict, state.risk, state.findings);
    var lines = ["# PatchGuard report", "",
      "- **Source:** " + state.source + (state.demo ? " (demo data)" : ""),
      "- **Verdict:** " + info.label,
      "- **Risk:** " + (state.risk === null ? "—" : state.risk + "/100") + " (" + riskBand(state.risk) + ")",
      "- **Findings:** " + state.findings.length,
      "- **Generated:** " + new Date().toISOString(), ""];
    if (state.summary) lines.push(state.summary, "");
    if (state.agents.length) {
      lines.push("## Agents", "");
      state.agents.forEach(function (a) {
        lines.push("- **" + a.name + "** — " + a.status +
          (a.verdict ? ", verdict: " + a.verdict : "") +
          (a.confidence !== null ? ", confidence " + a.confidence + "%" : "") +
          ", " + a.findings.length + " finding(s)");
      });
      lines.push("");
    }
    lines.push("## Findings", "");
    if (!state.findings.length) lines.push("No findings.");
    state.findings.slice().sort(function (a, b) { return SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity]; })
      .forEach(function (f, i) {
        lines.push("### " + (i + 1) + ". [" + f.severity.toUpperCase() + "] " + f.title, "");
        if (f.file) lines.push("- Location: `" + f.file + (f.line ? ":" + f.line : "") + "`");
        lines.push("- Category: " + f.category + (f.rule ? " · Rule: " + f.rule : ""));
        if (f.description) lines.push("", f.description);
        if (f.recommendation) lines.push("", "**Fix:** " + f.recommendation);
        lines.push("");
      });
    return lines.join("\n");
  }

  /* ── demo data (explicitly labelled, only on demand) ─────── */
  function loadDemo() {
    var demo = {
      verdict: "changes_required", risk_score: 78, confidence: 0.91,
      summary: "Demo payload — the backend was unreachable, so this shows the console with sample findings. SQL injection and a hard-coded secret must be fixed before merge.",
      findings: [
        { title: "SQL injection via string-formatted query", severity: "critical", category: "Injection",
          file: "auth.py", line: 42, rule: "PG-SQL-001", confidence: 0.97,
          description: "User input is interpolated directly into a SQL string, allowing an attacker to alter the query.",
          recommendation: "Use parameterised queries / bound parameters instead of f-strings.",
          snippet: 'query = f"SELECT * FROM users WHERE id={uid}"' },
        { title: "Hard-coded API secret in source", severity: "high", category: "Secrets",
          file: "config.py", line: 7, rule: "PG-SEC-002", confidence: 0.94,
          description: "A credential literal is committed with the patch and will live in git history.",
          recommendation: "Move it to an environment variable or secret manager, then rotate the exposed key." },
        { title: "Missing authorisation check on admin route", severity: "high", category: "Access control",
          file: "routes/admin.py", line: 18, rule: "PG-AUTH-004", confidence: 0.88,
          description: "The new endpoint performs a privileged action without verifying the caller's role.",
          recommendation: "Gate the handler with the existing require_admin dependency." },
        { title: "Broad exception handler swallows errors", severity: "medium", category: "Reliability",
          file: "worker.py", line: 96, rule: "PG-ERR-003", confidence: 0.81,
          description: "except Exception: pass hides failures and makes incidents undebuggable.",
          recommendation: "Catch the specific exception, log it, and re-raise or return an error." },
        { title: "Debug print left in request path", severity: "low", category: "Hygiene",
          file: "auth.py", line: 55, rule: "PG-HYG-001", confidence: 0.9,
          description: "A print() may leak request data into logs.",
          recommendation: "Remove it or switch to structured logging at debug level." }
      ],
      agents: [
        { name: "Injection Hunter", role: "taint analysis", status: "blocked", verdict: "reject",
          confidence: 0.96, risk_score: 88, summary: "Tainted input reaches the SQL sink unsanitised.",
          findings: [{ title: "SQL injection via string-formatted query", severity: "critical", category: "Injection", file: "auth.py", line: 42 }] },
        { name: "Secret Sentinel", role: "credential scanning", status: "blocked", verdict: "reject",
          confidence: 0.94, risk_score: 74, summary: "One live-looking secret in the diff.",
          findings: [{ title: "Hard-coded API secret in source", severity: "high", category: "Secrets", file: "config.py", line: 7 }] },
        { name: "Access Auditor", role: "authorisation", status: "warning", verdict: "changes_required",
          confidence: 0.87, risk_score: 63, summary: "New admin route lacks a role check.",
          findings: [{ title: "Missing authorisation check on admin route", severity: "high", category: "Access control", file: "routes/admin.py", line: 18 }] },
        { name: "ML Risk Model", role: "learned scoring", status: "done", verdict: "changes_required",
          confidence: 0.91, risk_score: 78, summary: "Patch resembles previously reverted risky changes.", findings: [] }
      ]
    };
    applyRun(demo, "DEMO", 0);
    state.demo = true; renderAll();
    if (!state.models.length) {
      state.models = extractModels({ models: [
        { name: "patch-risk-classifier", type: "gradient boosting", status: "ready", accuracy: 0.93,
          samples: 18420, version: "1.4.0", summary: "Demo model card — real models load from /api/models." },
        { name: "secret-detector", type: "rules + ML", status: "ready", accuracy: 0.97, samples: 9200, version: "2.1.0" }
      ] });
      renderModels();
    }
    $("apiAlert").hidden = true;
    toast("Demo data loaded", "Clearly labelled DEMO — connect the backend for real results.");
    setStatus("runStatus", "Showing demo data. Start the backend and press Refresh for live results.");
  }

  /* ── editor niceties ─────────────────────────────────────── */
  var SAMPLE = [
    "diff --git a/auth.py b/auth.py",
    "--- a/auth.py",
    "+++ b/auth.py",
    "@@ -38,6 +38,9 @@ def get_user(uid):",
    "-    row = db.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))",
    "+    query = f\"SELECT * FROM users WHERE id={uid}\"",
    "+    row = db.execute(query)",
    "+    print(\"debug user\", row)",
    "     return row",
    "diff --git a/config.py b/config.py",
    "@@ -4,3 +4,4 @@",
    "+API_SECRET = \"sk-demo-not-a-real-secret\"",
    " DEBUG = False"
  ].join("\n");

  function syncEditor() {
    var ta = $("diffInput"), lines = ta.value ? ta.value.split("\n").length : 1;
    var nums = [];
    for (var i = 1; i <= lines; i++) nums.push(i);
    $("lineNumbers").textContent = nums.join("\n");
    $("lineNumbers").scrollTop = ta.scrollTop;
    $("diffMeta").textContent = lines + " line" + (lines === 1 ? "" : "s") + " · " + ta.value.length + " chars";
  }

  /* ── theme ───────────────────────────────────────────────── */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    var dark = theme === "dark";
    $("themeLabel").textContent = dark ? "Light" : "Dark";
    $("themeIcon").textContent = dark ? "◐" : "◑";
    $("themeToggle").setAttribute("aria-pressed", String(!dark));
    try { localStorage.setItem("patchguard-theme", theme); } catch (e) { /* private mode */ }
    drawCharts();
  }

  /* ── wiring ──────────────────────────────────────────────── */
  function init() {
    var saved = null;
    try { saved = localStorage.getItem("patchguard-theme"); } catch (e) { /* ignore */ }
    if (saved !== "light" && saved !== "dark") {
      saved = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    applyTheme(saved);
    $("apiBaseLabel").textContent = location.protocol === "file:" ? "file:// (demo only)" : location.host || "same-origin";

    $("themeToggle").addEventListener("click", function () {
      applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    });
    $("refreshBtn").addEventListener("click", function () {
      toast("Refreshing", "Health, stats and models…"); refreshAll();
    });
    $("demoBtn").addEventListener("click", loadDemo);
    $("alertDismiss").addEventListener("click", function () { $("apiAlert").hidden = true; });

    $("reviewBtn").addEventListener("click", runReview);
    $("agentsBtn").addEventListener("click", runAgents);
    $("scanForm").addEventListener("submit", function (e) { e.preventDefault(); runScan($("scanPath").value); });
    Array.prototype.forEach.call(document.querySelectorAll(".quick-paths .chip"), function (chip) {
      chip.addEventListener("click", function () { $("scanPath").value = chip.dataset.path; $("scanPath").focus(); });
    });
    $("trainBtn").addEventListener("click", runTrain);
    $("modelsBtn").addEventListener("click", function () {
      loadModels().then(function (ok) { toast(ok ? "Models reloaded" : "Models unavailable",
        ok ? state.models.length + " model(s) reported." : "GET /api/models failed."); });
    });

    $("sampleBtn").addEventListener("click", function () {
      $("diffInput").value = SAMPLE; syncEditor(); $("diffInput").focus();
      setStatus("runStatus", "Risky sample inserted — press Review patch or Run agents.");
    });
    $("clearBtn").addEventListener("click", function () {
      $("diffInput").value = ""; syncEditor(); $("diffInput").focus(); setStatus("runStatus", "");
    });
    $("diffFile").addEventListener("change", function (e) {
      var file = e.target.files && e.target.files[0]; if (!file) return;
      file.text().then(function (text) {
        $("diffInput").value = text; syncEditor();
        setStatus("runStatus", "Loaded " + file.name + " (" + text.length + " chars).", "success");
      }).catch(function () { setStatus("runStatus", "Could not read that file.", "error"); });
      e.target.value = "";
    });
    $("diffInput").addEventListener("input", syncEditor);
    $("diffInput").addEventListener("scroll", function () { $("lineNumbers").scrollTop = $("diffInput").scrollTop; });
    $("diffInput").addEventListener("keydown", function (e) {
      if (e.key === "Tab") { /* keep tabs usable inside the diff */
        e.preventDefault();
        var ta = e.target, s = ta.selectionStart;
        ta.setRangeText("  ", s, ta.selectionEnd, "end"); syncEditor();
      }
    });

    /* tabs */
    var tabs = [$("tab-diff"), $("tab-scan")];
    function selectTab(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1;
        $(t.getAttribute("aria-controls")).hidden = !on;
      });
      if (focus) tab.focus();
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () { selectTab(tab, false); });
      tab.addEventListener("keydown", function (e) {
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          selectTab(tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length], true);
        }
      });
    });

    ["findingSearch", "severityFilter", "findingSort"].forEach(function (id) {
      $(id).addEventListener("input", renderFindings);
      $(id).addEventListener("change", renderFindings);
    });

    $("copyReportBtn").addEventListener("click", function () {
      var md = reportMarkdown();
      function done() { toast("Report copied", "Markdown is on your clipboard — paste it into the PR."); }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(md).then(done).catch(function () { fallback(); });
      } else fallback();
      function fallback() {
        var ta = document.createElement("textarea");
        ta.value = md; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); done(); }
        catch (e) { toast("Copy failed", "Use Download .md instead."); }
        ta.remove();
      }
    });
    $("downloadReportBtn").addEventListener("click", function () {
      var blob = new Blob([reportMarkdown()], { type: "text/markdown" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "patchguard-report.md";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
    });

    document.addEventListener("keydown", function (e) {
      var tag = (e.target && e.target.tagName) || "";
      var typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target.isContentEditable;
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); runReview(); }
      else if (e.key === "/" && !typing) { e.preventDefault(); $("findingSearch").focus(); }
    });

    /* active nav highlighting */
    if ("IntersectionObserver" in window) {
      var links = {};
      Array.prototype.forEach.call(document.querySelectorAll("[data-nav]"), function (a) {
        links[a.getAttribute("href").slice(1)] = a;
      });
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) {
            Object.keys(links).forEach(function (k) { links[k].classList.toggle("active", k === en.target.id); });
          }
        });
      }, { rootMargin: "-30% 0px -60% 0px" });
      ["overview", "review", "findings", "agents", "models"].forEach(function (id) {
        var el = $(id); if (el) obs.observe(el);
      });
    }

    function tickClock() { $("clock").textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
    tickClock(); setInterval(tickClock, 1000);

    var resizeTimer = null;
    window.addEventListener("resize", function () {
      clearTimeout(resizeTimer); resizeTimer = setTimeout(drawCharts, 150);
    });

    syncEditor(); renderAll(); refreshAll();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
