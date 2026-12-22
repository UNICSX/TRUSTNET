// TRUSTNET web dashboard.
// Talks to the FastAPI server. Every value from the API is inserted with
// textContent, never innerHTML: agent output can echo attacker-controlled
// text from the email under investigation.

"use strict";

// Set window.TRUSTNET_API to point at an API on another origin.
const API = (window.TRUSTNET_API || "").replace(/\/$/, "");
const POLL_MS = 2000;

const AGENTS = [
  ["phishing", "Phishing Agent"],
  ["threat", "Threat Hunter"],
  ["soc", "SOC Alert Triage"],
];

const EVIDENCE = [
  ["domains", "Domains"],
  ["urls", "URLs"],
  ["ips", "IP addresses"],
  ["users", "Users"],
  ["processes", "Processes"],
  ["artifacts", "Other artifacts"],
];

const SAMPLE =
  "Received an email from support@micros0ft-security.com asking users to " +
  "verify their Office365 credentials immediately. The email contains the " +
  "link https://micros0ft-login-security.xyz — please investigate whether " +
  "this is a phishing campaign.";

const $ = (id) => document.getElementById(id);

let pollTimer = null;
let startedAt = null;

// ---------------------------------------------------------------- helpers

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

function badge(label) {
  const text = String(label ?? "Unknown");
  const cls = text.toLowerCase().replace(/[^a-z]/g, "") || "unknown";
  return el("span", { class: `badge ${cls}`, text: titleCase(text) });
}

function titleCase(s) {
  return String(s).replace(/\w\S*/g, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase());
}

function pct(value) {
  if (value === null || value === undefined || value === "" || value === "-") return "–";
  const n = Number(value);
  return Number.isFinite(n) ? `${Math.round(n)}%` : String(value);
}

function stringify(value) {
  if (value === null || value === undefined) return "";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

async function api(path, options) {
  const res = await fetch(API + path, options);
  let body = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) {
    const detail = body && body.detail;
    const message = Array.isArray(detail)
      ? detail.map((d) => d.msg).join("; ")
      : detail || `Request failed (${res.status})`;
    throw new Error(message);
  }
  return body;
}

// ---------------------------------------------------------------- clock

function tickClock() {
  $("clock").textContent = new Date().toLocaleTimeString([], { hour12: false });
}
tickClock();
setInterval(tickClock, 1000);

// ---------------------------------------------------------------- state

function setStatus(state, label) {
  const pill = $("statusPill");
  pill.dataset.state = state;
  pill.textContent = label;
}

function setBusy(busy) {
  $("startBtn").disabled = busy;
  $("sampleBtn").disabled = busy;
  $("query").readOnly = busy;
  $("startBtn").textContent = busy ? "Investigating…" : "Start investigation";
}

function showError(message) {
  const box = $("formError");
  box.hidden = !message;
  box.textContent = message || "";
}

function setStage(name, status) {
  const stage = document.querySelector(`.stage[data-stage="${name}"]`);
  stage.querySelector(".badge").replaceWith(badge(status));
}

function resetView() {
  for (const name of ["coordinator", "phishing", "threat", "soc"]) setStage(name, "Waiting");
  renderAgents({});
  $("report").replaceChildren(el("p", { class: "muted", text: "Investigation in progress…" }));
  $("timeline").replaceChildren(el("p", { class: "muted", text: "No events yet." }));
  renderRuntime({});
  $("evidence").replaceChildren(el("div", { class: "card" }, el("p", { class: "muted", text: "No evidence yet." })));
  const dl = $("downloadBtn");
  dl.classList.add("disabled");
  dl.setAttribute("aria-disabled", "true");
  dl.removeAttribute("href");
  $("exportNote").textContent = "No report available yet.";
}

// ---------------------------------------------------------------- render

function renderAgents(agents) {
  const cards = AGENTS.map(([key, title]) => {
    const a = agents[key] || {
      status: "Waiting", risk: "-", confidence: null,
      summary: "Waiting for investigation.", tools: [],
    };
    const tools = (a.tools || []).length
      ? el("ul", { class: "tools" }, ...a.tools.map((t) => el("li", { text: stringify(t) })))
      : el("p", { class: "muted", text: "No tools executed." });

    return el("article", { class: "card agent-card" },
      el("h3", {}, el("span", { text: title }), badge(a.status)),
      el("dl", {},
        el("dt", { text: "Risk" }), el("dd", { text: a.risk ?? "-" }),
        el("dt", { text: "Confidence" }), el("dd", { text: pct(a.confidence) }),
      ),
      el("p", { class: "summary", text: a.summary || "No analysis available." }),
      tools,
    );
  });
  $("agents").replaceChildren(...cards);
}

function renderReport(report) {
  const recs = report.recommendations || [];
  $("report").replaceChildren(
    el("div", { class: "report" },
      el("div", { class: "report-top" },
        el("div", {}, el("span", { class: "label", text: "Overall risk" }), badge(report.overall_risk)),
        el("div", {}, el("span", { class: "label", text: "Confidence" }),
          el("span", { class: "value", text: pct(report.confidence) })),
      ),
      el("h4", { text: "Final verdict" }),
      el("p", { class: "verdict", text: stringify(report.verdict) }),
      el("h4", { text: "Executive summary" }),
      el("p", { text: stringify(report.executive_summary) }),
      recs.length ? el("h4", { text: "Recommended actions" }) : null,
      recs.length ? el("ol", { class: "recs" }, ...recs.map((r) => el("li", { text: stringify(r) }))) : null,
    ),
  );
}

function renderTimeline(events) {
  if (!events.length) {
    $("timeline").replaceChildren(el("p", { class: "muted", text: "No events recorded." }));
    return;
  }
  $("timeline").replaceChildren(
    el("ol", { class: "timeline" },
      ...events.map((e) =>
        el("li", {},
          el("time", { text: e.time }),
          el("div", {},
            el("div", { class: "who", text: `${e.agent} · ${e.status}` }),
            el("div", { class: "what", text: stringify(e.task) }),
          ),
        ),
      ),
    ),
  );
}

function renderRuntime(runtime) {
  for (const node of document.querySelectorAll("#runtime .stat-value")) {
    const value = runtime[node.dataset.k];
    node.textContent = value === undefined ? "–"
      : node.dataset.k === "runtime_seconds" ? `${value}s` : String(value);
  }
}

function renderEvidence(evidence) {
  const cards = EVIDENCE
    .filter(([key]) => (evidence[key] || []).length)
    .map(([key, label]) =>
      el("div", { class: key === "artifacts" ? "card ioc wide" : "card ioc" },
        el("h3", { text: label }),
        el("ul", {}, ...evidence[key].map((v) => el("li", {
          text: typeof v === "object"
            ? Object.entries(v).map(([k, x]) => `${k}: ${stringify(x)}`).join(", ")
            : stringify(v),
        }))),
      ));
  $("evidence").replaceChildren(
    ...(cards.length ? cards : [el("div", { class: "card" }, el("p", { class: "muted", text: "No indicators found." }))]),
  );
}

function renderResult(jobId, result) {
  setStage("coordinator", "Completed");
  const done = new Set(result.completed_agents || []);
  const failed = new Set(result.failed_agents || []);
  for (const [key] of AGENTS) {
    const card = (result.agents || {})[key];
    setStage(key, failed.has(key) ? "Failed" : done.has(key) ? "Completed" : card ? card.status : "Skipped");
  }
  renderAgents(result.agents || {});
  renderReport(result.report || {});
  renderTimeline(result.timeline || []);
  renderRuntime(result.runtime || {});
  renderEvidence(result.evidence || {});

  const dl = $("downloadBtn");
  dl.href = `${API}/api/investigations/${jobId}/report`;
  dl.classList.remove("disabled");
  dl.removeAttribute("aria-disabled");
  $("exportNote").textContent = "Full coordinator output, as JSON.";
}

// ---------------------------------------------------------------- flow

function updateProgress(job) {
  const note = $("progressNote");
  note.hidden = false;
  if (job.status === "queued") {
    note.textContent = `Waiting in queue (position ${job.queue_position ?? "?"}). Investigations run one at a time.`;
    setStage("coordinator", "Waiting");
  } else {
    const secs = Math.round((Date.now() - startedAt) / 1000);
    note.textContent = `Agents are working… ${secs}s elapsed. This usually takes under two minutes.`;
    setStage("coordinator", "Running");
  }
}

function finish(state, label) {
  clearTimeout(pollTimer);
  pollTimer = null;
  setBusy(false);
  setStatus(state, label);
  $("progressNote").hidden = true;
}

async function poll(jobId) {
  try {
    const job = await api(`/api/investigations/${jobId}`);

    if (job.status === "completed") {
      renderResult(jobId, job.result);
      finish("completed", "Completed");
      return;
    }
    if (job.status === "failed") {
      if (job.result) renderResult(jobId, job.result);
      else $("report").replaceChildren(el("p", { class: "muted", text: "No report: the investigation failed." }));
      showError(job.error || "The investigation failed.");
      setStage("coordinator", "Failed");
      finish("failed", "Failed");
      return;
    }

    updateProgress(job);
    pollTimer = setTimeout(() => poll(jobId), POLL_MS);
  } catch (err) {
    if (err.message === "Investigation not found.") {
      // Server restarted or the job expired: start fresh.
      history.replaceState(null, "", location.pathname);
      finish("idle", "Idle");
      for (const name of ["coordinator", "phishing", "threat", "soc"]) setStage(name, "Waiting");
      return;
    }
    showError(`Lost contact with the server: ${err.message}`);
    finish("failed", "Error");
  }
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = $("query").value.trim();
  if (!query) {
    showError("Please enter an investigation request.");
    return;
  }

  showError("");
  resetView();
  setBusy(true);
  setStatus("running", "Running");
  startedAt = Date.now();

  try {
    const job = await api("/api/investigations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query }),
    });
    history.replaceState(null, "", `#${job.id}`);
    poll(job.id);
  } catch (err) {
    showError(err.message);
    finish("idle", "Idle");
    $("report").replaceChildren(el("p", { class: "muted", text: "Run an investigation to generate the executive report." }));
  }
});

$("query").addEventListener("input", () => {
  $("formHint").textContent = $("query").value.trim()
    ? "Investigation input ready."
    : "Enter an investigation request to continue.";
});

$("sampleBtn").addEventListener("click", () => {
  $("query").value = SAMPLE;
  $("query").dispatchEvent(new Event("input"));
});

// Resume a job after a page reload (the job id is kept in the URL hash).
renderAgents({});
const resumeId = location.hash.slice(1);
if (/^[a-f0-9]{32}$/.test(resumeId)) {
  setBusy(true);
  setStatus("running", "Running");
  startedAt = Date.now();
  poll(resumeId);
}
