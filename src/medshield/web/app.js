const KEY_STORE = "medshield.apiKey";

const SAMPLES = {
  clinic:
    "Summarize the record for Sarah Johnson, email sarah@example.com, MRN MR-583921.",
  ids: "Call Priya Sharma at +1-415-555-0198 about patient PT-10293847 before discharge.",
  mix: "Email alex.nguyen@example.com and copy Marcus Hale. Chart MR-220184, patient PT-00918273, callback 555-0134.",
};

const ENTITY_LABELS = {
  PERSON: "Person",
  EMAIL_ADDRESS: "Email",
  PHONE_NUMBER: "Phone",
  PATIENT_ID: "Patient ID",
  MEDICAL_RECORD_NUMBER: "MRN",
};

const ACTIONS = ["tokenize", "redact", "mask"];

const state = {
  key: sessionStorage.getItem(KEY_STORE) || "",
  role: null,
  policy: null,
  auditCursor: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]
  ));
}

function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function errorMessage(err) {
  return err?.message || "Request failed";
}

async function api(path, { method = "GET", body, auth = true } = {}) {
  const headers = {};
  if (auth) headers.Authorization = `Bearer ${state.key}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const requestId = response.headers.get("X-Request-ID") || "";
  if (requestId) $("req-led").textContent = `req ${requestId.slice(0, 8)}`;
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  if (!response.ok) {
    const err = new Error(data?.error?.message || data?.detail || response.statusText);
    err.status = response.status;
    err.code = data?.error?.code;
    throw err;
  }
  return data;
}

function setBanner(node, kind, message) {
  if (!message) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.hidden = false;
  node.className = `banner ${kind === "ok" ? "banner-ok" : "banner-bad"}`;
  node.textContent = message;
}

function maskKey(key) {
  if (!key) return "";
  return `${key.slice(0, 4)}…${key.slice(-4)}`;
}

function highlightOriginal(text, findings) {
  const sorted = [...findings].sort((a, b) => a.start - b.start);
  let html = "";
  let cursor = 0;
  for (const finding of sorted) {
    if (finding.start < cursor) continue;
    html += escapeHtml(text.slice(cursor, finding.start));
    const label = `${finding.entity_type} ${Number(finding.score).toFixed(2)}`;
    html += `<mark class="ent ent-${escapeHtml(finding.entity_type)}" title="${escapeHtml(label)}">${escapeHtml(text.slice(finding.start, finding.end))}</mark>`;
    cursor = finding.end;
  }
  html += escapeHtml(text.slice(cursor));
  return html;
}

function highlightSanitized(text) {
  return escapeHtml(text)
    .replace(/\[\[MSH_[^\]]+\]\]/g, '<span class="ph">$&</span>')
    .replace(/\[REDACTED_[A-Z_]+\]/g, '<span class="ph ph-redact">$&</span>');
}

function renderCounts(counts) {
  const root = $("entity-counts");
  const entries = Object.entries(counts || {});
  if (!entries.length) {
    root.innerHTML = "";
    return;
  }
  root.innerHTML = entries
    .map(([type, n]) => `<span class="chip chip-${escapeHtml(type)}">${escapeHtml(ENTITY_LABELS[type] || type)} ${n}</span>`)
    .join("");
}

function animateShell() {
  if (!window.gsap || prefersReducedMotion()) return;
  const tl = window.gsap.timeline({ defaults: { duration: 0.45, ease: "power3.out" } });
  tl.fromTo(
    ".rail, .topbar, .view:not([hidden])",
    { autoAlpha: 0, y: 14 },
    { autoAlpha: 1, y: 0, stagger: 0.08 },
  );
}

function showView(name) {
  document.querySelectorAll("[data-view-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.viewPanel !== name;
  });
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.view === name);
  });
  const panel = document.querySelector(`[data-view-panel="${name}"]`);
  if (panel && window.gsap && !prefersReducedMotion()) {
    window.gsap.fromTo(panel, { autoAlpha: 0, y: 10 }, { autoAlpha: 1, y: 0, duration: 0.35, ease: "power2.out" });
  }
  if (name === "audit") loadAudit(true);
  if (name === "policy") loadPolicy();
  if (name === "status") loadStatus();
}

async function refreshReady() {
  try {
    const data = await api("/health/ready", { auth: false });
    const ok = data.status === "ready";
    $("ready-led").textContent = ok ? "ready" : "not ready";
    $("ready-led").className = `led ${ok ? "led-ok" : "led-bad"}`;
    return data;
  } catch {
    $("ready-led").textContent = "unreachable";
    $("ready-led").className = "led led-bad";
    return null;
  }
}

async function connect(fromStore = false) {
  const input = $("key-input");
  const key = fromStore ? state.key : input.value.trim();
  setBanner($("gate-error"), "bad", "");
  if (!key.startsWith("msh_")) {
    setBanner($("gate-error"), "bad", "Keys from seed_keys start with msh_.");
    return;
  }
  $("connect-btn").disabled = true;
  state.key = key;
  try {
    await api("/api/v1/detect", { method: "POST", body: { text: "ping" } });
    try {
      await api("/api/v1/policies");
      state.role = "admin";
    } catch (err) {
      if (err.status === 403) state.role = "service";
      else throw err;
    }
    sessionStorage.setItem(KEY_STORE, key);
    $("gate").hidden = true;
    $("shell").hidden = false;
    $("key-mask").textContent = maskKey(key);
    $("role-led").textContent = state.role;
    $("role-led").className = "led led-ok";
    await refreshReady();
    animateShell();
  } catch (err) {
    sessionStorage.removeItem(KEY_STORE);
    state.key = "";
    setBanner($("gate-error"), "bad", errorMessage(err));
  } finally {
    $("connect-btn").disabled = false;
  }
}

function disconnect() {
  sessionStorage.removeItem(KEY_STORE);
  state.key = "";
  state.role = null;
  $("shell").hidden = true;
  $("gate").hidden = false;
  $("key-input").value = "";
  $("key-input").focus();
}

async function inspectNote() {
  const text = $("note-input").value;
  setBanner($("work-error"), "bad", "");
  $("inspect-btn").disabled = true;
  try {
    const [detected, redacted] = await Promise.all([
      api("/api/v1/detect", { method: "POST", body: { text } }),
      api("/api/v1/redact", { method: "POST", body: { text } }),
    ]);
    $("pane-original").classList.remove("empty");
    $("pane-upstream").classList.remove("empty");
    $("pane-original").innerHTML = highlightOriginal(text, detected.findings || []);
    $("pane-upstream").innerHTML = highlightSanitized(redacted.sanitized_text || "");
    renderCounts(redacted.entity_counts || detected.entity_counts);
  } catch (err) {
    setBanner($("work-error"), "bad", errorMessage(err));
    throw err;
  } finally {
    $("inspect-btn").disabled = false;
  }
}

async function proxyNote() {
  const text = $("note-input").value;
  setBanner($("work-error"), "bad", "");
  $("proxy-btn").disabled = true;
  try {
    await inspectNote();
    const data = await api("/v1/chat/completions", {
      method: "POST",
      body: {
        model: "gpt-6-luna",
        messages: [{ role: "user", content: text }],
      },
    });
    const content = data?.choices?.[0]?.message?.content || JSON.stringify(data, null, 2);
    $("pane-reply").classList.remove("empty");
    $("pane-reply").textContent = content;
  } catch (err) {
    setBanner($("work-error"), "bad", errorMessage(err));
  } finally {
    $("proxy-btn").disabled = false;
  }
}

function formatEntities(counts) {
  const entries = Object.entries(counts || {});
  if (!entries.length) return "—";
  return entries.map(([type, n]) => `${ENTITY_LABELS[type] || type} ${n}`).join(", ");
}

async function loadAudit(reset) {
  if (state.role !== "admin") {
    $("audit-body").innerHTML = `<tr><td colspan="7">Audit is admin-only. Reconnect with an admin key.</td></tr>`;
    $("audit-more").hidden = true;
    return;
  }
  if (reset) state.auditCursor = null;
  try {
    const query = new URLSearchParams({ limit: "20" });
    if (state.auditCursor != null) query.set("after_id", String(state.auditCursor));
    const data = await api(`/api/v1/audit/events?${query}`);
    const rows = (data.events || []).map((event) => `
      <tr>
        <td>${event.id}</td>
        <td>${escapeHtml(event.created_at.replace("T", " ").slice(0, 19))}</td>
        <td>${escapeHtml(event.event_type)}</td>
        <td>${event.status_code}</td>
        <td>${event.duration_ms}</td>
        <td>${escapeHtml(formatEntities(event.entity_counts))}</td>
        <td class="sig" title="${escapeHtml(event.signature)}">${escapeHtml(event.signature.slice(0, 12))}…</td>
      </tr>
    `);
    if (reset) $("audit-body").innerHTML = rows.join("") || `<tr><td colspan="7">No events yet. Send a chat completion first.</td></tr>`;
    else $("audit-body").insertAdjacentHTML("beforeend", rows.join(""));
    state.auditCursor = data.next_cursor;
    $("audit-more").hidden = data.next_cursor == null;
  } catch (err) {
    setBanner($("audit-banner"), "bad", errorMessage(err));
  }
}

async function verifyAudit() {
  setBanner($("audit-banner"), "ok", "");
  try {
    const data = await api("/api/v1/audit/verify", { method: "POST" });
    const message = data.valid
      ? `Chain valid across ${data.events_checked} events.`
      : `Broken at id ${data.first_bad_id}: ${data.reason || "invalid"}`;
    setBanner($("audit-banner"), data.valid ? "ok" : "bad", message);
  } catch (err) {
    setBanner($("audit-banner"), "bad", errorMessage(err));
  }
}

function renderPolicyForm(policy) {
  $("policy-meta").textContent = `${policy.name} · v${policy.version} · ${policy.is_active ? "active" : "inactive"}`;
  $("unmapped-select").value = policy.unmapped_output || "redact";
  $("policy-form").innerHTML = (policy.enabled_entities || []).map((type) => `
    <div class="policy-row" data-entity="${escapeHtml(type)}">
      <strong>${escapeHtml(ENTITY_LABELS[type] || type)}</strong>
      <label class="field">
        <span>Threshold</span>
        <input type="range" min="0" max="1" step="0.05" value="${policy.thresholds?.[type] ?? 0.5}" />
      </label>
      <label class="field">
        <span>Action</span>
        <select>${ACTIONS.map((action) => `<option value="${action}" ${policy.actions?.[type] === action ? "selected" : ""}>${action}</option>`).join("")}</select>
      </label>
      <span class="hint thresh-val">${Number(policy.thresholds?.[type] ?? 0.5).toFixed(2)}</span>
    </div>
  `).join("");
  $("policy-form").querySelectorAll("input[type=range]").forEach((input) => {
    input.addEventListener("input", () => {
      input.closest(".policy-row").querySelector(".thresh-val").textContent = Number(input.value).toFixed(2);
    });
  });
}

async function loadPolicy() {
  setBanner($("policy-banner"), "ok", "");
  if (state.role !== "admin") {
    $("policy-form").innerHTML = "";
    $("policy-meta").textContent = "Policy is admin-only. Pipeline still uses the active server policy.";
    $("save-policy-btn").disabled = true;
    return;
  }
  $("save-policy-btn").disabled = false;
  try {
    const policies = await api("/api/v1/policies");
    state.policy = policies.find((item) => item.is_active) || policies[0];
    if (!state.policy) {
      $("policy-meta").textContent = "No policies found.";
      return;
    }
    renderPolicyForm(state.policy);
  } catch (err) {
    setBanner($("policy-banner"), "bad", errorMessage(err));
  }
}

async function savePolicy() {
  if (!state.policy) return;
  const enabled = [];
  const thresholds = {};
  const actions = {};
  $("policy-form").querySelectorAll(".policy-row").forEach((row) => {
    const type = row.dataset.entity;
    enabled.push(type);
    thresholds[type] = Number(row.querySelector("input[type=range]").value);
    actions[type] = row.querySelector("select").value;
  });
  try {
    const updated = await api(`/api/v1/policies/${state.policy.id}`, {
      method: "PUT",
      body: {
        enabled_entities: enabled,
        thresholds,
        actions,
        unmapped_output: $("unmapped-select").value,
        is_active: true,
      },
    });
    state.policy = updated;
    renderPolicyForm(updated);
    setBanner($("policy-banner"), "ok", `Saved ${updated.name} v${updated.version}.`);
  } catch (err) {
    setBanner($("policy-banner"), "bad", errorMessage(err));
  }
}

async function loadStatus() {
  const data = await refreshReady();
  const checks = data?.checks || {};
  $("check-list").innerHTML = Object.entries(checks)
    .map(([name, ok]) => `<li><span>${escapeHtml(name.replaceAll("_", " "))}</span><strong>${ok ? "yes" : "no"}</strong></li>`)
    .join("") || "<li>Could not read /health/ready.</li>";
}

function bind() {
  $("note-input").value = SAMPLES.clinic;
  $("sample-select").addEventListener("change", (event) => {
    $("note-input").value = SAMPLES[event.target.value];
  });
  $("connect-btn").addEventListener("click", () => connect(false));
  $("key-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") connect(false);
  });
  $("disconnect-btn").addEventListener("click", disconnect);
  $("inspect-btn").addEventListener("click", inspectNote);
  $("proxy-btn").addEventListener("click", proxyNote);
  $("verify-btn").addEventListener("click", verifyAudit);
  $("audit-more").addEventListener("click", () => loadAudit(false));
  $("save-policy-btn").addEventListener("click", savePolicy);
  $("refresh-status-btn").addEventListener("click", loadStatus);
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => showView(btn.dataset.view));
  });
  setInterval(refreshReady, 15000);
  if (state.key) connect(true);
  else $("key-input").focus();
}

bind();
