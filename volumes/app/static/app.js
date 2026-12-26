const SCRIPT = document.currentScript;
const REVOKE_ENABLED = SCRIPT.dataset.revoke === "true";
const ISSUE_ENABLED = SCRIPT.dataset.issue === "true";
const PAGE_SIZE = 50;
// Key type as shown in the inventory -> value of the issue form.
const KEY_FORM = {
  "EC-384": "ec384", "EC-521": "ec521", "RSA-4096": "rsa4096", "RSA-8192": "rsa8192",
  "Ed25519": "ed25519", "ML-DSA-44": "mldsa44", "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87",
};
const VALIDITY_DAYS = { "30d": 30, "90d": 90, "1y": 365, "2y": 730 };
const REASONS = { 0: "Unspecified", 1: "Key compromise", 3: "Affiliation changed", 4: "Superseded",
  5: "Cessation of operation", 9: "Privilege withdrawn" };

let ALL = [];
let statusFilter = null;   // one status, or null for all
let page = 0;
let pendingKey = false;    // a private key is on screen and has not been downloaded

const $ = (id) => document.getElementById(id);

function fmtDate(iso) { try { return new Date(iso).toISOString().slice(0, 10); } catch (e) { return "?"; } }

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[m]));
}

function remainingPercent(c) {
  const nb = new Date(c.not_before).getTime();
  const na = new Date(c.not_after).getTime();
  if (na <= nb) return 0;
  return Math.max(0, Math.min(100, ((na - Date.now()) / (na - nb)) * 100));
}

let toastTimer;
function toast(msg, kind) {
  const t = $("toast");
  // Inside the open dialog, otherwise the modal layer hides it.
  (document.querySelector("dialog[open]") || document.body).appendChild(t);
  t.textContent = msg; t.className = "toast show " + (kind || "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.className = "toast", 4000);
}

// fetch + JSON. An expired session goes back to the sign-in page, unless a key would be lost.
async function api(url, body) {
  const options = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
  const r = await fetch(url, options);
  if (r.status === 401) {
    if (pendingKey) throw new Error("Your session has expired: download your key, then sign in again.");
    window.location.assign("/login");
    throw new Error("Your session has expired.");
  }
  return r.json();
}

// --- list ---------------------------------------------------------------------

const RANK = { expiring: 0, valid: 1, expired: 2, revoked: 3 };
const SORTS = {
  "expiry": (a, b) => (RANK[a.status] - RANK[b.status]) || (new Date(a.not_after) - new Date(b.not_after)),
  "expiry-desc": (a, b) => new Date(b.not_after) - new Date(a.not_after),
  "issued": (a, b) => new Date(b.not_before) - new Date(a.not_before),
  "name": (a, b) => (a.subject_cn || "").localeCompare(b.subject_cn || ""),
};

function filtered() {
  const q = $("search").value.trim().toLowerCase();
  const type = $("fType").value, prov = $("fProvisioner").value, key = $("fKey").value;
  return ALL.filter(c => (!statusFilter || c.status === statusFilter)
    && (!type || (c.cert_type || "").includes(type))
    && (!prov || c.provisioner === prov)
    && (!key || c.key_type === key)
    && (!q || [c.subject_cn, c.serial, (c.sans || []).join(" "), c.fingerprint_sha256]
      .some(v => (v || "").toLowerCase().includes(q))))
    .sort(SORTS[$("sort").value]);
}

function canRevoke(c) { return REVOKE_ENABLED && c.status !== "revoked" && c.status !== "expired" && !c.is_ca; }

function rowHtml(c) {
  const dead = c.status === "revoked" || c.status === "expired";
  const remain = remainingPercent(c);
  const daysTxt = dead ? c.status : c.days_left + " d";
  const caTag = c.is_ca ? '<span class="ca-tag">CA</span>' : '';
  const sans = (c.sans && c.sans.length) ? c.sans.join(", ") : "—";
  const typeTxt = c.cert_type ? ` · ${esc(c.cert_type)}` : "";
  return `
    <div class="row ${c.status}" data-serial="${esc(c.serial)}">
      <div class="status-bar"></div>
      <div class="ident">
        <div><button type="button" class="cn">${esc(c.subject_cn)}</button>${caTag}</div>
        <div class="sans" title="${esc(sans)}">${esc(sans)}</div>
        <div class="meta-serial">sn:${esc(c.serial)} · ${esc(c.key_type)}${typeTxt} · ${esc(c.fingerprint_sha256.slice(0, 16))}…</div>
      </div>
      <div class="life" title="${dead ? esc(c.status) : remain.toFixed(0) + "% of the lifetime left"}">
        <div class="track"><div class="fill" style="width:${dead ? 100 : remain}%"></div></div>
        <div class="dates"><span>${fmtDate(c.not_before)}</span><span>${fmtDate(c.not_after)}</span></div>
      </div>
      <div class="days"><b>${daysTxt}</b><span class="lbl">${dead ? "" : remain.toFixed(0) + "% left"}</span></div>
      <div class="actions">
        <button type="button" class="btn small danger revoke" ${canRevoke(c) ? "" : "disabled"}>Revoke</button>
      </div>
    </div>`;
}

function render() {
  const rows = filtered();
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  page = Math.min(page, pages - 1);
  // Keep the keyboard focus across the periodic refresh.
  const focused = document.activeElement && document.activeElement.closest("#list .row");
  const focusSerial = focused && focused.dataset.serial;
  const focusClass = focused && (document.activeElement.classList.contains("revoke") ? "revoke" : "cn");

  $("list").innerHTML = rows.length
    ? rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(rowHtml).join("")
    : '<div class="empty">No certificate matches.</div>';

  if (focusSerial) {
    const el = $("list").querySelector(`.row[data-serial="${CSS.escape(focusSerial)}"] .${focusClass}`);
    if (el) el.focus({ preventScroll: true });
  }
  $("pager").hidden = pages < 2;
  $("pageInfo").textContent = `Page ${page + 1} of ${pages}`;
  $("prevPage").disabled = page === 0;
  $("nextPage").disabled = page >= pages - 1;
  $("foot").textContent =
    `${rows.length} certificate(s) shown out of ${ALL.length} · updated ${new Date().toLocaleTimeString('en-US')}`;
}

// Fill a filter with the values present in the inventory, keeping the current choice.
function fillOptions(id, values) {
  const select = $(id), current = select.value;
  const list = [...new Set(values.filter(Boolean))].sort();
  if (current && !list.includes(current)) list.push(current);
  select.length = 1;
  for (const v of list) select.add(new Option(v, v));
  select.value = current;
}

async function load() {
  try {
    const j = await api("/api/certs");
    if (j.error) { toast(j.error, "err"); return; }
    ALL = j.certs || [];
    for (const k of Object.keys(RANK)) document.querySelector(`.n[data-k="${k}"]`).textContent = j.summary[k] ?? 0;
    fillOptions("fProvisioner", ALL.map(c => c.provisioner));
    fillOptions("fKey", ALL.map(c => c.key_type));
    render();
  } catch (e) { toast("Could not load: " + e.message, "err"); }
}

function exportCsv() {
  const cols = ["subject_cn", "sans", "serial", "status", "cert_type", "key_type", "provisioner",
    "not_before", "not_after", "days_left", "revoked_at", "revocation_reason", "fingerprint_sha256"];
  const cell = (v) => {
    let s = Array.isArray(v) ? v.join(" ") : String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s) && typeof v !== "number") s = "'" + s;   // no formula in a spreadsheet
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const lines = [cols.join(","), ...filtered().map(c => cols.map(k => cell(c[k])).join(","))];
  download(`certificates-${fmtDate(new Date())}.csv`, lines.join("\r\n"), "text/csv;charset=utf-8");
}

function download(filename, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
}

// --- details ------------------------------------------------------------------

let current = null;   // certificate shown in the detail dialog

function fieldRow(label, value) {
  return `<div class="mrow"><div class="mlabel">${esc(label)}</div><div class="mvalue">${value}</div></div>`;
}

function copyable(value) {
  return `<span class="mono">${esc(value)}</span> <button type="button" class="btn small copy" data-copy="${esc(value)}">Copy</button>`;
}

function openDetail(c) {
  current = c;
  $("modalTitle").textContent = c.subject_cn || "(no CN)";
  const sans = (c.sans && c.sans.length) ? esc(c.sans.join(", ")) : "—";
  const provisioner = c.provisioner ? `<span class="prov-tag ${esc(c.provisioner)}">${esc(c.provisioner)}</span>` : "—";
  const reason = c.status === "revoked" ? esc(REASONS[c.revocation_reason ?? 0] || c.revocation_reason) : "—";
  $("modalBody").innerHTML = [
    fieldRow("Common Name", esc(c.subject_cn)),
    fieldRow("Subject", `<span class="mono">${esc(c.subject_dn)}</span>`),
    fieldRow("Issuer", `<span class="mono">${esc(c.issuer_dn)}</span>`),
    fieldRow("SANs", `<span class="mono">${sans}</span>`),
    fieldRow("Serial", copyable(c.serial)),
    fieldRow("Status", esc(c.status)),
    fieldRow("Is CA", c.is_ca ? "yes" : "no"),
    fieldRow("Certificate type", c.cert_type ? esc(c.cert_type) : "—"),
    fieldRow("Provisioner", provisioner),
    fieldRow("Key type", `<span class="mono">${esc(c.key_type)}</span>`),
    fieldRow("Fingerprint (SHA-256)", copyable(c.fingerprint_sha256)),
    fieldRow("Not before", fmtDate(c.not_before)),
    fieldRow("Not after", fmtDate(c.not_after)),
    fieldRow("Days left", String(c.days_left)),
    fieldRow("Revoked at", c.revoked_at ? esc(c.revoked_at) : "—"),
    fieldRow("Revocation reason", reason),
  ].join("");
  const base = `/api/certs/${encodeURIComponent(c.serial)}/download`;
  $("detailCert").href = base;
  $("detailChain").href = base + "?chain=1";
  if ($("detailRevoke")) $("detailRevoke").hidden = !canRevoke(c);
  if ($("detailRenew")) $("detailRenew").hidden = c.is_ca;
  $("detailDialog").showModal();
}

async function copy(button) {
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    button.textContent = "Copied";
    setTimeout(() => button.textContent = "Copy", 1500);
  } catch (e) { toast("Could not copy: select the text by hand.", "err"); }
}

// --- revocation ---------------------------------------------------------------

let toRevoke = null;

function openRevoke(cert, reason) {
  toRevoke = cert;
  $("revokeName").textContent = cert.subject_cn || "(no CN)";
  $("revokeSerial").textContent = "sn:" + cert.serial;
  $("revokeReason").value = String(reason || 0);
  $("revokeDialog").showModal();
}

async function submitRevoke(e) {
  e.preventDefault();
  const btn = $("revokeSubmit");
  btn.disabled = true;
  try {
    const j = await api("/api/revoke", { serial: toRevoke.serial, reason: Number($("revokeReason").value) });
    if (j.ok) {
      $("revokeDialog").close();
      if ($("detailDialog").open) $("detailDialog").close();
      if ($("revokeOld")) $("revokeOld").hidden = true;
      toast(j.message || "Revoked.", "ok");
      load();
    } else { toast(j.error || "Revocation failed.", "err"); }
  } catch (err) { toast("Error: " + err.message, "err"); }
  finally { btn.disabled = false; }
}

// --- issuance and renewal -----------------------------------------------------

let issued = null;    // the last result, kept until the dialog is left
let renewed = null;   // certificate being renewed

function showIssueStep(result) {
  $("issueForm").hidden = result;
  $("issueResult").hidden = !result;
  $("discardWarn").hidden = true;
}

function openIssue(from) {
  if (pendingKey) { showIssueStep(true); $("issueDialog").showModal(); return; }   // do not lose a key
  issued = null; renewed = from || null;
  $("issueForm").reset();
  $("renewNote").hidden = !renewed;
  $("issueTitle").textContent = renewed ? "Renew certificate" : "Issue certificate";
  if (renewed) prefill(renewed);
  showIssueStep(false);
  $("issueDialog").showModal();
  $("issueCn").focus();
}

function prefill(c) {
  const notes = ["A new certificate and a new key are created. The current certificate stays valid until it expires or you revoke it."];
  $("issueCn").value = c.subject_cn || "";
  $("issueSans").value = (c.sans || []).join(", ");
  $("issueCertType").value = c.cert_type === "client" ? "client" : "server";
  if (c.cert_type === "server+client") notes.push("It had both usages: choose one.");
  const key = KEY_FORM[c.key_type];
  if (key && $("issueKeyType").querySelector(`option[value="${key}"]`)) $("issueKeyType").value = key;
  else notes.push(`Its key type (${c.key_type}) is not offered: EC P-384 is selected.`);
  const days = (new Date(c.not_after) - new Date(c.not_before)) / 86400000;
  const gap = (v) => Math.abs(VALIDITY_DAYS[v] - days);
  $("issueValidity").value = Object.keys(VALIDITY_DAYS).reduce((a, b) => gap(b) < gap(a) ? b : a);
  $("renewNote").textContent = notes.join(" ");
}

async function submitIssue(e) {
  e.preventDefault();
  const btn = $("issueSubmit");
  if (btn.disabled) return;
  const cn = $("issueCn").value.trim();
  const body = {
    cn,
    sans: $("issueSans").value.split(",").map(s => s.trim()).filter(Boolean),
    key_type: $("issueKeyType").value,
    cert_type: $("issueCertType").value,
    validity: $("issueValidity").value,
    p12_password: $("issueP12Password").value,
  };
  btn.disabled = true; btn.textContent = "Issuing…";
  try {
    const j = await api("/api/issue", body);
    if (!j.ok) { toast(j.error || "Issuance failed.", "err"); return; }
    issued = { cn, ...j };
    pendingKey = true;
    $("issueForm").reset();
    $("resultText").textContent = `Certificate issued for ${cn}.`;
    $("dlP12").hidden = !j.p12_b64;
    if ($("revokeOld")) $("revokeOld").hidden = !(renewed && canRevoke(renewed));
    showIssueStep(true);
    if (!$("issueDialog").open) $("issueDialog").showModal();
    $("dlZip").focus();
    load();
  } catch (err) {
    toast("Error: " + err.message, "err");
  } finally {
    btn.disabled = false; btn.textContent = "Issue";
  }
}

const fromBase64 = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const FILES = {
  dlZip: [".zip", () => fromBase64(issued.zip_b64), "application/zip", true],
  dlCert: [".crt", () => issued.cert_pem, "application/x-pem-file", false],
  dlChain: ["-chain.crt", () => issued.chain_pem, "application/x-pem-file", false],
  dlKey: [".key", () => issued.key_pem, "application/x-pem-file", true],
  dlP12: [".p12", () => fromBase64(issued.p12_b64), "application/x-pkcs12", true],
};

function closeIssue() {
  if (pendingKey) { $("discardWarn").hidden = false; $("discardKey").focus(); return; }
  issued = null;
  $("issueDialog").close();
}

// --- wiring -------------------------------------------------------------------

$("list").addEventListener("click", (e) => {
  const row = e.target.closest(".row");
  if (!row) return;
  const cert = ALL.find(c => c.serial === row.dataset.serial);
  if (!cert) return;
  if (e.target.closest("button.revoke")) openRevoke(cert); else openDetail(cert);
});

for (const dialog of document.querySelectorAll("dialog")) {
  dialog.addEventListener("click", (e) => {
    if (e.target.closest("[data-close]")) dialog.close();
    // A click on the backdrop closes, except for the issue form and its key.
    else if (e.target === dialog && dialog.id !== "issueDialog") dialog.close();
  });
}
$("detailDialog").addEventListener("click", (e) => {
  const button = e.target.closest("button.copy");
  if (button) copy(button);
});

if (REVOKE_ENABLED) {
  $("revokeForm").addEventListener("submit", submitRevoke);
  $("detailRevoke").addEventListener("click", () => openRevoke(current));
}

if (ISSUE_ENABLED) {
  $("issueBtn").addEventListener("click", () => openIssue());
  $("detailRenew").addEventListener("click", () => { $("detailDialog").close(); openIssue(current); });
  $("issueForm").addEventListener("submit", submitIssue);
  $("issueClose").addEventListener("click", closeIssue);
  $("issueDone").addEventListener("click", closeIssue);
  $("discardKey").addEventListener("click", () => { pendingKey = false; closeIssue(); });
  // Escape goes through the same check as the close button.
  $("issueDialog").addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); closeIssue(); }
  });
  $("issueDialog").addEventListener("cancel", (e) => { e.preventDefault(); closeIssue(); });
  for (const [id, [suffix, data, type, hasKey]] of Object.entries(FILES)) {
    $(id).addEventListener("click", () => {
      if (!issued) return;
      download(issued.cn + suffix, data(), type);
      if (hasKey) { pendingKey = false; $("discardWarn").hidden = true; }
    });
  }
  if (REVOKE_ENABLED) $("revokeOld").addEventListener("click", () => openRevoke(renewed, 4));
  window.addEventListener("beforeunload", (e) => { if (pendingKey) { e.preventDefault(); e.returnValue = ""; } });
}

document.querySelectorAll(".summary .cell").forEach(cell => {
  cell.addEventListener("click", () => {
    statusFilter = statusFilter === cell.dataset.f ? null : cell.dataset.f;
    document.querySelectorAll(".summary .cell").forEach(c => c.setAttribute("aria-pressed", c.dataset.f === statusFilter));
    page = 0;
    render();
  });
});
for (const id of ["search", "fType", "fProvisioner", "fKey", "sort"]) {
  $(id).addEventListener("input", () => { page = 0; render(); });
}
$("prevPage").addEventListener("click", () => { page -= 1; render(); $("list").scrollIntoView(); });
$("nextPage").addEventListener("click", () => { page += 1; render(); $("list").scrollIntoView(); });
$("exportCsv").addEventListener("click", exportCsv);
$("refresh").addEventListener("click", load);

load();
setInterval(load, 60000);
