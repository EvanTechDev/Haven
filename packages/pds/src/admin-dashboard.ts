/**
 * Built-in operator console served at /admin.
 *
 * The page is static HTML/CSS/JS with a strict CSP and no inline scripts.
 * The admin token is held only in sessionStorage and sent as a Bearer
 * header; no cookies are used, so CSRF is not possible. One-time secrets
 * returned by the API are rendered only in memory and never persisted.
 */

export const ADMIN_DASHBOARD_CSP = [
	"default-src 'none'",
	"style-src 'self'",
	"script-src 'self'",
	"connect-src 'self'",
	"img-src 'self' data:",
	"font-src 'self'",
	"base-uri 'none'",
	"form-action 'none'",
	"frame-ancestors 'none'",
].join("; ");

export const ADMIN_DASHBOARD_HEADERS: Record<string, string> = {
	"Content-Security-Policy": ADMIN_DASHBOARD_CSP,
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cache-Control": "no-store",
};

export const ADMIN_DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cirrus Admin</title>
<link rel="stylesheet" href="/admin/assets/style.css">
<script src="/admin/assets/app.js" defer></script>
</head>
<body>
<header class="topbar">
	<div>
		<h1>Cirrus Admin</h1>
		<p class="subtitle" id="mode-label">Loading…</p>
	</div>
	<div class="top-actions">
		<button type="button" id="refresh-btn" class="btn ghost">Refresh</button>
		<button type="button" id="logout-btn" class="btn ghost" hidden>Lock</button>
	</div>
</header>
<main id="app">
	<section id="unlock-panel" class="panel" hidden>
		<h2>Unlock operator console</h2>
		<p>Enter the <code>ADMIN_TOKEN</code> configured for this PDS. It stays in this tab's session storage and is cleared when you lock the console.</p>
		<form id="unlock-form" autocomplete="off">
			<label for="admin-token">Admin token</label>
			<input id="admin-token" name="admin_token" type="password" required autocomplete="off" spellcheck="false">
			<button type="submit" class="btn primary">Unlock</button>
		</form>
		<p class="error" id="unlock-error" role="alert"></p>
	</section>

	<section id="overview-panel" hidden>
		<h2>Status</h2>
		<div id="overview-cards" class="cards"></div>
	</section>

	<section id="accounts-panel" class="panel" hidden>
		<div class="section-head">
			<h2>Accounts</h2>
			<input id="account-filter" type="search" placeholder="Filter DID, handle, email…" aria-label="Filter accounts">
		</div>
		<div class="table-wrap">
			<table>
				<thead>
					<tr><th>Handle</th><th>DID</th><th>Status</th><th>Email</th><th>Actions</th></tr>
				</thead>
				<tbody id="accounts-body"></tbody>
			</table>
		</div>
		<p class="empty" id="accounts-empty" hidden>No accounts found.</p>
	</section>

	<section id="invite-panel" class="panel" hidden>
		<h2>Create invite</h2>
		<form id="invite-form" class="grid-form">
			<label>Restrict to DID (optional)
				<input name="did" type="text" placeholder="did:plc:…">
			</label>
			<label>Expires in days
				<input name="expiresInDays" type="number" min="1" max="30" value="7" required>
			</label>
			<button type="submit" class="btn primary">Create invite</button>
		</form>
	</section>

	<section id="create-panel" class="panel" hidden>
		<h2>Create account</h2>
		<p class="hint">Accounts stay inactive until the handle's DNS TXT record (<code>_atproto.&lt;handle&gt;</code>) is verified.</p>
		<form id="create-form" class="grid-form">
			<label>Invite token <input name="invite" type="text" required autocomplete="off"></label>
			<label>Handle <input name="handle" type="text" required placeholder="alice.example.com"></label>
			<label>Password (min 12 chars) <input name="password" type="password" required minlength="12" autocomplete="new-password"></label>
			<button type="submit" class="btn primary">Create account</button>
		</form>

		<h3>Create did:web account</h3>
		<form id="create-didweb-form" class="grid-form">
			<label>Invite token <input name="invite" type="text" required autocomplete="off"></label>
			<label>Domain/handle <input name="handle" type="text" required placeholder="alice.example.com"></label>
			<label>Password (min 12 chars) <input name="password" type="password" required minlength="12" autocomplete="new-password"></label>
			<button type="submit" class="btn primary">Create did:web account</button>
		</form>

		<h3>Migrate existing DID</h3>
		<form id="migrate-form" class="grid-form">
			<label>Invite token <input name="invite" type="text" required autocomplete="off"></label>
			<label>DID <input name="did" type="text" required placeholder="did:plc:…"></label>
			<label>Handle <input name="handle" type="text" required placeholder="alice.example.com"></label>
			<label>Password (min 12 chars) <input name="password" type="password" required minlength="12" autocomplete="new-password"></label>
			<button type="submit" class="btn primary">Migrate account</button>
		</form>
	</section>

	<section id="ops-panel" class="panel" hidden>
		<h2>Operations</h2>
		<div class="op-row">
			<div>
				<h3>Firehose</h3>
				<p class="hint">Close active firehose WebSockets across the directory and every account.</p>
			</div>
			<button type="button" id="firehose-reset-btn" class="btn danger">Reset firehose</button>
		</div>
		<div class="op-row">
			<div>
				<h3>Spaces</h3>
				<p class="hint">Inspect per-tenant Spaces state or reset all Spaces data.</p>
			</div>
			<div class="inline-controls">
				<input id="spaces-did" type="text" placeholder="Tenant DID (multi-tenant only)" aria-label="Spaces tenant DID">
				<button type="button" id="spaces-status-btn" class="btn">Load Spaces status</button>
				<button type="button" id="spaces-reset-btn" class="btn danger">Reset Spaces</button>
			</div>
		</div>
	</section>
</main>

<dialog id="result-dialog">
	<article>
		<header>
			<h2 id="result-title">Result</h2>
			<button type="button" class="icon-btn" id="result-close" aria-label="Close">×</button>
		</header>
		<div id="result-body" class="result-body"></div>
	</article>
</dialog>

<dialog id="confirm-dialog">
	<article>
		<header><h2 id="confirm-title">Confirm</h2></header>
		<div class="result-body">
			<p id="confirm-message"></p>
			<label id="confirm-typed-wrap">Type the confirmation text
				<input id="confirm-typed" type="text" autocomplete="off" spellcheck="false">
			</label>
		</div>
		<footer class="dialog-actions">
			<button type="button" class="btn ghost" id="confirm-cancel">Cancel</button>
			<button type="button" class="btn danger" id="confirm-ok">Confirm</button>
		</footer>
	</article>
</dialog>

<div id="toast" class="toast" role="status" aria-live="polite" hidden></div>
</body>
</html>`;

export const ADMIN_DASHBOARD_CSS = `:root {
	color-scheme: dark;
	--bg: #0f1115;
	--panel: #171b22;
	--panel-2: #1e2430;
	--border: #2c3442;
	--text: #e8edf5;
	--muted: #98a4b7;
	--primary: #4f8cff;
	--danger: #ef5d68;
	--ok: #41c996;
	--warn: #e6b450;
	font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }
.topbar { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; padding: 1.25rem 1.5rem; border-bottom: 1px solid var(--border); background: #12161d; }
h1 { font-size: 1.35rem; margin: 0; }
h2 { font-size: 1.1rem; margin: 0 0 .75rem; }
h3 { font-size: .98rem; margin: 1.25rem 0 .5rem; }
.subtitle, .hint { color: var(--muted); margin: .25rem 0 0; font-size: .88rem; }
main { max-width: 1200px; margin: 0 auto; padding: 1.25rem 1.5rem 4rem; display: grid; gap: 1rem; }
.panel, .cards { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.1rem; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: .75rem; padding: 0; border: 0; background: transparent; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: .9rem 1rem; }
.card .label { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .06em; }
.card .value { font-size: 1.35rem; font-weight: 650; margin-top: .25rem; overflow-wrap: anywhere; }
.card .value.small { font-size: .95rem; font-weight: 550; }
.section-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; margin-bottom: .75rem; }
.section-head h2 { margin: 0; }
input, select { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: .5rem .65rem; font: inherit; min-width: 0; }
input:focus, button:focus { outline: 2px solid var(--primary); outline-offset: 1px; }
form label { display: grid; gap: .3rem; font-size: .86rem; color: var(--muted); }
.grid-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: .75rem; align-items: end; margin-bottom: 1rem; }
.btn { border: 1px solid var(--border); background: var(--panel-2); color: var(--text); border-radius: 7px; padding: .45rem .75rem; cursor: pointer; font: inherit; }
.btn:hover { border-color: #49546a; }
.btn.primary { background: var(--primary); border-color: var(--primary); color: #061226; font-weight: 650; }
.btn.danger { background: transparent; border-color: #6e2f37; color: #ff9aa3; }
.btn.danger:hover { border-color: var(--danger); }
.btn.ghost { background: transparent; }
.btn.small { padding: .25rem .5rem; font-size: .8rem; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .88rem; }
th, td { text-align: left; padding: .55rem .5rem; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 550; }
td.actions { display: flex; flex-wrap: wrap; gap: .3rem; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .82rem; }
.badge { display: inline-block; padding: .1rem .4rem; border-radius: 99px; font-size: .76rem; border: 1px solid var(--border); }
.badge.ok { color: var(--ok); border-color: #245c47; }
.badge.warn { color: var(--warn); border-color: #66552c; }
.badge.bad { color: #ff9aa3; border-color: #6e2f37; }
.error { color: #ff9aa3; min-height: 1.2em; }
.empty { color: var(--muted); text-align: center; padding: 1rem; }
.op-row { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: .75rem 0; border-top: 1px solid var(--border); flex-wrap: wrap; }
.op-row:first-of-type { border-top: 0; }
.op-row h3 { margin: 0 0 .2rem; }
.inline-controls { display: flex; gap: .5rem; flex-wrap: wrap; align-items: center; }
dialog { background: transparent; border: 0; color: var(--text); padding: 1rem; max-width: min(760px, 94vw); width: 100%; }
dialog::backdrop { background: rgba(0,0,0,.65); }
dialog article { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 1rem 1.1rem; max-height: 80vh; overflow: auto; }
dialog header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: .5rem; }
dialog header h2 { margin: 0; }
.icon-btn { background: transparent; color: var(--muted); border: 0; font-size: 1.4rem; cursor: pointer; }
.dialog-actions { display: flex; justify-content: flex-end; gap: .5rem; margin-top: 1rem; }
.result-body { display: grid; gap: .65rem; }
.result-body pre { margin: 0; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: .75rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-size: .82rem; }
.secret-box { border: 1px solid #66552c; background: #211d13; border-radius: 8px; padding: .75rem; }
.secret-box strong { color: var(--warn); }
.toast { position: fixed; right: 1rem; bottom: 1rem; background: #1d2738; border: 1px solid var(--border); padding: .6rem .85rem; border-radius: 8px; max-width: 380px; box-shadow: 0 8px 28px rgba(0,0,0,.35); }
[hidden] { display: none !important; }
`;

export const ADMIN_DASHBOARD_JS = `(() => {
"use strict";
const TOKEN_KEY = "cirrus-admin-token";
const state = {
	token: sessionStorage.getItem(TOKEN_KEY) || "",
	overview: null,
	accounts: [],
	filter: "",
};

const $ = (id) => document.getElementById(id);

function showToast(message) {
	const el = $("toast");
	el.textContent = message;
	el.hidden = false;
	clearTimeout(showToast.timer);
	showToast.timer = setTimeout(() => { el.hidden = true; }, 4000);
}

function el(tag, attrs, ...children) {
	const node = document.createElement(tag);
	if (attrs) {
		for (const [key, value] of Object.entries(attrs)) {
			if (value === undefined || value === null || value === false) continue;
			if (key === "class") node.className = value;
			else if (key === "text") node.textContent = value;
			else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
			else node.setAttribute(key, String(value));
		}
	}
	for (const child of children) {
		if (child === undefined || child === null) continue;
		node.append(child instanceof Node ? child : document.createTextNode(String(child)));
	}
	return node;
}

async function api(path, options = {}) {
	const headers = new Headers(options.headers || {});
	if (state.token) headers.set("Authorization", "Bearer " + state.token);
	if (options.body && !(options.body instanceof FormData) && typeof options.body !== "string") {
		headers.set("Content-Type", "application/json");
		options.body = JSON.stringify(options.body);
	}
	const res = await fetch(path, { ...options, headers });
	if (res.status === 401 && state.token) {
		clearToken();
		showLogin("Admin token rejected. Unlock again.");
		throw new Error("Authentication required");
	}
	const contentType = res.headers.get("Content-Type") || "";
	const data = contentType.includes("application/json") ? await res.json().catch(() => ({})) : await res.text();
	if (!res.ok) {
		const message = (data && typeof data === "object" && (data.message || data.error)) || (typeof data === "string" && data) || ("Request failed (" + res.status + ")");
		throw new Error(message);
	}
	return data;
}

function clearToken() {
	state.token = "";
	sessionStorage.removeItem(TOKEN_KEY);
	state.accounts = [];
	state.overview = null;
}

function showLogin(error) {
	$("unlock-panel").hidden = false;
	$("overview-panel").hidden = true;
	$("accounts-panel").hidden = true;
	$("invite-panel").hidden = true;
	$("create-panel").hidden = true;
	$("ops-panel").hidden = true;
	$("logout-btn").hidden = true;
	$("mode-label").textContent = state.overview && !state.overview.multiTenant ? "Read-only status" : "Operator console";
	if (error) $("unlock-error").textContent = error;
}

function openDialog(title, content, isHtml) {
	$("result-title").textContent = title;
	const body = $("result-body");
	body.replaceChildren();
	if (typeof content === "string" && !isHtml) body.append(el("p", null, content));
	else if (typeof content === "string") body.innerHTML = content;
	else body.append(content);
	$("result-dialog").showModal();
}

function renderValue(value) {
	if (value === undefined || value === null || value === "") return "—";
	if (typeof value === "object") return JSON.stringify(value, null, 2);
	return String(value);
}

function renderResult(title, data, secretKeys = []) {
	const wrap = el("div");
	const pre = el("pre", { text: JSON.stringify(data, null, 2) });
	wrap.append(pre);
	for (const key of secretKeys) {
		if (data && data[key]) {
			const box = el("div", { class: "secret-box" },
				el("strong", null, "One-time secret: " + key),
				el("p", { class: "hint" }, "Copy it now. It is shown once and not stored by this PDS."),
				el("pre", { text: String(data[key]) }),
			);
			const copy = el("button", { type: "button", class: "btn small", onclick: async () => {
				try {
					await navigator.clipboard.writeText(String(data[key]));
					showToast("Copied " + key);
				} catch {
					showToast("Clipboard unavailable; select and copy manually.");
				}
			} }, "Copy " + key);
			box.append(copy);
			wrap.append(box);
		}
	}
	openDialog(title, wrap, false);
}

function confirmAction({ title, message, confirmText, danger = true }) {
	return new Promise((resolve) => {
		$("confirm-title").textContent = title;
		$("confirm-message").textContent = message;
		const wrap = $("confirm-typed-wrap");
		const input = $("confirm-typed");
		input.value = "";
		const expectTyped = confirmText !== null && confirmText !== undefined;
		wrap.hidden = !expectTyped;
		if (expectTyped) input.placeholder = confirmText;
		$("confirm-ok").textContent = danger ? "Confirm" : "Continue";
		const dialog = $("confirm-dialog");
		dialog.showModal();
		const okBtn = $("confirm-ok");
		const cancelBtn = $("confirm-cancel");
		const sync = () => {
			okBtn.disabled = expectTyped && input.value !== confirmText;
		};
		input.oninput = sync;
		sync();
		const cleanup = () => {
			okBtn.onclick = null;
			cancelBtn.onclick = null;
			dialog.close();
		};
		okBtn.onclick = () => { cleanup(); resolve(true); };
		cancelBtn.onclick = () => { cleanup(); resolve(false); };
		dialog.oncancel = () => { cleanup(); resolve(false); };
	});
}

function card(label, value, small) {
	return el("div", { class: "card" },
		el("div", { class: "label", text: label }),
		el("div", { class: "value" + (small ? " small" : ""), text: renderValue(value) }),
	);
}

function renderOverview(overview) {
	state.overview = overview;
	const cards = $("overview-cards");
	cards.replaceChildren();
	cards.append(
		card("Mode", overview.multiTenant ? "Multi-tenant" : "Single-user"),
		card("Health", overview.status || "ok"),
		card("Version", overview.version || "—"),
		card("Accounts", overview.accounts ?? "—"),
		card("Enabled", overview.enabledAccounts ?? "—"),
		card("Spaces", overview.spacesEnabled ? (overview.spacesConfigured ? "Enabled" : "Missing bindings") : "Disabled"),
	);
	if (overview.bindings) {
		const bindings = Object.entries(overview.bindings).map(([k, v]) => k + ": " + (v ? "yes" : "no")).join(" · ");
		const cardEl = card("Bindings", bindings, true);
		cards.append(cardEl);
	}
	const isMulti = !!overview.multiTenant;
	$("unlock-panel").hidden = !isMulti;
	$("overview-panel").hidden = false;
	$("accounts-panel").hidden = !isMulti;
	$("invite-panel").hidden = !isMulti;
	$("create-panel").hidden = !isMulti;
	$("ops-panel").hidden = !isMulti;
	$("logout-btn").hidden = !isMulti;
	$("mode-label").textContent = isMulti ? "Multi-tenant operator console" : "Single-user status (manage accounts from the CLI)";
}

async function loadOverview() {
	const overview = await api("/admin/overview");
	renderOverview(overview);
	if (overview.multiTenant) await loadAccounts();
}

async function loadAccounts() {
	const data = await api("/admin/accounts");
	state.accounts = Array.isArray(data.accounts) ? data.accounts : [];
	renderAccounts();
}

function renderAccounts() {
	const tbody = $("accounts-body");
	tbody.replaceChildren();
	const filter = state.filter.trim().toLowerCase();
	const accounts = state.accounts.filter((a) => {
		if (!filter) return true;
		return [a.did, a.handle, a.email, a.enabled ? "enabled" : "disabled"]
			.some((v) => String(v || "").toLowerCase().includes(filter));
	});
	$("accounts-empty").hidden = accounts.length > 0;
	for (const account of accounts) {
		const did = account.did;
		const enabled = account.enabled !== false && account.enabled !== 0;
		const statusBadge = el("span", { class: "badge " + (enabled ? "ok" : "warn"), text: enabled ? "enabled" : "disabled" });
		const actions = el("td", { class: "actions" });
		const addBtn = (label, handler, cls = "btn small") => {
			const btn = el("button", { type: "button", class: cls, text: label });
			btn.addEventListener("click", handler);
			actions.append(btn);
		};
		addBtn("Verify handle", async () => {
			try {
				const res = await api("/admin/accounts/verify-handle", { method: "POST", body: { did } });
				showToast("Handle verified");
				renderResult("Handle verified", res);
				await refreshAll();
			} catch (e) { showToast(e.message); }
		});
		addBtn("Reset password", async () => {
			const password = prompt("New password (at least 12 characters, max 72 bytes):");
			if (!password) return;
			if (!(await confirmAction({ title: "Reset password", message: "Reset password for " + (account.handle || did) + "? This rotates credentials and revokes sessions/tokens.", confirmText: null }))) return;
			try {
				const res = await api("/admin/accounts/reset-password", { method: "POST", body: { did, password } });
				showToast("Password reset");
				renderResult("Password reset", res);
			} catch (e) { showToast(e.message); }
		});
		addBtn("Reset TOTP", async () => {
			if (!(await confirmAction({ title: "Reset TOTP", message: "Disable TOTP and clear backup codes for " + (account.handle || did) + "?", confirmText: "RESET" }))) return;
			try {
				const res = await api("/admin/accounts/reset-totp", { method: "POST", body: { did } });
				showToast("TOTP reset");
				renderResult("TOTP reset", res);
				await refreshAll();
			} catch (e) { showToast(e.message); }
		});
		addBtn("Takedown", async () => {
			const next = enabled ? "takendown" : null;
			const label = enabled ? "Take down" : "Restore";
			if (!(await confirmAction({ title: label + " account", message: "Set status for " + (account.handle || did) + " to " + (next || "active") + "?", confirmText: enabled ? did : null }))) return;
			try {
				const res = await api("/admin/accounts/takedown", { method: "POST", body: { did, status: next } });
				showToast("Account updated");
				renderResult("Account updated", res);
				await refreshAll();
			} catch (e) { showToast(e.message); }
		});
		addBtn("KEM", async () => {
			try {
				const res = await api("/admin/accounts/kem?did=" + encodeURIComponent(did));
				renderResult("KEM info", res);
			} catch (e) { showToast(e.message); }
		});
		addBtn("Publish KEM", async () => {
			if (!(await confirmAction({ title: "Publish KEM", message: "Publish the atproto_kem verification method to PLC for " + (account.handle || did) + "?", confirmText: did }))) return;
			try {
				const res = await api("/admin/accounts/publish-kem", { method: "POST", body: { did } });
				renderResult("Publish KEM", res);
			} catch (e) { showToast(e.message); }
		});
		addBtn("PLC endpoint", async () => {
			const endpoint = prompt("New PLC PDS endpoint URL:", location.origin);
			if (!endpoint) return;
			try {
				const res = await api("/admin/accounts/update-plc-endpoint", { method: "POST", body: { did, endpoint } });
				showToast("PLC endpoint updated");
				renderResult("PLC endpoint", res);
			} catch (e) { showToast(e.message); }
		});
		addBtn("Delete", async () => {
			if (!(await confirmAction({ title: "Delete account", message: "Permanently delete " + (account.handle || did) + ", its repo, blobs and OAuth state? This cannot be undone.", confirmText: did }))) return;
			try {
				const res = await api("/admin/accounts/delete", { method: "POST", body: { did } });
				showToast("Account deleted");
				renderResult("Account deleted", res);
				await refreshAll();
			} catch (e) { showToast(e.message); }
		}, "btn small danger");
		tbody.append(el("tr", null,
			el("td", null, account.handle || "—"),
			el("td", { class: "mono", text: did || "—" }),
			el("td", null, statusBadge),
			el("td", null, account.email || "—"),
			actions,
		));
	}
}

function formDataObject(form) {
	const data = {};
	for (const [key, value] of new FormData(form).entries()) {
		if (typeof value === "string" && value !== "") data[key] = value;
	}
	return data;
}

function bindForm(id, handler) {
	const form = $(id);
	form.addEventListener("submit", async (event) => {
		event.preventDefault();
		const submit = form.querySelector("button[type=submit]");
		if (submit) submit.disabled = true;
		try {
			await handler(formDataObject(form), form);
		} catch (e) {
			showToast(e.message);
		} finally {
			if (submit) submit.disabled = false;
		}
	});
}

async function refreshAll() {
	try {
		await loadOverview();
	} catch (e) {
		if (e.message !== "Authentication required") showToast(e.message);
	}
}

function init() {
	$("unlock-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const token = $("admin-token").value.trim();
		if (!token) return;
		state.token = token;
		$("unlock-error").textContent = "";
		try {
			const overview = await api("/admin/overview");
			sessionStorage.setItem(TOKEN_KEY, token);
			$("admin-token").value = "";
			renderOverview(overview);
			if (overview.multiTenant) await loadAccounts();
		} catch (e) {
			state.token = "";
			sessionStorage.removeItem(TOKEN_KEY);
			$("unlock-error").textContent = e.message;
		}
	});
	$("logout-btn").addEventListener("click", () => {
		clearToken();
		showLogin("");
	});
	$("refresh-btn").addEventListener("click", refreshAll);
	$("account-filter").addEventListener("input", (e) => {
		state.filter = e.target.value;
		renderAccounts();
	});
	$("result-close").addEventListener("click", () => $("result-dialog").close());
	$("result-dialog").addEventListener("click", (e) => {
		if (e.target === $("result-dialog")) $("result-dialog").close();
	});
	bindForm("invite-form", async (body) => {
		const payload = {};
		if (body.did) payload.did = body.did;
		if (body.expiresInDays) payload.expiresInDays = Number(body.expiresInDays);
		const res = await api("/admin/invites", { method: "POST", body: payload });
		renderResult("Invite created", res, ["invite"]);
	});
	bindForm("create-form", async (body) => {
		const res = await api("/admin/accounts/create", { method: "POST", body });
		renderResult("Account created", res, ["recoveryKey"]);
		await refreshAll();
	});
	bindForm("create-didweb-form", async (body) => {
		const res = await api("/admin/accounts/create-did-web", { method: "POST", body });
		renderResult("did:web account created", res, ["recoveryKey"]);
		await refreshAll();
	});
	bindForm("migrate-form", async (body) => {
		const res = await api("/admin/accounts/migrate", { method: "POST", body });
		renderResult("Account migrated", res, ["authToken"]);
		await refreshAll();
	});
	$("firehose-reset-btn").addEventListener("click", async () => {
		if (!(await confirmAction({ title: "Reset firehose", message: "Close all active firehose WebSockets across every tenant?", confirmText: "RESET" }))) return;
		try {
			const res = await api("/admin/firehose/reset", { method: "POST", body: {} });
			showToast("Firehose reset");
			renderResult("Firehose reset", res);
		} catch (e) { showToast(e.message); }
	});
	$("spaces-status-btn").addEventListener("click", async () => {
		try {
			let path = "/xrpc/gg.mk.experimental.getSpacesStatus";
			if (state.overview && state.overview.multiTenant) {
				const did = $("spaces-did").value.trim();
				if (!did) return showToast("Enter a tenant DID in multi-tenant mode");
				path += "?did=" + encodeURIComponent(did);
			}
			const res = await api(path);
			renderResult("Spaces status", res);
		} catch (e) { showToast(e.message); }
	});
	$("spaces-reset-btn").addEventListener("click", async () => {
		let path = "/xrpc/gg.mk.experimental.spacesReset";
		let confirmText = "RESET";
		if (state.overview && state.overview.multiTenant) {
			const did = $("spaces-did").value.trim();
			if (!did) return showToast("Enter a tenant DID in multi-tenant mode");
			path += "?did=" + encodeURIComponent(did);
			confirmText = did;
		}
		if (!(await confirmAction({ title: "Reset Spaces", message: "Permanently delete all Spaces data, index entries and space blobs?", confirmText }))) return;
		try {
			const res = await api(path, { method: "POST", body: {} });
			showToast("Spaces reset");
			renderResult("Spaces reset", res);
		} catch (e) { showToast(e.message); }
	});
	if (!state.token) {
		// Single-user mode answers overview without a token; multi-tenant 401s.
		api("/admin/overview").then(async (overview) => {
			renderOverview(overview);
			if (overview.multiTenant) await loadAccounts();
		}).catch(() => showLogin(""));
	} else {
		refreshAll();
	}
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();
})();
`;
