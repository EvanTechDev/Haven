/**
 * Static admin console served by the PDS Worker at /admin.
 *
 * The shell is intentionally dependency-free: no inline scripts or styles,
 * no third-party CDN assets, and strict CSP. The token is kept only in
 * sessionStorage and sent as a Bearer token to the existing admin APIs.
 */

export const ADMIN_DASHBOARD_CSP = [
	"default-src 'none'",
	"script-src 'self'",
	"style-src 'self'",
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
	<meta name="color-scheme" content="light dark">
	<title>Cirrus Admin</title>
	<link rel="stylesheet" href="/admin/assets/style.css">
	<script type="module" src="/admin/assets/app.js"></script>
</head>
<body>
	<div class="app-shell">
		<aside class="sidebar" aria-label="Admin navigation">
			<div class="brand">
				<span class="brand-mark" aria-hidden="true">☁</span>
				<div>
					<div class="brand-title">Cirrus</div>
					<div class="brand-subtitle">PDS Control Plane</div>
				</div>
			</div>
			<nav class="nav" id="sidebar-nav">
				<button class="nav-item is-active" data-view="dashboard" type="button">
					<span class="nav-dot"></span> Overview
				</button>
				<button class="nav-item" data-view="accounts" data-admin-only type="button">
					<span class="nav-dot"></span> Accounts
				</button>
				<button class="nav-item" data-view="invites" data-admin-only type="button">
					<span class="nav-dot"></span> Invites
				</button>
				<button class="nav-item" data-view="onboarding" data-admin-only type="button">
					<span class="nav-dot"></span> Onboarding
				</button>
				<button class="nav-item" data-view="operations" data-admin-only type="button">
					<span class="nav-dot"></span> Operations
				</button>
			</nav>
			<div class="sidebar-footer">
				<div class="mode-pill" id="mode-pill">Checking mode…</div>
				<button class="btn btn-ghost btn-full" id="lock-button" type="button" hidden>Lock console</button>
			</div>
		</aside>

		<main class="main">
			<header class="topbar">
				<div>
					<div class="eyebrow" id="page-eyebrow">System</div>
					<h1 id="page-title">Overview</h1>
				</div>
				<div class="topbar-actions">
					<span class="updated-at" id="updated-at"></span>
					<button class="btn btn-secondary" id="refresh-button" type="button">Refresh</button>
				</div>
			</header>

			<section class="panel" id="unlock-panel">
				<div class="unlock-card">
					<div class="unlock-icon" aria-hidden="true">🔐</div>
					<div>
						<h2>Unlock admin console</h2>
						<p class="muted">Enter the operator admin token. It stays in this browser tab only (sessionStorage) and is sent as a Bearer token to the admin API.</p>
					</div>
					<form id="unlock-form" class="unlock-form" autocomplete="off">
						<label class="field-label" for="admin-token">Admin token</label>
						<div class="unlock-row">
							<input class="input" id="admin-token" name="token" type="password" placeholder="Paste admin token" required>
							<button class="btn btn-primary" type="submit">Unlock</button>
						</div>
						<p class="form-error" id="unlock-error" role="alert"></p>
					</form>
				</div>
			</section>

			<div id="workspace" hidden>
				<section class="view" id="view-dashboard" data-view-panel="dashboard">
					<div class="hero-strip">
						<div>
							<div class="hero-label">Live status</div>
							<div class="hero-value" id="hero-status">Loading…</div>
							<div class="hero-meta" id="hero-meta"></div>
						</div>
						<div class="hero-badges" id="hero-badges"></div>
					</div>

					<div class="metrics-grid" id="metrics-grid"></div>

					<div class="two-col">
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Storage breakdown</h2>
									<p class="muted">Durable Object database and R2 blob usage.</p>
								</div>
							</div>
							<div id="storage-bars" class="stack"></div>
						</div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Bindings & services</h2>
									<p class="muted">Active Cloudflare resources and integrations.</p>
								</div>
							</div>
							<div id="bindings-list" class="chip-list"></div>
						</div>
					</div>
				</section>

				<section class="view" id="view-accounts" data-view-panel="accounts" hidden>
					<div class="card">
						<div class="card-head">
							<div>
								<h2>Accounts</h2>
								<p class="muted">Manage hosted accounts, verification, credentials and takedown state.</p>
							</div>
							<div class="toolbar">
								<input class="input input-sm" id="account-search" type="search" placeholder="Filter DID or handle…">
								<button class="btn btn-secondary btn-sm" id="accounts-refresh" type="button">Reload</button>
							</div>
						</div>
						<div class="table-wrap">
							<table class="table">
								<thead>
									<tr>
										<th>Account</th>
										<th>Status</th>
										<th>Email</th>
										<th class="align-right">Actions</th>
									</tr>
								</thead>
								<tbody id="accounts-body"></tbody>
							</table>
						</div>
						<p class="empty-state" id="accounts-empty" hidden>No accounts match this filter.</p>
					</div>
				</section>

				<section class="view" id="view-invites" data-view-panel="invites" hidden>
					<div class="two-col">
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Invite codes</h2>
									<p class="muted">Issue official com.atproto.server invite codes with usage limits.</p>
								</div>
							</div>
							<form id="invite-code-form" class="form-grid" autocomplete="off">
								<label class="field-label" for="invite-use-count">Uses per code</label>
								<input class="input" id="invite-use-count" type="number" min="1" max="1000" value="1" required>
								<label class="field-label" for="invite-code-count">Number of codes</label>
								<input class="input" id="invite-code-count" type="number" min="1" max="100" value="1" required>
								<label class="field-label" for="invite-for-account">For account DID (optional)</label>
								<input class="input" id="invite-for-account" type="text" placeholder="did:plc:…">
								<button class="btn btn-primary" type="submit">Generate invite codes</button>
							</form>
						</div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Directory invite link</h2>
									<p class="muted">Short-lived single-use invite used by the DNS-verification onboarding flow.</p>
								</div>
							</div>
							<form id="invite-form" class="form-grid" autocomplete="off">
								<label class="field-label" for="invite-expiry">Expires in days</label>
								<input class="input" id="invite-expiry" type="number" min="1" max="30" value="7">
								<label class="field-label" for="invite-did">Restrict to DID (optional)</label>
								<input class="input" id="invite-did" type="text" placeholder="did:plc:…">
								<button class="btn btn-primary" type="submit">Create invite</button>
							</form>
						</div>
					</div>
				</section>

				<section class="view" id="view-onboarding" data-view-panel="onboarding" hidden>
					<div class="cards-grid">
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Create invited account</h2>
									<p class="muted">did:plc account, activated after handle DNS verification.</p>
								</div>
							</div>
							<form id="create-account-form" class="form-grid" autocomplete="off">
								<label class="field-label" for="create-invite">Invite token</label>
								<input class="input" id="create-invite" type="text" required>
								<label class="field-label" for="create-handle">Handle</label>
								<input class="input" id="create-handle" type="text" placeholder="alice.example.com" required>
								<label class="field-label" for="create-password">Temporary password (min 12 chars)</label>
								<input class="input" id="create-password" type="text" required minlength="12">
								<button class="btn btn-primary" type="submit">Create account</button>
							</form>
						</div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Create did:web account</h2>
									<p class="muted">Create a tenant served under its own hostname.</p>
								</div>
							</div>
							<form id="create-didweb-form" class="form-grid" autocomplete="off">
								<label class="field-label" for="didweb-invite">Invite token</label>
								<input class="input" id="didweb-invite" type="text" required>
								<label class="field-label" for="didweb-handle">Handle / hostname</label>
								<input class="input" id="didweb-handle" type="text" required>
								<label class="field-label" for="didweb-password">Temporary password (min 12 chars)</label>
								<input class="input" id="didweb-password" type="text" required minlength="12">
								<button class="btn btn-primary" type="submit">Create did:web account</button>
							</form>
						</div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Migrate account</h2>
									<p class="muted">Import an existing did:plc account after DNS verification.</p>
								</div>
							</div>
							<form id="migrate-account-form" class="form-grid" autocomplete="off">
								<label class="field-label" for="migrate-invite">Invite token</label>
								<input class="input" id="migrate-invite" type="text" required>
								<label class="field-label" for="migrate-did">Account DID</label>
								<input class="input" id="migrate-did" type="text" placeholder="did:plc:…" required>
								<label class="field-label" for="migrate-handle">Handle</label>
								<input class="input" id="migrate-handle" type="text" required>
								<label class="field-label" for="migrate-password">Temporary password (min 12 chars)</label>
								<input class="input" id="migrate-password" type="text" required minlength="12">
								<button class="btn btn-primary" type="submit">Migrate account</button>
							</form>
						</div>
					</div>
				</section>

				<section class="view" id="view-operations" data-view-panel="operations" hidden>
					<div class="cards-grid">
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Firehose</h2>
									<p class="muted">Reset commit sequencing and close connected subscribers.</p>
								</div>
							</div>
							<div class="stat-line">Latest sequence: <strong id="firehose-latest">—</strong></div>
							<div class="stat-line">Connected subscribers: <strong id="firehose-subs">—</strong></div>
							<div class="card-actions">
								<button class="btn btn-danger" id="firehose-reset" type="button">Reset firehose</button>
							</div>
						</div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2>Spaces</h2>
									<p class="muted">Inspect and reset per-tenant Spaces state.</p>
								</div>
							</div>
							<div class="form-grid compact">
								<label class="field-label" for="spaces-did">Tenant DID</label>
								<input class="input" id="spaces-did" type="text" placeholder="did:plc:…">
								<div class="button-row">
									<button class="btn btn-secondary" id="spaces-status" type="button">Load status</button>
									<button class="btn btn-danger" id="spaces-reset" type="button">Reset spaces</button>
								</div>
							</div>
							<pre class="code-block" id="spaces-output">No status loaded.</pre>
						</div>
					</div>
				</section>
			</div>

			<div class="single-user-note" id="single-user-note" hidden>
				Single-user mode: this console is read-only. Set <code>MULTI_TENANT="true"</code> and configure <code>ADMIN_TOKEN</code> to enable management actions.
			</div>
		</main>
	</div>

	<dialog class="dialog" id="confirm-dialog">
		<form method="dialog" class="dialog-card" id="confirm-form">
			<h2 id="confirm-title">Confirm action</h2>
			<p class="muted" id="confirm-message"></p>
			<div id="confirm-field" hidden>
				<label class="field-label" id="confirm-input-label" for="confirm-input">Value</label>
				<input class="input" id="confirm-input" type="text" autocomplete="off">
			</div>
			<div class="dialog-actions">
				<button class="btn btn-secondary" id="confirm-cancel" type="button">Cancel</button>
				<button class="btn btn-primary" id="confirm-submit" value="confirm" type="submit">Confirm</button>
			</div>
		</form>
	</dialog>

	<dialog class="dialog" id="secret-dialog">
		<div class="dialog-card">
			<div class="secret-kicker">One-time secret</div>
			<h2 id="secret-title">Save this value now</h2>
			<p class="muted" id="secret-message">It will not be shown again.</p>
			<pre class="secret-value" id="secret-value"></pre>
			<div class="dialog-actions">
				<button class="btn btn-secondary" id="secret-copy" type="button">Copy</button>
				<button class="btn btn-primary" id="secret-close" type="button">Done</button>
			</div>
		</div>
	</dialog>

	<div class="toast" id="toast" role="status" hidden></div>
</body>
</html>`;

export const ADMIN_DASHBOARD_CSS = `:root {
	color-scheme: light;
	--bg: #f5f6f8;
	--surface: #ffffff;
	--surface-2: #f8fafc;
	--border: #e4e7ec;
	--text: #101828;
	--muted: #667085;
	--primary: #2563eb;
	--primary-soft: #eff6ff;
	--danger: #dc2626;
	--danger-soft: #fef2f2;
	--success: #059669;
	--success-soft: #ecfdf5;
	--warning: #d97706;
	--warning-soft: #fffbeb;
	--radius: 14px;
	--shadow: 0 1px 2px rgba(16, 24, 40, 0.04), 0 8px 24px rgba(16, 24, 40, 0.05);
	--sidebar: #0f172a;
	--sidebar-text: #cbd5e1;
}
@media (prefers-color-scheme: dark) {
	:root {
		color-scheme: dark;
		--bg: #090d16;
		--surface: #111827;
		--surface-2: #0f1624;
		--border: #1f2937;
		--text: #f3f4f6;
		--muted: #94a3b8;
		--primary: #60a5fa;
		--primary-soft: rgba(37, 99, 235, 0.18);
		--danger: #f87171;
		--danger-soft: rgba(220, 38, 38, 0.14);
		--success: #34d399;
		--success-soft: rgba(5, 150, 105, 0.14);
		--warning: #fbbf24;
		--warning-soft: rgba(217, 119, 6, 0.14);
		--shadow: 0 1px 2px rgba(0, 0, 0, 0.4), 0 12px 32px rgba(0, 0, 0, 0.35);
		--sidebar: #060a12;
		--sidebar-text: #94a3b8;
	}
}
* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; }
body {
	background: var(--bg);
	color: var(--text);
	font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
	font-size: 14px;
	line-height: 1.5;
	-webkit-font-smoothing: antialiased;
}
button, input { font: inherit; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em; padding: 1px 5px; border-radius: 5px; background: var(--surface-2); border: 1px solid var(--border); }
.app-shell { display: flex; min-height: 100vh; }
.sidebar {
	width: 248px;
	flex: 0 0 248px;
	background: var(--sidebar);
	color: var(--sidebar-text);
	padding: 22px 16px;
	display: flex;
	flex-direction: column;
	gap: 24px;
	position: sticky;
	top: 0;
	height: 100vh;
}
.brand { display: flex; align-items: center; gap: 12px; padding: 4px 8px; }
.brand-mark { width: 38px; height: 38px; border-radius: 11px; display: grid; place-items: center; font-size: 20px; background: linear-gradient(135deg, #38bdf8, #2563eb); color: #fff; box-shadow: 0 6px 18px rgba(37, 99, 235, 0.4); }
.brand-title { color: #fff; font-weight: 700; font-size: 16px; letter-spacing: -0.01em; }
.brand-subtitle { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.08em; }
.nav { display: flex; flex-direction: column; gap: 4px; flex: 1; }
.nav-item {
	appearance: none;
	border: 0;
	background: transparent;
	color: var(--sidebar-text);
	display: flex;
	align-items: center;
	gap: 10px;
	padding: 9px 12px;
	width: 100%;
	border-radius: 9px;
	text-align: left;
	cursor: pointer;
	transition: background 120ms ease, color 120ms ease;
}
.nav-item:hover { background: rgba(255, 255, 255, 0.06); color: #fff; }
.nav-item.is-active { background: rgba(96, 165, 250, 0.16); color: #fff; font-weight: 600; }
.nav-item:disabled { opacity: 0.4; cursor: not-allowed; }
.nav-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; opacity: 0.5; }
.nav-item.is-active .nav-dot { opacity: 1; background: #60a5fa; }
.sidebar-footer { display: flex; flex-direction: column; gap: 10px; }
.mode-pill { font-size: 11px; padding: 8px 10px; border-radius: 9px; background: rgba(255, 255, 255, 0.06); border: 1px solid rgba(255, 255, 255, 0.08); color: var(--sidebar-text); }
.main { flex: 1; min-width: 0; padding: 26px 32px 60px; max-width: 1520px; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 22px; }
.eyebrow { text-transform: uppercase; letter-spacing: 0.12em; font-size: 11px; color: var(--muted); font-weight: 600; }
h1 { margin: 2px 0 0; font-size: 26px; letter-spacing: -0.025em; }
h2 { margin: 0; font-size: 15px; letter-spacing: -0.01em; }
.muted { color: var(--muted); margin: 4px 0 0; }
.topbar-actions { display: flex; align-items: center; gap: 12px; }
.updated-at { font-size: 12px; color: var(--muted); }
.btn {
	appearance: none;
	border: 1px solid var(--border);
	border-radius: 9px;
	padding: 8px 13px;
	display: inline-flex;
	align-items: center;
	justify-content: center;
	gap: 7px;
	cursor: pointer;
	font-weight: 600;
	font-size: 13px;
	background: var(--surface);
	color: var(--text);
	transition: transform 80ms ease, background 120ms ease, border-color 120ms ease;
}
.btn:hover { background: var(--surface-2); }
.btn:active { transform: translateY(1px); }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-primary { background: var(--primary); border-color: transparent; color: #fff; }
.btn-primary:hover { filter: brightness(1.06); background: var(--primary); }
.btn-secondary { background: var(--surface); }
.btn-ghost { background: transparent; border-color: rgba(255, 255, 255, 0.12); color: var(--sidebar-text); }
.btn-ghost:hover { background: rgba(255, 255, 255, 0.08); }
.btn-danger { background: var(--danger); border-color: transparent; color: #fff; }
.btn-danger:hover { filter: brightness(1.05); background: var(--danger); }
.btn-sm { padding: 5px 9px; font-size: 12px; border-radius: 7px; }
.btn-full { width: 100%; }
.input {
	width: 100%;
	background: var(--surface);
	color: var(--text);
	border: 1px solid var(--border);
	border-radius: 9px;
	padding: 9px 11px;
	outline: none;
	transition: border-color 120ms ease, box-shadow 120ms ease;
}
.input:focus { border-color: var(--primary); box-shadow: 0 0 0 3px var(--primary-soft); }
.input-sm { width: 220px; padding: 6px 9px; font-size: 12px; }
.field-label { font-size: 12px; font-weight: 600; color: var(--muted); }
.form-grid { display: flex; flex-direction: column; gap: 8px; }
.form-grid.compact { gap: 6px; }
.unlock-card {
	max-width: 720px;
	margin: 40px auto;
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: 18px;
	box-shadow: var(--shadow);
	padding: 26px;
	display: grid;
	grid-template-columns: auto 1fr;
	gap: 14px 16px;
	align-items: start;
}
.unlock-icon { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; font-size: 22px; background: var(--primary-soft); }
.unlock-form { grid-column: 2; }
.unlock-row { display: flex; gap: 8px; margin-top: 6px; }
.form-error { color: var(--danger); min-height: 18px; margin: 5px 0 0; font-size: 12px; }
.hero-strip {
	background: linear-gradient(135deg, color-mix(in srgb, var(--primary) 10%, var(--surface)), var(--surface) 70%);
	border: 1px solid var(--border);
	border-radius: var(--radius);
	box-shadow: var(--shadow);
	padding: 20px 22px;
	display: flex;
	justify-content: space-between;
	align-items: center;
	gap: 16px;
	margin-bottom: 18px;
}
.hero-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); font-weight: 700; }
.hero-value { font-size: 28px; font-weight: 750; letter-spacing: -0.03em; text-transform: capitalize; }
.hero-meta { color: var(--muted); font-size: 12px; margin-top: 2px; }
.hero-badges { display: flex; flex-wrap: wrap; gap: 7px; justify-content: flex-end; }
.badge { display: inline-flex; align-items: center; gap: 5px; border-radius: 999px; padding: 4px 9px; font-size: 11px; font-weight: 650; border: 1px solid var(--border); background: var(--surface); color: var(--muted); white-space: nowrap; }
.badge-ok { color: var(--success); background: var(--success-soft); border-color: transparent; }
.badge-danger { color: var(--danger); background: var(--danger-soft); border-color: transparent; }
.badge-warn { color: var(--warning); background: var(--warning-soft); border-color: transparent; }
.badge-info { color: var(--primary); background: var(--primary-soft); border-color: transparent; }
.metrics-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px; }
.metric-card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); padding: 16px; min-height: 118px; display: flex; flex-direction: column; justify-content: space-between; gap: 10px; }
.metric-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.metric-label { font-size: 12px; font-weight: 650; color: var(--muted); }
.metric-icon { width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center; background: var(--surface-2); border: 1px solid var(--border); font-size: 14px; }
.metric-value { font-size: 23px; font-weight: 760; letter-spacing: -0.03em; line-height: 1.15; overflow-wrap: anywhere; }
.metric-sub { font-size: 11.5px; color: var(--muted); }
.two-col { display: grid; grid-template-columns: 1.25fr 0.75fr; gap: 16px; }
.cards-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; align-items: start; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); padding: 18px; }
.card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
.card-actions { margin-top: 14px; display: flex; gap: 8px; flex-wrap: wrap; }
.stack { display: flex; flex-direction: column; gap: 12px; }
.bar-row { display: flex; flex-direction: column; gap: 5px; }
.bar-meta { display: flex; justify-content: space-between; font-size: 12px; }
.bar-meta strong { font-weight: 650; }
.bar-track { height: 8px; border-radius: 999px; background: var(--surface-2); border: 1px solid var(--border); overflow: hidden; }
.bar-fill { height: 100%; border-radius: inherit; background: var(--primary); min-width: 3px; }
.bar-fill.green { background: var(--success); }
.bar-fill.amber { background: var(--warning); }
.bar-fill.violet { background: #8b5cf6; }
.chip-list { display: flex; flex-wrap: wrap; gap: 8px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 11px; }
.table { width: 100%; border-collapse: collapse; min-width: 760px; }
.table th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 10px 12px; background: var(--surface-2); border-bottom: 1px solid var(--border); }
.table td { padding: 11px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
.table tr:last-child td { border-bottom: 0; }
.table tr:hover td { background: var(--surface-2); }
.align-right { text-align: right !important; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.cell-main { font-weight: 600; }
.cell-sub { color: var(--muted); font-size: 11.5px; margin-top: 2px; }
.row-actions { display: flex; gap: 5px; justify-content: flex-end; flex-wrap: wrap; }
.empty-state { text-align: center; color: var(--muted); padding: 22px 10px 6px; }
.toolbar { display: flex; align-items: center; gap: 8px; }
.stat-line { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px dashed var(--border); font-size: 13px; }
.stat-line:last-of-type { border-bottom: 0; }
.code-block { margin: 10px 0 0; padding: 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface-2); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; max-height: 240px; overflow: auto; }
.dialog { border: 0; padding: 0; background: transparent; color: var(--text); max-width: min(520px, calc(100vw - 32px)); width: 100%; }
.dialog::backdrop { background: rgba(2, 6, 23, 0.58); backdrop-filter: blur(4px); }
.dialog-card { background: var(--surface); border: 1px solid var(--border); border-radius: 17px; box-shadow: 0 24px 64px rgba(0, 0, 0, 0.3); padding: 22px; display: flex; flex-direction: column; gap: 10px; }
.dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 10px; }
.secret-kicker { font-size: 11px; font-weight: 750; text-transform: uppercase; letter-spacing: 0.1em; color: var(--warning); }
.secret-value { margin: 4px 0 0; padding: 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface-2); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; user-select: all; }
.toast { position: fixed; right: 20px; bottom: 20px; background: var(--text); color: var(--surface); padding: 10px 14px; border-radius: 10px; box-shadow: var(--shadow); font-weight: 600; font-size: 13px; z-index: 20; max-width: min(420px, calc(100vw - 40px)); }
.toast.is-error { background: var(--danger); color: #fff; }
.single-user-note { margin-top: 16px; padding: 13px 15px; border: 1px dashed var(--border); border-radius: 11px; color: var(--muted); background: var(--surface); }
@media (max-width: 1120px) {
	.metrics-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.two-col, .cards-grid { grid-template-columns: 1fr; }
}
@media (max-width: 820px) {
	.app-shell { flex-direction: column; }
	.sidebar { width: 100%; flex: none; height: auto; position: static; padding: 14px 16px; gap: 12px; }
	.nav { flex-direction: row; overflow-x: auto; }
	.nav-item { width: auto; white-space: nowrap; }
	.sidebar-footer { flex-direction: row; align-items: center; }
	.main { padding: 18px 16px 40px; }
	.unlock-card { grid-template-columns: 1fr; padding: 18px; }
	.unlock-form { grid-column: 1; }
	.unlock-row { flex-direction: column; }
	.metrics-grid { grid-template-columns: 1fr; }
	.topbar { align-items: flex-start; flex-direction: column; }
	.toolbar { flex-wrap: wrap; }
}`;

export const ADMIN_DASHBOARD_JS = String.raw`const TOKEN_KEY = "cirrus_console_token";
const state = {
	token: "",
	mode: "multi",
	overview: null,
	accounts: [],
	view: "dashboard",
	busy: false,
};

const $ = (id) => document.getElementById(id);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

function toast(message, isError) {
	const node = $("toast");
	node.textContent = message;
	node.classList.toggle("is-error", Boolean(isError));
	node.hidden = false;
	clearTimeout(toast._timer);
	toast._timer = setTimeout(() => { node.hidden = true; }, 3600);
}

function el(tag, attrs, children) {
	const node = document.createElement(tag);
	if (attrs) {
		for (const [key, value] of Object.entries(attrs)) {
			if (key === "class") node.className = value;
			else if (key === "text") node.textContent = value;
			else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
			else if (value !== undefined && value !== null && value !== false) node.setAttribute(key, value);
		}
	}
	if (children) {
		for (const child of Array.isArray(children) ? children : [children]) {
			if (child === null || child === undefined) continue;
			node.append(child instanceof Node ? child : document.createTextNode(String(child)));
		}
	}
	return node;
}

function formatBytes(value) {
	const bytes = Number(value) || 0;
	if (bytes < 1024) return bytes + " B";
	const units = ["KB", "MB", "GB", "TB"];
	let size = bytes / 1024;
	let idx = 0;
	while (size >= 1024 && idx < units.length - 1) { size /= 1024; idx++; }
	return (size >= 10 ? size.toFixed(1) : size.toFixed(2)) + " " + units[idx];
}

function formatNumber(value) {
	const n = Number(value);
	return Number.isFinite(n) ? n.toLocaleString() : "—";
}

function formatTime(value) {
	if (!value) return "—";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function maskedEmail(value) {
	if (!value) return "—";
	const at = value.indexOf("@");
	if (at < 1) return "—";
	return value[0] + "***" + value.slice(at);
}

async function api(path, options) {
	const opts = options ? { ...options } : {};
	const headers = new Headers(opts.headers || {});
	if (state.token) headers.set("Authorization", "Bearer " + state.token);
	if (opts.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
	const res = await fetch(path, { ...opts, headers });
	if (res.status === 401 && state.mode === "multi") {
		lockConsole();
		throw new Error("Admin token rejected or missing");
	}
	if (res.status === 204) return {};
	const text = await res.text();
	let data = {};
	try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
	if (!res.ok) {
		const message = data && data.message ? data.message : (data && data.error ? data.error : "Request failed (" + res.status + ")");
		throw new Error(message);
	}
	return data;
}

function setView(view) {
	state.view = view;
	$$(".nav-item").forEach((item) => item.classList.toggle("is-active", item.dataset.view === view));
	$$("[data-view-panel]").forEach((panel) => { panel.hidden = panel.dataset.viewPanel !== view; });
	const titles = { dashboard: "Overview", accounts: "Accounts", invites: "Invites", onboarding: "Onboarding", operations: "Operations" };
	$("page-title").textContent = titles[view] || "Overview";
	$("page-eyebrow").textContent = view === "dashboard" ? "System" : "Admin";
	if (view === "accounts" && state.mode === "multi") loadAccounts().catch((err) => toast(err.message, true));
}

function lockConsole() {
	state.token = "";
	sessionStorage.removeItem(TOKEN_KEY);
	$("workspace").hidden = true;
	$("unlock-panel").hidden = false;
	$("lock-button").hidden = true;
	$("single-user-note").hidden = true;
	$("admin-token").value = "";
}

function unlockConsole() {
	state.token = $("admin-token").value.trim();
	if (!state.token) { $("unlock-error").textContent = "Enter the admin token."; return; }
	sessionStorage.setItem(TOKEN_KEY, state.token);
	$("unlock-error").textContent = "";
	loadOverview().catch((err) => {
		$("unlock-error").textContent = err.message;
		lockConsole();
	});
}

function metricCard(label, value, sub, icon, badgeText, badgeClass) {
	const top = el("div", { class: "metric-top" }, [
		el("span", { class: "metric-label", text: label }),
		el("span", { class: "metric-icon", "aria-hidden": "true", text: icon }),
	]);
	const children = [top, el("div", { class: "metric-value", text: value })];
	if (sub) children.push(el("div", { class: "metric-sub", text: sub }));
	if (badgeText) children.push(el("div", null, el("span", { class: "badge " + (badgeClass || ""), text: badgeText })));
	return el("div", { class: "metric-card" }, children);
}

function renderBars(rows) {
	const root = $("storage-bars");
	root.replaceChildren();
	if (rows.length === 0) {
		root.append(el("p", { class: "muted", text: "No storage metrics reported yet." }));
		return;
	}
	const max = Math.max(...rows.map((row) => Number(row.bytes) || 0), 1);
	for (const row of rows) {
		const pct = Math.max(2, Math.round(((Number(row.bytes) || 0) / max) * 100));
		const fill = el("div", { class: "bar-fill " + (row.tone || "") });
		fill.style.width = pct + "%";
		const meta = el("div", { class: "bar-meta" }, [el("span", { text: row.label }), el("strong", { text: row.display })]);
		root.append(el("div", { class: "bar-row" }, [meta, el("div", { class: "bar-track" }, fill)]));
	}
}

function renderOverview(overview) {
	state.overview = overview;
	state.mode = overview.multiTenant ? "multi" : "single";
	$("unlock-panel").hidden = true;
	$("workspace").hidden = false;
	$("lock-button").hidden = state.mode !== "multi";
	$("single-user-note").hidden = state.mode !== "single";
	$("mode-pill").textContent = state.mode === "multi" ? "Multi-tenant · admin" : "Single-user · read-only";
	$$("[data-admin-only]").forEach((node) => { node.disabled = state.mode !== "multi"; node.hidden = state.mode !== "multi"; });
	$("updated-at").textContent = "Updated " + new Date().toLocaleTimeString();

	const status = overview.status === "ok" ? "Healthy" : "Degraded";
	$("hero-status").textContent = status;
	$("hero-meta").textContent = (overview.version || "cirrus") + " · " + (overview.multiTenant ? "Multi-tenant mode" : "Single-user mode");
	const badges = $("hero-badges");
	badges.replaceChildren(
		el("span", { class: "badge " + (overview.status === "ok" ? "badge-ok" : "badge-danger"), text: overview.status === "ok" ? "● Operational" : "● Needs attention" }),
		el("span", { class: "badge " + (overview.spacesEnabled ? "badge-info" : ""), text: overview.spacesEnabled ? "Spaces enabled" : "Spaces off" }),
		el("span", { class: "badge " + (overview.email && overview.email.configured ? "badge-ok" : "badge-warn"), text: overview.email && overview.email.configured ? "Email ready" : "Email not configured" }),
		...(overview.bindings && overview.bindings.blobs ? [el("span", { class: "badge badge-ok", text: "R2 bound" })] : [])
	);

	const storage = overview.storage || {};
	const counts = storage.counts || {};
	const r2 = overview.r2 || {};
	const spice = overview.spaces || {};
	const spacesStats = spice.stats || {};
	const firehose = overview.firehose || {};
	const accountsTotal = overview.accounts;
	const enabled = overview.enabledAccounts;
	const subs = Array.isArray(firehose.subscribers) ? firehose.subscribers.length : undefined;
	const grid = $("metrics-grid");
	grid.replaceChildren(
		metricCard("Accounts", accountsTotal !== undefined ? formatNumber(accountsTotal) : "—", enabled !== undefined ? formatNumber(enabled) + " enabled" : (overview.multiTenant ? "directory unavailable" : "single account"), "◉", overview.multiTenant ? "Multi-tenant" : "Single-user", "badge-info"),
		metricCard("R2 storage", overview.bindings && overview.bindings.blobs ? formatBytes(r2.bytes) : "Not bound", overview.bindings && overview.bindings.blobs ? formatNumber(r2.objects) + " objects" + (r2.truncated ? " · scan capped" : "") : "Configure BLOBS", "▤", overview.bindings && overview.bindings.blobs ? "R2" : "Off", overview.bindings && overview.bindings.blobs ? "badge-ok" : "badge-warn"),
		metricCard("DO database", storage.databaseSize !== undefined ? formatBytes(storage.databaseSize) : "—", formatNumber(counts.record) + " records · " + formatNumber(counts.blob) + " blobs", "▦", "Durable Object", "badge-info"),
		metricCard("Firehose", firehose.latestSeq !== null && firehose.latestSeq !== undefined ? "#" + formatNumber(firehose.latestSeq) : "—", subs !== undefined ? subs + " live subscriber" + (subs === 1 ? "" : "s") : "Status unavailable", "⇄", "Realtime", "badge-ok"),
		metricCard("Spaces", overview.spacesEnabled ? "On" : "Off", overview.spacesConfigured ? (spacesStats.spaceCount !== undefined ? formatNumber(spacesStats.spaceCount) + " spaces indexed" : "Bindings ready") : "SPACES bindings missing", "✦", spice.encryptionConfigured ? "Encrypted" : "No encryption key", spice.encryptionConfigured ? "badge-ok" : "badge-warn"),
		metricCard("Email delivery", overview.email && overview.email.configured ? "Resend" : "Off", overview.email && overview.email.configured ? "From " + overview.email.from : "Set RESEND_API_KEY", "✉", overview.email && overview.email.configured ? "Ready" : "Not configured", overview.email && overview.email.configured ? "badge-ok" : "badge-warn"),
		metricCard("Sessions", storage.counts && counts.sessions !== undefined ? formatNumber(counts.sessions) : "—", storage.counts && counts.app_passwords !== undefined ? formatNumber(counts.app_passwords) + " app passwords" : "Session store", "⚿", "Security", "badge-info"),
		metricCard("Version", overview.version ? overview.version.replace(/^cirrus\s*/i, "v") : "—", overview.multiTenant ? "Tenant directory" : overview.did || "did:web", "⌘", overview.multiTenant ? "Admin console" : "Read-only", "badge-info")
	);

	const rows = [];
	const dbBytes = Number(storage.databaseSize) || 0;
	const r2Bytes = Number(r2.bytes) || 0;
	rows.push({ label: "Durable Object SQLite", bytes: dbBytes, display: formatBytes(dbBytes), tone: "violet" });
	rows.push({ label: "R2 blobs", bytes: r2Bytes, display: formatBytes(r2Bytes), tone: "green" });
	for (const [key, value] of Object.entries(counts)) {
		if (!value) continue;
		rows.push({ label: key.replace(/_/g, " "), bytes: Number(value) || 0, display: formatNumber(value) + " rows", tone: "amber" });
	}
	renderBars(rows.slice(0, 10));

	const bindingRoot = $("bindings-list");
	bindingRoot.replaceChildren();
	const bindings = overview.bindings || {};
	for (const [name, active] of Object.entries(bindings)) {
		bindingRoot.append(el("span", { class: "badge " + (active ? "badge-ok" : "badge-warn"), text: name + ": " + (active ? "bound" : "missing") }));
	}
	bindingRoot.append(el("span", { class: "badge " + (overview.email && overview.email.configured ? "badge-ok" : "badge-warn"), text: "email: " + (overview.email && overview.email.configured ? overview.email.provider : "unconfigured") }));
	bindingRoot.append(el("span", { class: "badge " + (overview.spacesEnabled ? "badge-ok" : ""), text: "spaces: " + (overview.spacesEnabled ? "enabled" : "disabled") }));

	$("firehose-latest").textContent = firehose.latestSeq !== null && firehose.latestSeq !== undefined ? "#" + formatNumber(firehose.latestSeq) : "—";
	$("firehose-subs").textContent = subs !== undefined ? formatNumber(subs) : "—";
}

async function loadOverview() {
	const data = await api("/admin/overview");
	renderOverview(data);
	if (state.mode === "multi" && !state.token) throw new Error("Admin token required");
	if (state.mode === "multi" && state.view === "accounts") await loadAccounts();
}

async function loadAccounts() {
	const data = await api("/admin/accounts");
	const list = Array.isArray(data.accounts) ? data.accounts : [];
	state.accounts = list;
	renderAccounts();
}

function renderAccounts() {
	const query = ($("account-search").value || "").trim().toLowerCase();
	const rows = state.accounts.filter((account) => {
		if (!query) return true;
		const hay = ((account.did || "") + " " + (account.handle || "") + " " + (account.email || "")).toLowerCase();
		return hay.includes(query);
	});
	const body = $("accounts-body");
	body.replaceChildren();
	$("accounts-empty").hidden = rows.length > 0;
	for (const account of rows) {
		const did = account.did || "";
		const handle = account.handle || "";
		const enabled = account.enabled !== false;
		const actions = el("div", { class: "row-actions" }, [
			el("button", { class: "btn btn-sm", type: "button", text: "Verify handle", onclick: () => accountAction("verify-handle", { did }, "Handle verified") }),
			el("button", { class: "btn btn-sm", type: "button", text: "Reset password", onclick: () => resetPassword(did, handle) }),
			el("button", { class: "btn btn-sm", type: "button", text: "Reset TOTP", onclick: () => accountAction("reset-totp", { did }, "TOTP reset", true) }),
			el("button", { class: "btn btn-sm", type: "button", text: enabled ? "Suspend" : "Restore", onclick: () => accountAction("takedown", { did, status: enabled ? "suspended" : null }, enabled ? "Account suspended" : "Account restored", true) }),
			el("button", { class: "btn btn-sm btn-danger", type: "button", text: "Delete", onclick: () => accountAction("delete", { did }, "Account deleted", true, did) }),
		]);
		const statusBadge = el("span", { class: "badge " + (enabled ? "badge-ok" : "badge-danger"), text: enabled ? "Enabled" : "Disabled" });
		const tr = el("tr", null, [
			el("td", null, [el("div", { class: "cell-main", text: handle || "—" }), el("div", { class: "cell-sub mono", text: did })]),
			el("td", null, statusBadge),
			el("td", { class: "mono", text: account.email || "—" }),
			el("td", { class: "align-right" }, actions),
		]);
		body.append(tr);
	}
	if (rows.length === 0 && state.accounts.length === 0) {
		$("accounts-empty").textContent = "No accounts loaded.";
	}
}

async function accountAction(path, body, successMessage, confirmFirst, requireText) {
	if (state.mode !== "multi") return;
	if (confirmFirst) {
		const ok = await openConfirm({
			title: successMessage.replace(/ed$/, "e") + "?",
			message: path === "delete" ? "This permanently deletes the account and its data. Type the DID to confirm." : "This action changes account access or credentials.",
			requireText: requireText || "",
			danger: path !== "takedown" || body.status !== null,
			confirmText: "Confirm",
		});
		if (ok === null) return;
	}
	try {
		await api("/admin/accounts/" + path, { method: "POST", body: JSON.stringify(body) });
		toast(successMessage || "Done");
		await loadAccounts();
		await loadOverview();
	} catch (err) { toast(err.message, true); }
}

async function resetPassword(did, handle) {
	if (state.mode !== "multi") return;
	const password = await openConfirm({
		title: "Reset account password",
		message: "Set a new temporary password for " + (handle || did) + (handle ? " (" + did + ")" : "") + ". Minimum 12 characters.",
		requireText: "",
		inputEnabled: true,
		inputLabel: "New temporary password",
		danger: true,
		confirmText: "Reset password",
	});
	if (!password) return;
	if (password.length < 12) { toast("Password must be at least 12 characters.", true); return; }
	try {
		await api("/admin/accounts/reset-password", { method: "POST", body: JSON.stringify({ did, password }) });
		toast("Password reset; existing sessions revoked");
		await loadAccounts();
	} catch (err) { toast(err.message, true); }
}

function openConfirm(options) {
	return new Promise((resolve) => {
		const dialog = $("confirm-dialog");
		$("confirm-title").textContent = options.title || "Confirm action";
		$("confirm-message").textContent = options.message || "";
		$("confirm-submit").textContent = options.confirmText || "Confirm";
		$("confirm-submit").className = "btn " + (options.danger ? "btn-danger" : "btn-primary");
		const field = $("confirm-field");
		const input = $("confirm-input");
		const showInput = Boolean(options.requireText || options.inputEnabled);
		field.hidden = !showInput;
		input.value = "";
		input.type = options.inputEnabled ? "text" : "text";
		input.placeholder = options.requireText || "";
		if (options.inputLabel) {
			$("confirm-input-label").textContent = options.inputLabel;
			$("confirm-input-label").hidden = false;
		} else {
			$("confirm-input-label").hidden = true;
		}
		const cleanup = () => {
			$("confirm-cancel").onclick = null;
			$("confirm-form").onsubmit = null;
			$("confirm-dialog").onclick = null;
			$("confirm-input").oninput = null;
		};
		$("confirm-cancel").onclick = () => { cleanup(); dialog.close(); resolve(null); };
		$("confirm-dialog").onclick = (event) => { if (event.target === dialog) { cleanup(); dialog.close(); resolve(null); } };
		const submit = $("confirm-submit");
		submit.disabled = Boolean(options.requireText);
		$("confirm-input").oninput = () => {
			if (options.requireText) submit.disabled = $("confirm-input").value.trim() !== options.requireText;
		};
		$("confirm-form").onsubmit = (event) => {
			event.preventDefault();
			const value = $("confirm-input").value;
			if (options.requireText && value.trim() !== options.requireText) return;
			if (options.inputEnabled && value.length < 12) { toast("Password must be at least 12 characters.", true); return; }
			cleanup();
			dialog.close();
			resolve(options.inputEnabled ? value : options.requireText ? value.trim() : true);
		};
		dialog.showModal();
		if (showInput) setTimeout(() => input.focus(), 20);
	});
}

function showSecret(title, value, message) {
	$("secret-title").textContent = title;
	$("secret-message").textContent = message || "It will not be shown again.";
	$("secret-value").textContent = value;
	$("secret-dialog").showModal();
}

async function submitJson(path, body, secretTitle, secretMessage) {
	try {
		const data = await api(path, { method: "POST", body: JSON.stringify(body) });
		const secret = data.invite || data.recoveryKey || data.authToken || data.signingKey || data.kemKey || "";
		if (secretTitle && secret) {
			showSecret(secretTitle, secret, secretMessage);
		} else if (secretTitle) {
			showSecret(secretTitle, JSON.stringify(data, null, 2), secretMessage);
		} else {
			toast("Request completed");
		}
		await loadOverview();
		return data;
	} catch (err) {
		toast(err.message, true);
		return null;
	}
}

function setupEvents() {
	$("unlock-form").addEventListener("submit", (event) => { event.preventDefault(); unlockConsole(); });
	$("lock-button").addEventListener("click", lockConsole);
	$("refresh-button").addEventListener("click", () => { loadOverview().then(() => toast("Overview refreshed")).catch((err) => toast(err.message, true)); });
	$("accounts-refresh").addEventListener("click", () => { loadAccounts().then(() => toast("Accounts reloaded")).catch((err) => toast(err.message, true)); });
	$("account-search").addEventListener("input", renderAccounts);
	$$(".nav-item").forEach((item) => item.addEventListener("click", () => { if (!item.disabled) setView(item.dataset.view); }));

	$("invite-code-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const useCount = Number($("invite-use-count").value);
		const codeCount = Number($("invite-code-count").value);
		const account = $("invite-for-account").value.trim();
		await submitJson("/xrpc/com.atproto.server.createInviteCodes", {
			useCount,
			codeCount,
			forAccounts: account ? [account] : undefined,
		}, "Invite codes created", "Copy these codes now. They will not be shown again.");
	});
	$("invite-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const expiresInDays = Number($("invite-expiry").value);
		const did = $("invite-did").value.trim();
		const data = await submitJson("/admin/invites", { expiresInDays, ...(did ? { did } : {}) }, "Invite created", "Share this one-time invite token with the account holder.");
		if (data && data.invite) showSecret("Invite created", data.invite, "Expires " + formatTime(data.expiresAt));
	});
	$("create-account-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const data = await submitJson("/admin/accounts/create", {
			invite: $("create-invite").value.trim(),
			handle: $("create-handle").value.trim(),
			password: $("create-password").value,
		}, "Account created", "Save the recovery key. Add the DNS TXT record, then verify the handle.");
		if (data && data.recoveryKey) showSecret("Recovery key", data.recoveryKey, "This is the only copy of the recovery key.");
	});
	$("create-didweb-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		await submitJson("/admin/accounts/create-did-web", {
			invite: $("didweb-invite").value.trim(),
			handle: $("didweb-handle").value.trim(),
			password: $("didweb-password").value,
		});
	});
	$("migrate-account-form").addEventListener("submit", async (event) => {
		event.preventDefault();
		const data = await submitJson("/admin/accounts/migrate", {
			invite: $("migrate-invite").value.trim(),
			did: $("migrate-did").value.trim(),
			handle: $("migrate-handle").value.trim(),
			password: $("migrate-password").value,
		}, "Migration prepared", "Save this one-time auth token.");
		if (data && data.authToken) showSecret("Migration auth token", data.authToken, "The source PDS uses this token exactly once.");
	});

	$("firehose-reset").addEventListener("click", async () => {
		const ok = await openConfirm({ title: "Reset firehose?", message: "This closes all firehose subscribers and resets commit sequencing. It cannot be undone.", danger: true, confirmText: "Reset firehose" });
		if (!ok) return;
		try { await api("/admin/firehose/reset", { method: "POST", body: "{}" }); toast("Firehose reset"); await loadOverview(); } catch (err) { toast(err.message, true); }
	});

	$("spaces-status").addEventListener("click", async () => {
		const did = $("spaces-did").value.trim();
		if (!did) { toast("Enter a tenant DID first.", true); return; }
		try {
			const res = await fetch("/xrpc/gg.mk.experimental.getSpacesStatus?did=" + encodeURIComponent(did), { headers: state.token ? { Authorization: "Bearer " + state.token } : {} });
			const data = await res.json();
			$("spaces-output").textContent = JSON.stringify(data, null, 2);
		} catch (err) { $("spaces-output").textContent = String(err.message || err); }
	});
	$("spaces-reset").addEventListener("click", async () => {
		const did = $("spaces-did").value.trim();
		if (!did) { toast("Enter a tenant DID first.", true); return; }
		const ok = await openConfirm({ title: "Reset Spaces for tenant?", message: "This wipes every space DO, the space index and space blobs for this tenant. Public repos are unaffected.", requireText: did, danger: true, confirmText: "Reset spaces" });
		if (!ok) return;
		try {
			const res = await fetch("/xrpc/gg.mk.experimental.spacesReset?did=" + encodeURIComponent(did), { method: "POST", headers: state.token ? { Authorization: "Bearer " + state.token } : {} });
			const data = await res.json();
			$("spaces-output").textContent = JSON.stringify(data, null, 2);
			toast(res.ok ? "Spaces reset complete" : (data.message || data.error || "Spaces reset failed"), !res.ok);
		} catch (err) { toast(err.message || String(err), true); }
	});

	$("secret-copy").addEventListener("click", async () => {
		try { await navigator.clipboard.writeText($("secret-value").textContent || ""); toast("Copied to clipboard"); } catch { toast("Copy failed; select the value manually.", true); }
	});
	$("secret-close").addEventListener("click", () => { $("secret-value").textContent = ""; $("secret-dialog").close(); });
}

function boot() {
	setupEvents();
	state.token = sessionStorage.getItem(TOKEN_KEY) || "";
	const multiCandidate = true;
	loadOverview()
		.then(() => { if (state.mode === "single") return; })
		.catch((err) => {
			if (state.mode === "multi") {
				$("unlock-panel").hidden = false;
				if (!$("admin-token").value) $("unlock-error").textContent = state.token ? "Stored token is no longer valid." : "";
			} else {
				toast(err.message, true);
			}
		});
	setInterval(() => {
		if (!$("workspace").hidden && !document.hidden) loadOverview().catch(() => {});
	}, 30000);
}

boot();`;
