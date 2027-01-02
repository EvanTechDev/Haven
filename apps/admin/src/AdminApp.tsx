import { useCallback, useEffect, useMemo, useState } from "react";
import {
	Activity,
	AlertTriangle,
	Check,
	Cloud,
	Copy,
	Database,
	KeyRound,
	Lock,
	LogIn,
	Mail,
	RefreshCw,
	Server,
	ShieldCheck,
	Trash2,
	UserPlus,
	Users,
	X,
} from "lucide-react";
import {
	Badge,
	Button,
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
	Input,
	Label,
	Separator,
} from "./components/ui";
import { cn, formatBytes, formatDate } from "./lib/utils";

const TOKEN_KEY = "cirrus_console_token";

type Overview = {
	status: string;
	version: string;
	multiTenant: boolean;
	spacesEnabled: boolean;
	spacesConfigured: boolean;
	accounts?: number;
	enabledAccounts?: number;
	bindings?: Record<string, boolean>;
	storage?: {
		databaseSize?: number;
		counts?: Record<string, number>;
	};
	r2?: { objects: number; bytes: number; truncated: boolean } | null;
	firehose?: { latestSeq: number | null; subscribers: number } | null;
	spaces?: {
		enabled?: boolean;
		configured?: boolean;
		encryptionConfigured?: boolean;
		stats?: Record<string, unknown>;
	};
	email?: { configured: boolean; provider: string | null; from: string };
};

type Account = {
	did: string;
	handle: string;
	email?: string | null;
	enabled: boolean;
};

type DialogState = {
	title: string;
	description: string;
	confirmLabel?: string;
	danger?: boolean;
	requireText?: string;
	onConfirm: () => Promise<void>;
};

type Tab = "overview" | "accounts" | "invites" | "onboarding" | "operations";

const TABS: { id: Tab; label: string; icon: typeof Activity }[] = [
	{ id: "overview", label: "Overview", icon: Activity },
	{ id: "accounts", label: "Accounts", icon: Users },
	{ id: "invites", label: "Invites", icon: UserPlus },
	{ id: "onboarding", label: "Onboarding", icon: Cloud },
	{ id: "operations", label: "Operations", icon: Server },
];

export default function AdminApp() {
	const [token, setToken] = useState(
		() => sessionStorage.getItem(TOKEN_KEY) ?? "",
	);
	const [overview, setOverview] = useState<Overview | null>(null);
	const [accounts, setAccounts] = useState<Account[]>([]);
	const [tab, setTab] = useState<Tab>("overview");
	const [loading, setLoading] = useState(false);
	const [authError, setAuthError] = useState("");
	const [refreshError, setRefreshError] = useState("");
	const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
	const [dialog, setDialog] = useState<DialogState | null>(null);
	const [dialogInput, setDialogInput] = useState("");
	const [dialogBusy, setDialogBusy] = useState(false);
	const [secret, setSecret] = useState<{ title: string; value: string } | null>(
		null,
	);
	const [toast, setToast] = useState("");
	const [search, setSearch] = useState("");
	const [filter, setFilter] = useState<"all" | "enabled" | "disabled">("all");
	const [inviteDays, setInviteDays] = useState("7");
	const [inviteDid, setInviteDid] = useState("");
	const [newAccount, setNewAccount] = useState({
		invite: "",
		handle: "",
		password: "",
		mode: "plc" as "plc" | "web" | "migrate",
		did: "",
	});

	const multiTenant = overview?.multiTenant ?? false;
	const needsUnlock = multiTenant && !token;
	const readOnly = Boolean(overview && !multiTenant);

	const showToast = useCallback((message: string) => {
		setToast(message);
		window.setTimeout(() => setToast(""), 3200);
	}, []);

	const authHeaders = useCallback(
		(extra?: HeadersInit): HeadersInit => ({
			...(token ? { Authorization: `Bearer ${token}` } : {}),
			...extra,
		}),
		[token],
	);

	const api = useCallback(
		async <T,>(path: string, init?: RequestInit): Promise<T> => {
			const response = await fetch(path, {
				...init,
				headers: {
					...(init?.body ? { "Content-Type": "application/json" } : {}),
					...authHeaders(init?.headers),
				},
			});
			if (response.status === 401) {
				sessionStorage.removeItem(TOKEN_KEY);
				setToken("");
				setOverview(null);
				setAccounts([]);
				setAuthError(
					"Your admin token was rejected. Unlock again to continue.",
				);
				throw new Error("Unauthorized");
			}
			const text = await response.text();
			let data: unknown = {};
			try {
				data = text ? JSON.parse(text) : {};
			} catch {
				throw new Error(text || `Request failed (${response.status})`);
			}
			if (!response.ok) {
				const payload = data as { message?: string; error?: string };
				throw new Error(
					payload.message ??
						payload.error ??
						`Request failed (${response.status})`,
				);
			}
			return data as T;
		},
		[authHeaders],
	);

	const loadOverview = useCallback(async () => {
		setLoading(true);
		setRefreshError("");
		try {
			const data = await api<Overview>("/admin/overview");
			setOverview(data);
			setLastUpdated(new Date());
			setAuthError("");
		} catch (err) {
			if ((err as Error).message !== "Unauthorized") {
				setRefreshError((err as Error).message);
			}
		} finally {
			setLoading(false);
		}
	}, [api]);

	const loadAccounts = useCallback(async () => {
		if (!multiTenant) return;
		try {
			const data = await api<{ accounts: Account[] }>("/admin/accounts");
			setAccounts(data.accounts ?? []);
		} catch (err) {
			if ((err as Error).message !== "Unauthorized") {
				showToast((err as Error).message);
			}
		}
	}, [api, multiTenant, showToast]);

	const refresh = useCallback(async () => {
		await loadOverview();
		await loadAccounts();
	}, [loadOverview, loadAccounts]);

	useEffect(() => {
		void refresh();
		const timer = window.setInterval(() => {
			void loadOverview();
		}, 30_000);
		return () => window.clearInterval(timer);
	}, [refresh, loadOverview]);

	useEffect(() => {
		if (overview && !readOnly) {
			void loadAccounts();
		}
	}, [overview, readOnly, loadAccounts]);

	const unlock = async (event: React.FormEvent<HTMLFormElement>) => {
		event.preventDefault();
		const form = new FormData(event.currentTarget);
		const value = String(form.get("token") ?? "").trim();
		if (!value) return;
		sessionStorage.setItem(TOKEN_KEY, value);
		setToken(value);
		setAuthError("");
		setLoading(true);
		try {
			const response = await fetch("/admin/overview", {
				headers: { Authorization: `Bearer ${value}` },
			});
			if (response.status === 401) {
				sessionStorage.removeItem(TOKEN_KEY);
				setToken("");
				setAuthError("That token was not accepted.");
				return;
			}
			const data = (await response.json()) as Overview;
			setOverview(data);
			setLastUpdated(new Date());
		} catch {
			setAuthError("Could not reach the admin API.");
		} finally {
			setLoading(false);
		}
	};

	const lock = () => {
		sessionStorage.removeItem(TOKEN_KEY);
		setToken("");
		setOverview(null);
		setAccounts([]);
		setAuthError("");
	};

	const openDialog = (state: DialogState) => {
		setDialogInput("");
		setDialog(state);
	};

	const runDialog = async () => {
		if (!dialog) return;
		if (dialog.requireText && dialogInput.trim() !== dialog.requireText) {
			showToast(`Type ${dialog.requireText} to confirm`);
			return;
		}
		setDialogBusy(true);
		try {
			await dialog.onConfirm();
			setDialog(null);
			await refresh();
		} catch (err) {
			showToast((err as Error).message);
		} finally {
			setDialogBusy(false);
		}
	};

	const accountAction = (
		title: string,
		description: string,
		path: string,
		body: Record<string, unknown>,
		options?: { confirmLabel?: string; danger?: boolean; requireText?: string },
	) => {
		openDialog({
			title,
			description,
			...options,
			onConfirm: async () => {
				await api(path, { method: "POST", body: JSON.stringify(body) });
				showToast(`${title} completed`);
			},
		});
	};

	const resetPassword = (account: Account) => {
		const password = window.prompt(
			`New password for @${account.handle} (minimum 12 characters)`,
		);
		if (!password) return;
		if (password.length < 12) {
			showToast("Password must be at least 12 characters");
			return;
		}
		void api("/admin/accounts/reset-password", {
			method: "POST",
			body: JSON.stringify({ did: account.did, password }),
		})
			.then(() => showToast(`Password reset for @${account.handle}`))
			.catch((err: Error) => showToast(err.message));
	};

	const createInvite = async (event: React.FormEvent<HTMLFormElement>) => {
		event.preventDefault();
		try {
			const data = await api<{ invite: string; expiresAt: string }>(
				"/admin/invites",
				{
					method: "POST",
					body: JSON.stringify({
						expiresInDays: Number(inviteDays) || 7,
						...(inviteDid.trim() ? { did: inviteDid.trim() } : {}),
					}),
				},
			);
			setSecret({ title: "One-time invite token", value: data.invite });
			setInviteDid("");
		} catch (err) {
			showToast((err as Error).message);
		}
	};

	const onboard = async (event: React.FormEvent<HTMLFormElement>) => {
		event.preventDefault();
		const path =
			newAccount.mode === "web"
				? "/admin/accounts/create-did-web"
				: newAccount.mode === "migrate"
					? "/admin/accounts/migrate"
					: "/admin/accounts/create";
		const payload: Record<string, string> = {
			invite: newAccount.invite.trim(),
			handle: newAccount.handle.trim(),
			password: newAccount.password,
		};
		if (newAccount.mode === "migrate") payload.did = newAccount.did.trim();
		try {
			const data = await api<Record<string, unknown>>(path, {
				method: "POST",
				body: JSON.stringify(payload),
			});
			const secretValue =
				typeof data.recoveryKey === "string"
					? data.recoveryKey
					: typeof data.authToken === "string"
						? data.authToken
						: "";
			if (secretValue) {
				setSecret({
					title:
						typeof data.recoveryKey === "string"
							? "Recovery key — shown once"
							: "Migration auth token — shown once",
					value: secretValue,
				});
			} else {
				showToast((data.message as string) ?? "Account created");
			}
			setNewAccount({
				invite: "",
				handle: "",
				password: "",
				mode: newAccount.mode,
				did: "",
			});
			await refresh();
		} catch (err) {
			showToast((err as Error).message);
		}
	};

	const filteredAccounts = useMemo(() => {
		const query = search.trim().toLowerCase();
		return accounts.filter((account) => {
			if (filter === "enabled" && !account.enabled) return false;
			if (filter === "disabled" && account.enabled) return false;
			if (!query) return true;
			return (
				account.did.toLowerCase().includes(query) ||
				account.handle.toLowerCase().includes(query) ||
				(account.email ?? "").toLowerCase().includes(query)
			);
		});
	}, [accounts, search, filter]);

	if (needsUnlock || (authError && !overview)) {
		return (
			<div className="flex min-h-screen items-center justify-center p-6">
				<Card className="w-full max-w-md border-border/70 shadow-2xl">
					<CardHeader className="space-y-2">
						<div className="flex items-center gap-2 text-sm font-semibold text-muted-foreground">
							<span className="grid size-8 place-items-center rounded-lg bg-primary text-primary-foreground">
								<Cloud className="size-4" />
							</span>
							Haven PDS
							<span className="font-normal text-xs">
								· Powered by Cirrus
							</span>
						</div>
						<CardTitle className="text-2xl">Admin console</CardTitle>
						<CardDescription>
							Unlock with your{" "}
							<code className="text-foreground">ADMIN_TOKEN</code> (or{" "}
							<code className="text-foreground">PDS_ADMIN_PASSWORD</code>). The
							token stays in this tab&apos;s session storage only.
						</CardDescription>
					</CardHeader>
					<CardContent>
						<form onSubmit={unlock} className="space-y-4">
							{authError ? (
								<div className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
									{authError}
								</div>
							) : null}
							<div className="space-y-2">
								<Label htmlFor="admin-token">Admin token</Label>
								<Input
									id="admin-token"
									name="token"
									type="password"
									autoComplete="current-password"
									placeholder="Paste your admin token"
									required
								/>
							</div>
							<Button type="submit" className="w-full" disabled={loading}>
								{loading ? (
									<RefreshCw className="size-4 animate-spin" />
								) : (
									<LogIn className="size-4" />
								)}
								Unlock console
							</Button>
						</form>
					</CardContent>
				</Card>
			</div>
		);
	}

	return (
		<div className="min-h-screen">
			<div className="mx-auto flex max-w-[1500px] flex-col lg:flex-row">
				<aside className="border-b border-border/60 bg-card/60 backdrop-blur lg:sticky lg:top-0 lg:h-screen lg:w-64 lg:border-r lg:border-b-0">
					<div className="flex items-center justify-between p-5">
						<div className="flex items-center gap-2.5">
							<span className="grid size-9 place-items-center rounded-xl bg-primary text-primary-foreground shadow-lg">
								<Cloud className="size-5" />
							</span>
							<div>
								<div className="text-sm font-semibold leading-tight">
									Haven
								</div>
								<div className="text-xs text-muted-foreground">
									Admin console · Powered by Cirrus
								</div>
							</div>
						</div>
						{multiTenant && token ? (
							<Button
								variant="ghost"
								size="icon"
								onClick={lock}
								title="Lock console"
							>
								<Lock className="size-4" />
							</Button>
						) : null}
					</div>
					<nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col lg:overflow-visible">
						{TABS.map((item) => {
							const Icon = item.icon;
							const disabled = !multiTenant && item.id !== "overview";
							return (
								<button
									key={item.id}
									type="button"
									disabled={disabled}
									onClick={() => setTab(item.id)}
									className={cn(
										"flex shrink-0 items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
										tab === item.id
											? "bg-secondary text-secondary-foreground"
											: "text-muted-foreground hover:bg-secondary/50 hover:text-foreground",
										disabled && "pointer-events-none opacity-40",
									)}
								>
									<Icon className="size-4" />
									{item.label}
								</button>
							);
						})}
					</nav>
					<div className="hidden border-t border-border/60 p-5 lg:block">
						<div className="flex items-center gap-2 text-xs text-muted-foreground">
							<span
								className={cn(
									"size-2 rounded-full",
									overview?.status === "ok"
										? "bg-emerald-500"
										: "bg-destructive",
								)}
							/>
							{overview?.status === "ok"
								? "All systems operational"
								: "Degraded"}
						</div>
						<Separator className="my-3" />
						<p className="text-xs leading-relaxed text-muted-foreground">
							{readOnly
								? "Single-user mode is read-only here."
								: "Manage accounts, invites and storage."}
						</p>
					</div>
				</aside>

				<main className="min-w-0 flex-1 p-5 sm:p-8">
					<header className="mb-7 flex flex-wrap items-center justify-between gap-4">
						<div>
							<h1 className="text-2xl font-semibold tracking-tight">
								{TABS.find((item) => item.id === tab)?.label}
							</h1>
							<p className="mt-1 text-sm text-muted-foreground">
								{readOnly
									? "Read-only system status for this single-user PDS."
									: "Live operational view of your PDS."}
							</p>
						</div>
						<div className="flex items-center gap-2">
							{overview ? (
								<Badge variant={overview.multiTenant ? "default" : "secondary"}>
									{overview.multiTenant ? "Multi-tenant" : "Single-user"}
								</Badge>
							) : null}
							<Button
								variant="outline"
								size="sm"
								onClick={() => void refresh()}
								disabled={loading}
							>
								<RefreshCw
									className={cn("size-4", loading && "animate-spin")}
								/>
								Refresh
							</Button>
						</div>
					</header>

					{refreshError ? (
						<div className="mb-5 flex items-center gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">
							<AlertTriangle className="size-4" />
							{refreshError}
						</div>
					) : null}

					{tab === "overview" ? (
						<OverviewView overview={overview} lastUpdated={lastUpdated} />
					) : tab === "accounts" ? (
						<div className="space-y-4">
							<Card>
								<CardContent className="flex flex-wrap items-center gap-3 p-4">
									<Input
										value={search}
										onChange={(event) => setSearch(event.target.value)}
										placeholder="Search DID, handle or email…"
										className="max-w-sm"
									/>
									<div className="flex gap-1 rounded-lg border border-border p-1">
										{(["all", "enabled", "disabled"] as const).map((value) => (
											<button
												key={value}
												type="button"
												onClick={() => setFilter(value)}
												className={cn(
													"rounded-md px-2.5 py-1 text-xs font-medium capitalize",
													filter === value
														? "bg-secondary text-foreground"
														: "text-muted-foreground",
												)}
											>
												{value}
											</button>
										))}
									</div>
									<span className="ml-auto text-xs text-muted-foreground">
										{filteredAccounts.length} of {accounts.length}
									</span>
								</CardContent>
							</Card>
							<Card className="overflow-hidden">
								<div className="overflow-x-auto">
									<table className="w-full text-left text-sm">
										<thead className="border-b border-border/60 bg-secondary/30 text-xs uppercase tracking-wide text-muted-foreground">
											<tr>
												<th className="px-5 py-3 font-medium">Account</th>
												<th className="px-5 py-3 font-medium">Email</th>
												<th className="px-5 py-3 font-medium">Status</th>
												<th className="px-5 py-3 text-right font-medium">
													Actions
												</th>
											</tr>
										</thead>
										<tbody>
											{filteredAccounts.map((account) => (
												<tr
													key={account.did}
													className="border-b border-border/40 last:border-0 hover:bg-secondary/20"
												>
													<td className="max-w-[320px] px-5 py-3.5">
														<div className="font-medium">@{account.handle}</div>
														<div className="truncate font-mono text-xs text-muted-foreground">
															{account.did}
														</div>
													</td>
													<td className="px-5 py-3.5 text-muted-foreground">
														{account.email ?? "—"}
													</td>
													<td className="px-5 py-3.5">
														<Badge
															variant={
																account.enabled ? "success" : "secondary"
															}
														>
															{account.enabled ? "Active" : "Disabled"}
														</Badge>
													</td>
													<td className="px-5 py-3.5">
														<div className="flex flex-wrap justify-end gap-1.5">
															<Button
																size="sm"
																variant="outline"
																onClick={() =>
																	accountAction(
																		"Verify handle",
																		`Check DNS _atproto.${account.handle} and activate @${account.handle}.`,
																		"/admin/accounts/verify-handle",
																		{ did: account.did },
																	)
																}
															>
																Verify
															</Button>
															<Button
																size="sm"
																variant="outline"
																onClick={() => resetPassword(account)}
															>
																<KeyRound className="size-3.5" />
																Password
															</Button>
															<Button
																size="sm"
																variant="outline"
																onClick={() =>
																	accountAction(
																		"Reset TOTP",
																		`Remove the authenticator and backup codes for @${account.handle}?`,
																		"/admin/accounts/reset-totp",
																		{ did: account.did },
																		{
																			confirmLabel: "Reset TOTP",
																			danger: true,
																		},
																	)
																}
															>
																Reset TOTP
															</Button>
															{account.enabled ? (
																<Button
																	size="sm"
																	variant="outline"
																	onClick={() =>
																		accountAction(
																			"Suspend account",
																			`Take @${account.handle} down? Sessions and tokens are revoked.`,
																			"/admin/accounts/takedown",
																			{ did: account.did, status: "suspended" },
																			{ confirmLabel: "Suspend", danger: true },
																		)
																	}
																>
																	Suspend
																</Button>
															) : (
																<Button
																	size="sm"
																	variant="outline"
																	onClick={() =>
																		accountAction(
																			"Restore account",
																			`Restore access for @${account.handle}?`,
																			"/admin/accounts/takedown",
																			{ did: account.did, status: null },
																		)
																	}
																>
																	Restore
																</Button>
															)}
															<Button
																size="sm"
																variant="destructive"
																onClick={() =>
																	accountAction(
																		"Delete account",
																		`Permanently delete @${account.handle} and all blobs. This cannot be undone.`,
																		"/admin/accounts/delete",
																		{ did: account.did },
																		{
																			confirmLabel: "Delete permanently",
																			danger: true,
																			requireText: account.did,
																		},
																	)
																}
															>
																<Trash2 className="size-3.5" />
															</Button>
														</div>
													</td>
												</tr>
											))}
											{filteredAccounts.length === 0 ? (
												<tr>
													<td
														colSpan={4}
														className="px-5 py-12 text-center text-muted-foreground"
													>
														No accounts match this view.
													</td>
												</tr>
											) : null}
										</tbody>
									</table>
								</div>
							</Card>
						</div>
					) : tab === "invites" ? (
						<Card className="max-w-xl">
							<CardHeader>
								<CardTitle>Create a one-time invite</CardTitle>
								<CardDescription>
									Invite tokens expire after the selected duration and are shown
									only once.
								</CardDescription>
							</CardHeader>
							<CardContent>
								<form onSubmit={createInvite} className="space-y-4">
									<div className="grid gap-4 sm:grid-cols-2">
										<div className="space-y-2">
											<Label htmlFor="invite-days">Expires in (days)</Label>
											<Input
												id="invite-days"
												type="number"
												min={1}
												max={30}
												value={inviteDays}
												onChange={(event) => setInviteDays(event.target.value)}
											/>
										</div>
										<div className="space-y-2">
											<Label htmlFor="invite-did">
												Restrict to DID (optional)
											</Label>
											<Input
												id="invite-did"
												placeholder="did:plc:…"
												value={inviteDid}
												onChange={(event) => setInviteDid(event.target.value)}
											/>
										</div>
									</div>
									<Button type="submit">
										<UserPlus className="size-4" />
										Generate invite
									</Button>
								</form>
							</CardContent>
						</Card>
					) : tab === "onboarding" ? (
						<Card className="max-w-2xl">
							<CardHeader>
								<CardTitle>Onboard an account</CardTitle>
								<CardDescription>
									Create a DID PLC account, a did:web tenant, or start a
									migration.
								</CardDescription>
							</CardHeader>
							<CardContent>
								<div className="mb-5 flex flex-wrap gap-1 rounded-lg border border-border p-1">
									{(
										[
											["plc", "did:plc"],
											["web", "did:web"],
											["migrate", "Migrate"],
										] as const
									).map(([value, label]) => (
										<button
											key={value}
											type="button"
											onClick={() =>
												setNewAccount((current) => ({
													...current,
													mode: value,
												}))
											}
											className={cn(
												"rounded-md px-3 py-1.5 text-sm font-medium",
												newAccount.mode === value
													? "bg-secondary text-foreground"
													: "text-muted-foreground",
											)}
										>
											{label}
										</button>
									))}
								</div>
								<form onSubmit={onboard} className="space-y-4">
									<div className="space-y-2">
										<Label htmlFor="onboard-invite">Invite token</Label>
										<Input
											id="onboard-invite"
											value={newAccount.invite}
											onChange={(event) =>
												setNewAccount((current) => ({
													...current,
													invite: event.target.value,
												}))
											}
											required
										/>
									</div>
									{newAccount.mode === "migrate" ? (
										<div className="space-y-2">
											<Label htmlFor="onboard-did">
												Existing DID (did:plc)
											</Label>
											<Input
												id="onboard-did"
												value={newAccount.did}
												onChange={(event) =>
													setNewAccount((current) => ({
														...current,
														did: event.target.value,
													}))
												}
												required
											/>
										</div>
									) : null}
									<div className="grid gap-4 sm:grid-cols-2">
										<div className="space-y-2">
											<Label htmlFor="onboard-handle">Handle</Label>
											<Input
												id="onboard-handle"
												value={newAccount.handle}
												onChange={(event) =>
													setNewAccount((current) => ({
														...current,
														handle: event.target.value,
													}))
												}
												placeholder="alice.example.com"
												required
											/>
										</div>
										<div className="space-y-2">
											<Label htmlFor="onboard-password">Password</Label>
											<Input
												id="onboard-password"
												type="password"
												value={newAccount.password}
												onChange={(event) =>
													setNewAccount((current) => ({
														...current,
														password: event.target.value,
													}))
												}
												minLength={12}
												required
											/>
										</div>
									</div>
									<Button type="submit">
										<UserPlus className="size-4" />
										{newAccount.mode === "migrate"
											? "Start migration"
											: "Create account"}
									</Button>
								</form>
							</CardContent>
						</Card>
					) : (
						<div className="grid gap-5 md:grid-cols-2">
							<Card>
								<CardHeader>
									<CardTitle className="flex items-center gap-2">
										<Database className="size-4" />
										Firehose
									</CardTitle>
									<CardDescription>
										Close every active subscribeRepos socket and reset
										sequencing.
									</CardDescription>
								</CardHeader>
								<CardContent>
									<Button
										variant="destructive"
										onClick={() =>
											openDialog({
												title: "Reset firehose",
												description:
													"All connected firehose clients will be disconnected. They can reconnect with their cursor afterwards.",
												danger: true,
												confirmLabel: "Reset firehose",
												requireText: "RESET",
												onConfirm: async () => {
													await api("/admin/firehose/reset", {
														method: "POST",
													});
													showToast("Firehose reset");
												},
											})
										}
									>
										Reset firehose
									</Button>
								</CardContent>
							</Card>
							<Card>
								<CardHeader>
									<CardTitle className="flex items-center gap-2">
										<ShieldCheck className="size-4" />
										Spaces
									</CardTitle>
									<CardDescription>
										Inspect the Spaces index and wipe all Spaces state (public
										repo is untouched).
									</CardDescription>
								</CardHeader>
								<CardContent className="flex flex-wrap gap-2">
									<Button
										variant="outline"
										onClick={() => {
											const did = window.prompt("Tenant DID for Spaces status");
											if (!did) return;
											void api<Record<string, unknown>>(
												`/xrpc/gg.mk.experimental.getSpacesStatus?did=${encodeURIComponent(did)}`,
											)
												.then((data) =>
													setSecret({
														title: "Spaces status",
														value: JSON.stringify(data, null, 2),
													}),
												)
												.catch((err: Error) => showToast(err.message));
										}}
									>
										Inspect status
									</Button>
									<Button
										variant="destructive"
										onClick={() => {
											const did = window.prompt(
												"Tenant DID to reset Spaces for",
											);
											if (!did) return;
											openDialog({
												title: "Reset Spaces",
												description: `Wipe all Spaces DOs, index and blobs for ${did}.`,
												danger: true,
												confirmLabel: "Reset Spaces",
												requireText: "RESET",
												onConfirm: async () => {
													await api(
														`/xrpc/gg.mk.experimental.spacesReset?did=${encodeURIComponent(did)}`,
														{ method: "POST" },
													);
													showToast("Spaces reset");
												},
											});
										}}
									>
										Reset Spaces
									</Button>
								</CardContent>
							</Card>
						</div>
					)}
				</main>
			</div>

			{dialog ? (
				<div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-sm">
					<Card className="w-full max-w-md shadow-2xl">
						<CardHeader>
							<div className="flex items-start justify-between gap-4">
								<div>
									<CardTitle>{dialog.title}</CardTitle>
									<CardDescription className="mt-2">
										{dialog.description}
									</CardDescription>
								</div>
								<Button
									variant="ghost"
									size="icon"
									onClick={() => setDialog(null)}
								>
									<X className="size-4" />
								</Button>
							</div>
						</CardHeader>
						<CardContent className="space-y-4">
							{dialog.requireText ? (
								<div className="space-y-2">
									<Label htmlFor="confirm-text">
										Type <code>{dialog.requireText}</code> to confirm
									</Label>
									<Input
										id="confirm-text"
										value={dialogInput}
										onChange={(event) => setDialogInput(event.target.value)}
										autoFocus
									/>
								</div>
							) : null}
							<div className="flex justify-end gap-2">
								<Button variant="outline" onClick={() => setDialog(null)}>
									Cancel
								</Button>
								<Button
									variant={dialog.danger ? "destructive" : "default"}
									onClick={() => void runDialog()}
									disabled={dialogBusy}
								>
									{dialogBusy ? (
										<RefreshCw className="size-4 animate-spin" />
									) : null}
									{dialog.confirmLabel ?? "Confirm"}
								</Button>
							</div>
						</CardContent>
					</Card>
				</div>
			) : null}

			{secret ? (
				<div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-sm">
					<Card className="w-full max-w-lg shadow-2xl">
						<CardHeader>
							<CardTitle>{secret.title}</CardTitle>
							<CardDescription>
								Copy this now. It will not be shown again after you close this
								dialog.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							<pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-secondary/40 p-3 font-mono text-xs">
								{secret.value}
							</pre>
							<div className="flex justify-end gap-2">
								<Button
									variant="outline"
									onClick={() => {
										void navigator.clipboard?.writeText(secret.value);
										showToast("Copied to clipboard");
									}}
								>
									<Copy className="size-4" />
									Copy
								</Button>
								<Button onClick={() => setSecret(null)}>
									<Check className="size-4" />
									Done
								</Button>
							</div>
						</CardContent>
					</Card>
				</div>
			) : null}

			{toast ? (
				<div className="fixed bottom-5 right-5 z-50 rounded-lg border border-border bg-card px-4 py-3 text-sm shadow-xl">
					{toast}
				</div>
			) : null}
		</div>
	);
}

function OverviewView({
	overview,
	lastUpdated,
}: {
	overview: Overview | null;
	lastUpdated: Date | null;
}) {
	if (!overview) {
		return (
			<Card className="p-12 text-center text-muted-foreground">
				Loading system status…
			</Card>
		);
	}
	const storage = overview.storage;
	const counts = storage?.counts ?? {};
	const r2 = overview.r2;
	const firehose = overview.firehose;
	const email = overview.email;
	const spaces = overview.spaces;
	const bindings = overview.bindings ?? {};
	const accountCount = overview.accounts;
	const enabledCount = overview.enabledAccounts;
	const healthy = overview.status === "ok";

	const stats = [
		{
			label: "Accounts",
			value: accountCount !== undefined ? String(accountCount) : "1",
			hint:
				enabledCount !== undefined
					? `${enabledCount} enabled`
					: "Single-user account",
			icon: Users,
		},
		{
			label: "R2 storage",
			value: r2 ? formatBytes(r2.bytes) : "Not bound",
			hint: r2
				? `${r2.objects.toLocaleString()} objects${r2.truncated ? " (partial scan)" : ""}`
				: "Configure the BLOBS binding",
			icon: Database,
		},
		{
			label: "Durable Object",
			value: storage ? formatBytes(storage.databaseSize ?? 0) : "—",
			hint: storage
				? `${counts.record ?? 0} records · ${counts.blob ?? 0} blobs`
				: "Aggregate unavailable in multi-tenant mode",
			icon: Server,
		},
		{
			label: "Firehose",
			value: firehose?.latestSeq ? `#${firehose.latestSeq}` : "Idle",
			hint: firehose
				? `${firehose.subscribers} live subscriber${firehose.subscribers === 1 ? "" : "s"}`
				: "Global status available in single-user mode",
			icon: Activity,
		},
	];

	return (
		<div className="space-y-6">
			<Card className="overflow-hidden border-border/70">
				<div className="flex flex-wrap items-center justify-between gap-4 bg-gradient-to-r from-secondary/60 via-card to-card p-6">
					<div className="flex items-center gap-4">
						<div
							className={cn(
								"grid size-12 place-items-center rounded-2xl",
								healthy
									? "bg-emerald-500/15 text-emerald-400"
									: "bg-destructive/15 text-destructive",
							)}
						>
							{healthy ? (
								<ShieldCheck className="size-6" />
							) : (
								<AlertTriangle className="size-6" />
							)}
						</div>
						<div>
							<div className="text-lg font-semibold">
								{healthy ? "All systems operational" : "System degraded"}
							</div>
							<div className="mt-0.5 text-sm text-muted-foreground">
								{overview.version} ·{" "}
								{overview.multiTenant ? "Multi-tenant PDS" : "Single-user PDS"}
							</div>
						</div>
					</div>
					<div className="flex flex-wrap items-center gap-2">
						<Badge variant={healthy ? "success" : "destructive"}>
							{healthy ? "Healthy" : "Unhealthy"}
						</Badge>
						<Badge variant={overview.spacesEnabled ? "default" : "secondary"}>
							Spaces {overview.spacesEnabled ? "on" : "off"}
						</Badge>
						<Badge variant={email?.configured ? "success" : "outline"}>
							<Mail className="mr-1 size-3" />
							{email?.configured ? "Resend ready" : "Email off"}
						</Badge>
						{lastUpdated ? (
							<span className="text-xs text-muted-foreground">
								Updated {formatDate(lastUpdated.toISOString())}
							</span>
						) : null}
					</div>
				</div>
			</Card>

			<div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
				{stats.map((stat) => {
					const Icon = stat.icon;
					return (
						<Card key={stat.label}>
							<CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
								<CardDescription>{stat.label}</CardDescription>
								<Icon className="size-4 text-muted-foreground" />
							</CardHeader>
							<CardContent>
								<div className="text-2xl font-semibold tracking-tight">
									{stat.value}
								</div>
								<p className="mt-1 text-xs text-muted-foreground">
									{stat.hint}
								</p>
							</CardContent>
						</Card>
					);
				})}
			</div>

			<div className="grid gap-4 lg:grid-cols-2">
				<Card>
					<CardHeader>
						<CardTitle className="text-base">Storage breakdown</CardTitle>
						<CardDescription>
							Durable Object table row counts and email/Spaces configuration.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4">
						{storage ? (
							<>
								<div className="flex h-2.5 overflow-hidden rounded-full bg-secondary">
									{Object.entries(counts)
										.filter(([, count]) => count > 0)
										.slice(0, 6)
										.map(([table, count], index) => (
											<div
												key={table}
												title={`${table}: ${count}`}
												className={cn(
													"h-full",
													[
														"bg-primary",
														"bg-emerald-500",
														"bg-sky-500",
														"bg-amber-500",
														"bg-violet-500",
														"bg-rose-500",
													][index % 6],
												)}
												style={{
													width: `${Math.max(
														3,
														Math.min(
															100,
															(count /
																Math.max(
																	1,
																	Object.values(counts).reduce(
																		(a, b) => a + b,
																		0,
																	),
																)) *
																100,
														),
													)}%`,
												}}
											/>
										))}
								</div>
								<div className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
									{Object.entries(counts)
										.sort((a, b) => b[1] - a[1])
										.slice(0, 8)
										.map(([table, count]) => (
											<div
												key={table}
												className="flex items-center justify-between gap-3 border-b border-border/40 pb-1.5"
											>
												<span className="capitalize text-muted-foreground">
													{table.replaceAll("_", " ")}
												</span>
												<span className="font-mono text-xs">{count}</span>
											</div>
										))}
								</div>
							</>
						) : (
							<p className="text-sm text-muted-foreground">
								Per-account Durable Object storage stats are only collected in
								single-user mode. Multi-tenant overview shows the directory
								counts above.
							</p>
						)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle className="text-base">
							Services & configuration
						</CardTitle>
						<CardDescription>
							Bindings and enabled capabilities on this deployment.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-5">
						<div>
							<div className="mb-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">
								Bindings
							</div>
							<div className="flex flex-wrap gap-2">
								{Object.entries(bindings).map(([name, available]) => (
									<Badge key={name} variant={available ? "success" : "outline"}>
										{name}
									</Badge>
								))}
							</div>
						</div>
						<Separator />
						<div className="grid gap-3 text-sm sm:grid-cols-2">
							<div>
								<div className="text-muted-foreground">Email provider</div>
								<div className="mt-0.5 font-medium">
									{email?.configured ? "Resend" : "Not configured"}
								</div>
								<div className="truncate text-xs text-muted-foreground">
									{email?.from}
								</div>
							</div>
							<div>
								<div className="text-muted-foreground">Spaces</div>
								<div className="mt-0.5 font-medium">
									{(spaces?.enabled ?? overview.spacesEnabled)
										? "Enabled"
										: "Disabled"}
								</div>
								<div className="text-xs text-muted-foreground">
									Encryption{" "}
									{spaces?.encryptionConfigured
										? "configured"
										: "not configured"}
								</div>
							</div>
							<div>
								<div className="text-muted-foreground">Spaces index</div>
								<div className="mt-0.5 font-mono text-xs">
									{spaces?.stats
										? `${Object.keys(spaces.stats).length} fields`
										: "—"}
								</div>
								{spaces?.stats ? (
									<pre className="mt-1 max-h-24 overflow-auto rounded-md bg-secondary/40 p-2 font-mono text-[10px]">
										{JSON.stringify(spaces.stats, null, 2)}
									</pre>
								) : null}
							</div>
							<div>
								<div className="text-muted-foreground">Spaces configured</div>
								<div className="mt-0.5 font-medium">
									{overview.spacesConfigured ? "Yes" : "No"}
								</div>
							</div>
						</div>
					</CardContent>
				</Card>
			</div>
		</div>
	);
}
