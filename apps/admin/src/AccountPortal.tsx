import { useEffect, useRef, useState } from "react";
import {
	KeyRound,
	Mail,
	LockKeyhole,
	LogOut,
	ShieldCheck,
	Trash2,
	Copy,
	QrCode,
	RefreshCw,
	Plus,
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
import { formatDate } from "./lib/utils";

const SESSION_KEY = "cirrus_account_session";

interface StoredSession {
	accessJwt: string;
	refreshJwt: string;
	handle: string;
	did?: string;
}

interface AppPassword {
	name: string;
	createdAt: string;
	scope?: string | null;
}

interface Passkey {
	id: string;
	name?: string;
	createdAt?: string;
}

async function xrpc<T>(
	path: string,
	options: { method?: string; body?: unknown; token?: string } = {},
): Promise<T> {
	const method =
		options.method ?? (options.body === undefined ? "GET" : "POST");
	const headers: Record<string, string> = {};
	if (options.token) headers.Authorization = `Bearer ${options.token}`;
	if (options.body !== undefined) headers["Content-Type"] = "application/json";
	const res = await fetch(path, {
		method,
		headers,
		body: options.body === undefined ? undefined : JSON.stringify(options.body),
	});
	const text = await res.text();
	let data: unknown = {};
	try {
		data = text ? JSON.parse(text) : {};
	} catch {
		data = { message: text };
	}
	if (!res.ok) {
		const err = data as { error?: string; message?: string };
		throw new Error(
			err.message || err.error || `Request failed (${res.status})`,
		);
	}
	return data as T;
}

function loadSession(): StoredSession | null {
	try {
		const raw = sessionStorage.getItem(SESSION_KEY);
		return raw ? (JSON.parse(raw) as StoredSession) : null;
	} catch {
		return null;
	}
}

function saveSession(session: StoredSession | null) {
	if (session) sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
	else sessionStorage.removeItem(SESSION_KEY);
}

function Toast({
	message,
	tone = "default",
}: {
	message: string;
	tone?: "default" | "error";
}) {
	return (
		<div
			className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border px-4 py-3 text-sm shadow-2xl ${
				tone === "error"
					? "border-red-500/30 bg-red-950/90 text-red-100"
					: "border-zinc-700 bg-zinc-900/95 text-zinc-100"
			}`}
		>
			{message}
		</div>
	);
}

export default function AccountPortal() {
	const [session, setSession] = useState<StoredSession | null>(() =>
		loadSession(),
	);
	const [identifier, setIdentifier] = useState("");
	const [password, setPassword] = useState("");
	const [authFactor, setAuthFactor] = useState("");
	const [needsFactor, setNeedsFactor] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [toast, setToast] = useState<{
		message: string;
		tone?: "error";
	} | null>(null);

	const [appPasswords, setAppPasswords] = useState<AppPassword[]>([]);
	const [passkeys, setPasskeys] = useState<Passkey[]>([]);
	const [totpStatus, setTotpStatus] = useState<{
		enabled: boolean;
		backupCodesRemaining: number;
	} | null>(null);
	const [email, setEmail] = useState("");
	const [emailToken, setEmailToken] = useState("");
	const [emailTokenRequired, setEmailTokenRequired] = useState(false);

	const [newAppName, setNewAppName] = useState("");
	const [issuedPassword, setIssuedPassword] = useState("");
	const [totpSetup, setTotpSetup] = useState<{
		secret: string;
		otpauthUri: string;
	} | null>(null);
	const [totpCode, setTotpCode] = useState("");
	const [backupCodes, setBackupCodes] = useState<string[]>([]);
	const [disableCode, setDisableCode] = useState("");
	const [disablePassword, setDisablePassword] = useState("");
	const [confirmPassword, setConfirmPassword] = useState("");
	const [currentPassword, setCurrentPassword] = useState("");

	const notify = (message: string, tone?: "error") => {
		setToast({ message, tone });
		setTimeout(() => setToast(null), 4000);
	};

	const token = session?.accessJwt;
	const refreshInFlight = useRef<Promise<string | null> | null>(null);

	const refreshAccessToken = (): Promise<string | null> => {
		if (refreshInFlight.current) return refreshInFlight.current;
		const current = session;
		if (!current?.refreshJwt) return Promise.resolve(null);
		const promise = xrpc<{ accessJwt: string; refreshJwt: string }>(
			"/xrpc/com.atproto.server.refreshSession",
			{ token: current.refreshJwt, body: {} },
		)
			.then((result) => {
				const next: StoredSession = {
					...current,
					accessJwt: result.accessJwt,
					refreshJwt: result.refreshJwt ?? current.refreshJwt,
				};
				saveSession(next);
				setSession(next);
				return next.accessJwt;
			})
			.catch(() => null)
			.finally(() => {
				refreshInFlight.current = null;
			});
		refreshInFlight.current = promise;
		return promise;
	};

	const logout = () => {
		const active = session;
		saveSession(null);
		setSession(null);
		setIssuedPassword("");
		setBackupCodes([]);
		setTotpSetup(null);
		fetch("/account/session/logout", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ did: active?.did }),
		}).catch(() => {});
		if (active?.accessJwt) {
			fetch("/xrpc/com.atproto.server.deleteSession", {
				method: "POST",
				headers: { Authorization: `Bearer ${active.accessJwt}` },
			}).catch(() => {});
		}
	};

	const handleApiError = (err: unknown) => {
		const msg = err instanceof Error ? err.message : "Something went wrong";
		if (
			msg.toLowerCase().includes("expiredtoken") ||
			msg.toLowerCase().includes("invalid token")
		) {
			void refreshAccessToken().then((nextToken) => {
				if (!nextToken) logout();
			});
		}
		notify(msg, "error");
	};

	const refreshData = async (activeToken = token, allowRefresh = true) => {
		if (!activeToken) return;
		const [pw, pk, totp, me] = await Promise.allSettled([
			xrpc<{ passwords: AppPassword[] }>(
				"/xrpc/com.atproto.server.listAppPasswords",
				{ token: activeToken },
			),
			xrpc<{ passkeys: Passkey[] }>("/passkey/list", { token: activeToken }),
			xrpc<{ enabled: boolean; backupCodesRemaining: number }>(
				"/xrpc/com.atproto.server.getTotpStatus",
				{ token: activeToken },
			),
			xrpc<{ did: string; handle: string; email?: string }>(
				"/xrpc/com.atproto.server.getSession",
				{ token: activeToken },
			),
		]);
		if (pw.status === "fulfilled") setAppPasswords(pw.value.passwords ?? []);
		if (pk.status === "fulfilled") setPasskeys(pk.value.passkeys ?? []);
		if (totp.status === "fulfilled") setTotpStatus(totp.value);
		if (me.status === "fulfilled") {
			setEmail(me.value.email ?? "");
			setSession((current) => {
				if (!current) return current;
				const next = { ...current, did: me.value.did, handle: me.value.handle };
				saveSession(next);
				return next;
			});
		}
		const authExpired = [pw, pk, totp, me].some(
			(r) =>
				r.status === "rejected" &&
				r.reason instanceof Error &&
				/(expiredtoken|expired token|invalid token|invalid_token|401)/i.test(
					r.reason.message,
				),
		);
		if (authExpired && allowRefresh) {
			const nextToken = await refreshAccessToken();
			if (nextToken) {
				await refreshData(nextToken, false);
				return;
			}
			logout();
		}
		if (
			[pw, pk, totp].some(
				(r) =>
					r.status === "rejected" &&
					!(
						r.reason instanceof Error &&
						r.reason.message.includes("Insufficient")
					),
			)
		) {
			// Non-fatal: some security methods may be unavailable for scoped sessions.
		}
	};

	// 7-day remembered browser sign-in: mint portal tokens from the
	// haven_session cookie when there is no tab session yet.
	useEffect(() => {
		if (session?.accessJwt) return;
		let cancelled = false;
		xrpc<StoredSession>("/account/session/token", { body: {} })
			.then((result) => {
				if (cancelled) return;
				saveSession(result);
				setSession(result);
			})
			.catch(() => {});
		return () => {
			cancelled = true;
		};
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, []);

	useEffect(() => {
		if (!session?.accessJwt) return;
		refreshData(session.accessJwt).catch(handleApiError);
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [session?.accessJwt]);

	const handleLogin = async (e: React.FormEvent) => {
		e.preventDefault();
		setError("");
		setBusy(true);
		try {
			const result = await xrpc<{
				accessJwt: string;
				refreshJwt: string;
				handle: string;
				did: string;
			}>("/xrpc/com.atproto.server.createSession", {
				body: {
					identifier,
					password,
					...(authFactor.trim() ? { authFactorToken: authFactor.trim() } : {}),
				},
			});
			const next: StoredSession = {
				accessJwt: result.accessJwt,
				refreshJwt: result.refreshJwt,
				handle: result.handle,
				did: result.did,
			};
			saveSession(next);
			setSession(next);
			setPassword("");
			setAuthFactor("");
			setNeedsFactor(false);
			notify(`Signed in as @${result.handle}`);
		} catch (err) {
			const msg = err instanceof Error ? err.message : "Sign-in failed";
			if (
				msg.toLowerCase().includes("two-factor") ||
				msg.toLowerCase().includes("auth factor") ||
				msg.toLowerCase().includes("totp")
			) {
				setNeedsFactor(true);
			}
			setError(msg);
		} finally {
			setBusy(false);
		}
	};

	const createAppPassword = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!token || !newAppName.trim()) return;
		try {
			const result = await xrpc<{ password: string }>(
				"/xrpc/com.atproto.server.createAppPassword",
				{ token, body: { name: newAppName.trim() } },
			);
			setIssuedPassword(result.password);
			setNewAppName("");
			await refreshData();
			notify("App password created");
		} catch (err) {
			handleApiError(err);
		}
	};

	const revokeAppPassword = async (name: string) => {
		if (!token) return;
		try {
			await xrpc("/xrpc/com.atproto.server.revokeAppPassword", {
				token,
				body: { name },
			});
			await refreshData();
			notify(`Revoked "${name}"`);
		} catch (err) {
			handleApiError(err);
		}
	};

	const beginTotp = async () => {
		if (!token) return;
		try {
			const result = await xrpc<{ secret: string; otpauthUri: string }>(
				"/xrpc/com.atproto.server.setupTotp",
				{ token, body: {} },
			);
			setTotpSetup(result);
			notify("Scan the setup code, then enter a 6-digit code");
		} catch (err) {
			handleApiError(err);
		}
	};

	const enableTotp = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!token) return;
		try {
			const result = await xrpc<{ backupCodes: string[] }>(
				"/xrpc/com.atproto.server.enableTotp",
				{ token, body: { code: totpCode.trim() } },
			);
			setBackupCodes(result.backupCodes ?? []);
			setTotpSetup(null);
			setTotpCode("");
			await refreshData();
			notify("Two-factor authentication enabled");
		} catch (err) {
			handleApiError(err);
		}
	};

	const disableTotp = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!token) return;
		try {
			await xrpc("/xrpc/com.atproto.server.disableTotp", {
				token,
				body: { password: disablePassword, code: disableCode.trim() },
			});
			setDisablePassword("");
			setDisableCode("");
			await refreshData();
			notify("Two-factor authentication disabled");
		} catch (err) {
			handleApiError(err);
		}
	};

	const addPasskey = async () => {
		if (!token) return;
		try {
			const result = await xrpc<{ token?: string }>("/passkey/init", {
				token,
				body: { name: `Passkey ${new Date().toLocaleDateString()}` },
			});
			if (result.token) {
				const url = `/passkey/register?token=${encodeURIComponent(result.token)}`;
				window.open(url, "_blank", "noopener");
				notify("Continue passkey registration in the new tab");
			} else {
				notify("Passkey setup started");
			}
		} catch (err) {
			handleApiError(err);
		}
	};

	const deletePasskey = async (id: string) => {
		if (!token) return;
		try {
			await xrpc("/passkey/delete", { token, body: { id } });
			await refreshData();
			notify("Passkey removed");
		} catch (err) {
			handleApiError(err);
		}
	};

	const requestEmail = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!token) return;
		try {
			const result = await xrpc<{ tokenRequired?: boolean }>(
				"/xrpc/com.atproto.server.requestEmailUpdate",
				{ token, body: email.trim() ? { email: email.trim() } : {} },
			);
			setEmailTokenRequired(Boolean(result.tokenRequired));
			notify(
				result.tokenRequired
					? "Verification email sent. Enter the token to complete the change."
					: "Email updated",
			);
			if (!result.tokenRequired) await refreshData();
		} catch (err) {
			handleApiError(err);
		}
	};

	const confirmEmailChange = async () => {
		if (!token || !emailToken.trim()) return;
		try {
			await xrpc("/xrpc/com.atproto.server.updateEmail", {
				token,
				body: { email: email.trim(), token: emailToken.trim() },
			});
			setEmailToken("");
			setEmailTokenRequired(false);
			await refreshData();
			notify("Email updated");
		} catch (err) {
			handleApiError(err);
		}
	};

	const resendConfirmation = async () => {
		if (!token) return;
		try {
			await xrpc("/xrpc/com.atproto.server.requestEmailConfirmation", {
				token,
				body: {},
			});
			notify("Confirmation email sent");
		} catch (err) {
			handleApiError(err);
		}
	};

	if (!session) {
		return (
			<div className="min-h-screen px-5 py-10">
				<div className="mx-auto flex max-w-md flex-col items-center">
					<div className="mb-8 flex items-center gap-3">
						<div className="grid h-11 w-11 place-items-center rounded-2xl bg-primary text-primary-foreground shadow-lg">
							☁️
						</div>
						<div>
							<div className="text-lg font-semibold tracking-tight">Haven</div>
							<div className="text-xs text-muted-foreground">
								Account settings · Powered by Cirrus
							</div>
						</div>
					</div>
					<Card className="w-full">
						<CardHeader>
							<CardTitle>Sign in to your account</CardTitle>
							<CardDescription>
								Manage app passwords, passkeys, email and two-factor
								authentication.
							</CardDescription>
						</CardHeader>
						<CardContent>
							<form onSubmit={handleLogin} className="space-y-4">
								<div className="space-y-2">
									<Label htmlFor="identifier">Handle or DID</Label>
									<Input
										id="identifier"
										value={identifier}
										onChange={(e) => setIdentifier(e.target.value)}
										placeholder="alice.example.com"
										autoComplete="username"
										required
									/>
								</div>
								<div className="space-y-2">
									<Label htmlFor="password">Password</Label>
									<Input
										id="password"
										type="password"
										value={password}
										onChange={(e) => setPassword(e.target.value)}
										autoComplete="current-password"
										required
									/>
								</div>
								{needsFactor && (
									<div className="space-y-2">
										<Label htmlFor="factor">
											Two-factor code or backup code
										</Label>
										<Input
											id="factor"
											value={authFactor}
											onChange={(e) => setAuthFactor(e.target.value)}
											inputMode="numeric"
											placeholder="123456 or backup code"
											autoComplete="one-time-code"
										/>
									</div>
								)}
								{error && (
									<div className="rounded-lg border border-red-500/30 bg-red-950/30 px-3 py-2 text-sm text-red-200">
										{error}
									</div>
								)}
								<Button type="submit" className="w-full" disabled={busy}>
									{busy ? "Signing in…" : "Sign in"}
								</Button>
							</form>
						</CardContent>
					</Card>
					<p className="mt-6 text-xs text-muted-foreground">
						Your password is only sent to this PDS. Session tokens stay in this
						browser tab.
					</p>
				</div>
			</div>
		);
	}

	return (
		<div className="min-h-screen">
			<header className="sticky top-0 z-30 border-b border-border/80 bg-background/80 backdrop-blur-xl">
				<div className="mx-auto flex h-16 max-w-5xl items-center justify-between px-5">
					<div className="flex items-center gap-3">
						<div className="grid h-9 w-9 place-items-center rounded-xl bg-primary text-primary-foreground">
							☁️
						</div>
						<div>
							<div className="font-semibold tracking-tight">
								Account settings
							</div>
							<div className="text-xs text-muted-foreground">
								@{session.handle}
							</div>
						</div>
					</div>
					<Button variant="outline" size="sm" onClick={logout}>
						<LogOut className="h-4 w-4" /> Sign out
					</Button>
				</div>
			</header>

			<main className="mx-auto max-w-5xl space-y-6 px-5 py-8">
				<div className="flex flex-wrap items-end justify-between gap-4">
					<div>
						<h1 className="text-2xl font-semibold tracking-tight">
							Security & account
						</h1>
						<p className="mt-1 text-sm text-muted-foreground">
							Control how you sign in and where your recovery email is sent.
						</p>
					</div>
					<Button variant="outline" size="sm" onClick={() => refreshData()}>
						<RefreshCw className="h-4 w-4" /> Refresh
					</Button>
				</div>

				<Card>
					<CardHeader>
						<CardTitle className="flex items-center gap-2">
							<ShieldCheck className="h-5 w-5 text-emerald-400" /> Identity
						</CardTitle>
					</CardHeader>
					<CardContent className="grid gap-4 md:grid-cols-2">
						<div className="rounded-xl border border-border/70 bg-muted/25 p-4">
							<div className="text-xs uppercase tracking-wider text-muted-foreground">
								Handle
							</div>
							<div className="mt-1 font-medium">@{session.handle}</div>
						</div>
						<div className="rounded-xl border border-border/70 bg-muted/25 p-4">
							<div className="text-xs uppercase tracking-wider text-muted-foreground">
								DID
							</div>
							<div className="mt-1 truncate font-mono text-xs">
								{session.did ?? "—"}
							</div>
						</div>
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle className="flex items-center gap-2">
							<KeyRound className="h-5 w-5" /> App passwords
						</CardTitle>
						<CardDescription>
							Use app passwords for clients that still need password login. They
							cannot manage account credentials.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4">
						<form
							onSubmit={createAppPassword}
							className="flex flex-col gap-2 sm:flex-row"
						>
							<Input
								value={newAppName}
								onChange={(e) => setNewAppName(e.target.value)}
								placeholder="e.g. Old phone"
								aria-label="App password name"
							/>
							<Button type="submit" disabled={!newAppName.trim()}>
								<Plus className="h-4 w-4" /> Create
							</Button>
						</form>
						{issuedPassword && (
							<div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
								<div className="text-sm font-medium">
									Copy this password now
								</div>
								<div className="mt-2 flex items-center gap-2">
									<code className="flex-1 rounded-lg bg-black/30 px-3 py-2 font-mono text-sm">
										{issuedPassword}
									</code>
									<Button
										size="icon"
										variant="outline"
										onClick={() =>
											navigator.clipboard?.writeText(issuedPassword)
										}
									>
										<Copy className="h-4 w-4" />
									</Button>
								</div>
								<p className="mt-2 text-xs text-muted-foreground">
									It will not be shown again.
								</p>
							</div>
						)}
						<div className="divide-y divide-border/70 rounded-xl border border-border/70">
							{appPasswords.length === 0 && (
								<div className="p-4 text-sm text-muted-foreground">
									No app passwords yet.
								</div>
							)}
							{appPasswords.map((p) => (
								<div
									key={p.name}
									className="flex items-center justify-between gap-3 p-3"
								>
									<div>
										<div className="text-sm font-medium">{p.name}</div>
										<div className="text-xs text-muted-foreground">
											Created {formatDate(p.createdAt)}
										</div>
									</div>
									<Button
										variant="ghost"
										size="icon"
										onClick={() => revokeAppPassword(p.name)}
										aria-label={`Revoke ${p.name}`}
									>
										<Trash2 className="h-4 w-4 text-red-400" />
									</Button>
								</div>
							))}
						</div>
					</CardContent>
				</Card>

				<div className="grid gap-6 lg:grid-cols-2">
					<Card>
						<CardHeader>
							<CardTitle className="flex items-center gap-2">
								<LockKeyhole className="h-5 w-5" /> Two-factor authentication
							</CardTitle>
							<CardDescription>
								Protect password sign-ins with a TOTP authenticator app.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							<div className="flex items-center gap-2">
								<Badge variant={totpStatus?.enabled ? "success" : "secondary"}>
									{totpStatus?.enabled ? "Enabled" : "Not enabled"}
								</Badge>
								{totpStatus?.enabled && (
									<span className="text-xs text-muted-foreground">
										{totpStatus.backupCodesRemaining} backup codes left
									</span>
								)}
							</div>
							{!totpStatus?.enabled && !totpSetup && (
								<Button onClick={beginTotp}>
									<QrCode className="h-4 w-4" /> Set up authenticator
								</Button>
							)}
							{totpSetup && (
								<form onSubmit={enableTotp} className="space-y-4">
									<div className="flex flex-col gap-4 sm:flex-row sm:items-center">
										<div className="min-w-0 flex-1 space-y-2">
											<div className="text-xs text-muted-foreground">
												Enter this secret in your authenticator app:
											</div>
											<code className="block truncate rounded-lg bg-muted px-3 py-2 font-mono text-xs">
												{totpSetup.secret}
											</code>
											<div className="text-xs text-muted-foreground">
												Or paste this URI:
											</div>
											<code className="block break-all rounded-lg bg-muted px-3 py-2 font-mono text-xs">
												{totpSetup.otpauthUri}
											</code>
											<Input
												value={totpCode}
												onChange={(e) => setTotpCode(e.target.value)}
												placeholder="6-digit code"
												inputMode="numeric"
												required
											/>
										</div>
									</div>
									<Button type="submit">Enable two-factor</Button>
								</form>
							)}
							{backupCodes.length > 0 && (
								<div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
									<div className="text-sm font-medium">
										Save your backup codes
									</div>
									<div className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs">
										{backupCodes.map((code) => (
											<span key={code}>{code}</span>
										))}
									</div>
									<Button
										className="mt-3"
										size="sm"
										variant="outline"
										onClick={() =>
											navigator.clipboard?.writeText(backupCodes.join("\n"))
										}
									>
										<Copy className="h-4 w-4" /> Copy codes
									</Button>
								</div>
							)}
							{totpStatus?.enabled && (
								<form onSubmit={disableTotp} className="space-y-3">
									<Separator />
									<div className="text-sm font-medium">Disable two-factor</div>
									<Input
										type="password"
										value={disablePassword}
										onChange={(e) => setDisablePassword(e.target.value)}
										placeholder="Current password"
										autoComplete="current-password"
										required
									/>
									<Input
										value={disableCode}
										onChange={(e) => setDisableCode(e.target.value)}
										placeholder="TOTP or backup code"
										required
									/>
									<Button type="submit" variant="destructive">
										Disable two-factor
									</Button>
								</form>
							)}
						</CardContent>
					</Card>

					<Card>
						<CardHeader>
							<CardTitle className="flex items-center gap-2">
								<KeyRound className="h-5 w-5" /> Passkeys
							</CardTitle>
							<CardDescription>
								Sign in without a password using a passkey on this device.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							<Button onClick={addPasskey}>
								<Plus className="h-4 w-4" /> Add passkey
							</Button>
							<div className="divide-y divide-border/70 rounded-xl border border-border/70">
								{passkeys.length === 0 && (
									<div className="p-4 text-sm text-muted-foreground">
										No passkeys registered.
									</div>
								)}
								{passkeys.map((pk) => (
									<div
										key={pk.id}
										className="flex items-center justify-between p-3"
									>
										<div>
											<div className="text-sm font-medium">
												{pk.name || "Passkey"}
											</div>
											<div className="text-xs text-muted-foreground">
												{pk.createdAt ? formatDate(pk.createdAt) : ""}
											</div>
										</div>
										<Button
											variant="ghost"
											size="icon"
											onClick={() => deletePasskey(pk.id)}
											aria-label="Remove passkey"
										>
											<Trash2 className="h-4 w-4 text-red-400" />
										</Button>
									</div>
								))}
							</div>
						</CardContent>
					</Card>
				</div>

				<Card>
					<CardHeader>
						<CardTitle className="flex items-center gap-2">
							<Mail className="h-5 w-5" /> Email address
						</CardTitle>
						<CardDescription>
							When email delivery is configured, changing your address requires
							a confirmation token.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4">
						<form
							onSubmit={requestEmail}
							className="flex flex-col gap-2 sm:flex-row"
						>
							<Input
								type="email"
								value={email}
								onChange={(e) => setEmail(e.target.value)}
								placeholder="you@example.com"
								aria-label="Email address"
							/>
							<Button type="submit" variant="outline">
								{emailTokenRequired ? "Resend verification" : "Update email"}
							</Button>
						</form>
						{emailTokenRequired && (
							<div className="flex flex-col gap-2 rounded-xl border border-border/70 p-4 sm:flex-row sm:items-end">
								<div className="flex-1 space-y-2">
									<Label htmlFor="email-token">Verification token</Label>
									<Input
										id="email-token"
										value={emailToken}
										onChange={(e) => setEmailToken(e.target.value)}
										placeholder="Paste token from email"
									/>
								</div>
								<Button
									onClick={confirmEmailChange}
									disabled={!emailToken.trim()}
								>
									Confirm change
								</Button>
							</div>
						)}
						<Button variant="ghost" size="sm" onClick={resendConfirmation}>
							Send confirmation email
						</Button>
					</CardContent>
				</Card>
			</main>
			{toast && <Toast message={toast.message} tone={toast.tone} />}
		</div>
	);
}
