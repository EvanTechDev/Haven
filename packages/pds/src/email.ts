/**
 * Transactional email delivery through Resend, with responsive branded HTML
 * templates and a plain-text fallback. The API key stays in Worker secrets
 * (RESEND_API_KEY or EMAIL_API_KEY); this module never logs it or recipient
 * tokens.
 */

import type { PDSEnv } from "./types.js";

export interface BrandedEmailOptions {
	/** Optional primary call-to-action link (rendered as a button). */
	cta?: { label: string; url: string };
	/** Small label above the heading, e.g. "Password reset". */
	kicker?: string;
}

export function emailProviderConfigured(env: PDSEnv): boolean {
	return Boolean(env.RESEND_API_KEY ?? env.EMAIL_API_KEY);
}

export function generateEmailToken(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary)
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replaceAll("=", "");
}

export async function hashEmailToken(token: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(token),
	);
	return Array.from(new Uint8Array(digest), (b) =>
		b.toString(16).padStart(2, "0"),
	).join("");
}

export function emailFromAddress(env: PDSEnv): string {
	return env.EMAIL_FROM ?? `noreply@${env.PDS_HOSTNAME}`;
}

export function escapeEmailHtml(value: string): string {
	return value
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#039;");
}

function linkifyEscaped(text: string): string {
	const escaped = escapeEmailHtml(text);
	return escaped
		.replace(
			/https?:\/\/[^\s<]+/g,
			(url) =>
				`<a href="${url}" style="color:#2563eb;text-decoration:underline;word-break:break-all;">${url}</a>`,
		)
		.replaceAll("\n", "<br />");
}

/** Responsive dark-mode-friendly transactional email shell. */
export function renderBrandedEmail(
	env: PDSEnv,
	subject: string,
	text: string,
	options: BrandedEmailOptions = {},
): { html: string; text: string } {
	const host = env.PDS_HOSTNAME;
	const appName = "Cirrus";
	const kicker = options.kicker ?? "Account notification";
	const ctaUrl = options.cta?.url;
	const ctaButton = ctaUrl
		? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0 8px;">
<tr><td style="border-radius:10px;background:#111827;">
<a href="${escapeEmailHtml(ctaUrl)}" style="display:inline-block;padding:13px 22px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;font-weight:600;line-height:1.2;color:#ffffff;text-decoration:none;border-radius:10px;">${escapeEmailHtml(options.cta?.label ?? "Open Cirrus")}</a>
</td></tr></table>
<p style="margin:0 0 18px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:1.5;color:#6b7280;word-break:break-all;">Or open this link: <a href="${escapeEmailHtml(ctaUrl)}" style="color:#2563eb;">${escapeEmailHtml(ctaUrl)}</a></p>`
		: "";
	const body = linkifyEscaped(text);
	const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<meta name="supported-color-schemes" content="light dark" />
<title>${escapeEmailHtml(subject)}</title>
</head>
<body style="margin:0;padding:0;background:#f3f4f6;color:#111827;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">${escapeEmailHtml(subject)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6;padding:32px 16px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;">
<tr><td style="padding:0 8px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
<td style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:20px;font-weight:700;letter-spacing:-0.02em;color:#111827;">☁️ ${appName}</td>
<td align="right" style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;color:#6b7280;">${escapeEmailHtml(host)}</td>
</tr></table>
</td></tr>
<tr><td style="background:#ffffff;border:1px solid #e5e7eb;border-radius:16px;padding:32px;box-shadow:0 1px 2px rgba(0,0,0,0.04);">
<p style="margin:0 0 10px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;color:#6b7280;">${escapeEmailHtml(kicker)}</p>
<h1 style="margin:0 0 16px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:24px;line-height:1.25;font-weight:700;letter-spacing:-0.02em;color:#111827;">${escapeEmailHtml(subject)}</h1>
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.65;color:#374151;">${body}</div>
${ctaButton}
<p style="margin:24px 0 0;padding-top:20px;border-top:1px solid #e5e7eb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#6b7280;">If you did not request this email, you can safely ignore it. For your security, never share this email or any sign-in token with anyone.</p>
</td></tr>
<tr><td align="center" style="padding:18px 8px 0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:11px;line-height:1.6;color:#9ca3af;">
Sent by ${appName} on ${escapeEmailHtml(host)} · Personal data server
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`;
	return { html, text };
}

export async function sendBrandedEmail(
	env: PDSEnv,
	to: string,
	subject: string,
	text: string,
	options: BrandedEmailOptions = {},
): Promise<boolean> {
	const apiKey = env.RESEND_API_KEY ?? env.EMAIL_API_KEY;
	const from = emailFromAddress(env);
	if (!apiKey) {
		console.warn(
			`[email] provider not configured; skipped "${subject}" to ${to.replace(/^(.).*(@.*)$/, "$1***$2")}`,
		);
		return false;
	}
	const rendered = renderBrandedEmail(env, subject, text, options);
	try {
		const res = await fetch("https://api.resend.com/emails", {
			method: "POST",
			headers: {
				Authorization: `Bearer ${apiKey}`,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({
				from,
				to: [to],
				subject,
				text: rendered.text,
				html: rendered.html,
			}),
			signal: AbortSignal.timeout(15_000),
		});
		if (!res.ok) {
			console.error(`[email] provider returned ${res.status} for "${subject}"`);
			return false;
		}
		return true;
	} catch (err) {
		console.error(
			`[email] delivery failed for "${subject}":`,
			err instanceof Error ? err.message : "unknown error",
		);
		return false;
	}
}
