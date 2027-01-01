import type { CSSProperties, ReactNode } from "react";
import {
	Body,
	Button,
	Container,
	Head,
	Heading,
	Hr,
	Html,
	Link,
	Preview,
	Section,
	Text,
} from "@react-email/components";
import { render } from "@react-email/render";
import type { PDSEnv } from "./types.js";

export interface BrandedEmailOptions {
	cta?: { label: string; url: string };
	kicker?: string;
}

export function emailProviderConfigured(
	env: Pick<PDSEnv, "RESEND_API_KEY" | "EMAIL_API_KEY">,
): boolean {
	return Boolean(env.RESEND_API_KEY || env.EMAIL_API_KEY);
}

export function emailFromAddress(
	env: Pick<PDSEnv, "EMAIL_FROM" | "PDS_HOSTNAME">,
): string {
	return env.EMAIL_FROM ?? `noreply@${env.PDS_HOSTNAME}`;
}

export function escapeEmailHtml(value: unknown): string {
	return String(value)
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#39;");
}

export function generateEmailToken(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	return btoa(String.fromCharCode(...bytes))
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replaceAll("=", "");
}

export async function hashEmailToken(token: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(token),
	);
	return Array.from(new Uint8Array(digest), (byte) =>
		byte.toString(16).padStart(2, "0"),
	).join("");
}

const fontStack =
	'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';

const styles = {
	body: {
		margin: 0,
		padding: 0,
		backgroundColor: "#f4f4f5",
		color: "#18181b",
		fontFamily: fontStack,
	} satisfies CSSProperties,
	preview: {
		display: "none",
		fontSize: "1px",
		lineHeight: "1px",
		maxHeight: "0",
		maxWidth: "0",
		opacity: 0,
		overflow: "hidden",
	} satisfies CSSProperties,
	wrapper: {
		width: "100%",
		backgroundColor: "#f4f4f5",
		padding: "32px 16px",
	} satisfies CSSProperties,
	container: {
		width: "100%",
		maxWidth: "560px",
		margin: "0 auto",
	} satisfies CSSProperties,
	card: {
		backgroundColor: "#ffffff",
		border: "1px solid #e4e4e7",
		borderRadius: "16px",
		overflow: "hidden",
		boxShadow: "0 18px 45px -28px rgba(9, 9, 11, 0.35)",
	} satisfies CSSProperties,
	header: {
		backgroundColor: "#09090b",
		padding: "24px 32px",
	} satisfies CSSProperties,
	brandRow: {
		display: "inline-block",
	} satisfies CSSProperties,
	brandMark: {
		display: "inline-block",
		width: "32px",
		height: "32px",
		lineHeight: "32px",
		textAlign: "center",
		borderRadius: "10px",
		backgroundColor: "#fafafa",
		color: "#09090b",
		fontSize: "17px",
		fontWeight: 700,
		verticalAlign: "middle",
	} satisfies CSSProperties,
	brandName: {
		display: "inline-block",
		marginLeft: "10px",
		color: "#fafafa",
		fontSize: "17px",
		fontWeight: 700,
		letterSpacing: "-0.02em",
		verticalAlign: "middle",
	} satisfies CSSProperties,
	content: {
		padding: "32px",
	} satisfies CSSProperties,
	kicker: {
		margin: "0 0 8px",
		fontSize: "12px",
		fontWeight: 600,
		letterSpacing: "0.08em",
		textTransform: "uppercase",
		color: "#71717a",
	} satisfies CSSProperties,
	heading: {
		margin: "0 0 16px",
		fontSize: "24px",
		lineHeight: "1.25",
		fontWeight: 700,
		letterSpacing: "-0.025em",
		color: "#09090b",
	} satisfies CSSProperties,
	paragraph: {
		margin: "0 0 14px",
		fontSize: "15px",
		lineHeight: "1.65",
		color: "#3f3f46",
	} satisfies CSSProperties,
	link: {
		color: "#09090b",
		fontWeight: 600,
		textDecoration: "underline",
	} satisfies CSSProperties,
	ctaSection: {
		margin: "24px 0 8px",
	} satisfies CSSProperties,
	button: {
		display: "inline-block",
		backgroundColor: "#18181b",
		color: "#fafafa",
		fontSize: "15px",
		fontWeight: 600,
		lineHeight: "1",
		padding: "14px 22px",
		borderRadius: "10px",
		textDecoration: "none",
	} satisfies CSSProperties,
	fallback: {
		margin: "16px 0 0",
		fontSize: "12px",
		lineHeight: "1.6",
		color: "#71717a",
		wordBreak: "break-all",
	} satisfies CSSProperties,
	divider: {
		borderColor: "#e4e4e7",
		margin: "24px 0 16px",
	} satisfies CSSProperties,
	footer: {
		padding: "0 32px 26px",
	} satisfies CSSProperties,
	footerText: {
		margin: "0",
		fontSize: "12px",
		lineHeight: "1.6",
		color: "#71717a",
	} satisfies CSSProperties,
};

function renderInlineLine(line: string, keyPrefix: string): ReactNode[] {
	const parts = line.split(/(https?:\/\/[^\s]+)/g);
	return parts.map((part, index) => {
		if (/^https?:\/\//.test(part)) {
			return (
				<Link key={`${keyPrefix}-${index}`} href={part} style={styles.link}>
					{part}
				</Link>
			);
		}
		return part;
	});
}

function EmailDocument({
	env,
	subject,
	text,
	options,
}: {
	env: PDSEnv;
	subject: string;
	text: string;
	options?: BrandedEmailOptions;
}) {
	const hostname = env.PDS_HOSTNAME;
	const lines = text.replaceAll("\r\n", "\n").split("\n");
	const paragraphs: ReactNode[] = [];
	lines.forEach((line, index) => {
		if (line.trim() === "") {
			paragraphs.push(
				<Text
					key={`spacer-${index}`}
					style={{ ...styles.paragraph, margin: 0 }}
				>
					&nbsp;
				</Text>,
			);
			return;
		}
		paragraphs.push(
			<Text key={`line-${index}`} style={styles.paragraph}>
				{renderInlineLine(line, `line-${index}`)}
			</Text>,
		);
	});
	const cta = options?.cta;
	return (
		<Html lang="en">
			<Head>
				<meta name="color-scheme" content="light" />
				<meta name="supported-color-schemes" content="light" />
			</Head>
			<Preview>{text.slice(0, 140)}</Preview>
			<Body style={styles.body}>
				<Section style={styles.wrapper}>
					<Container style={styles.container}>
						<Section style={styles.card}>
							<Section style={styles.header}>
								<Section style={styles.brandRow}>
									<Text style={styles.brandMark}>☁</Text>
									<Text style={styles.brandName}>Cirrus</Text>
								</Section>
							</Section>
							<Section style={styles.content}>
								{options?.kicker ? (
									<Text style={styles.kicker}>{options.kicker}</Text>
								) : null}
								<Heading style={styles.heading}>{subject}</Heading>
								{paragraphs}
								{cta ? (
									<Section style={styles.ctaSection}>
										<Button href={cta.url} style={styles.button}>
											{cta.label}
										</Button>
										<Text style={styles.fallback}>
											If the button does not work, open this link:
											<br />
											<Link href={cta.url} style={styles.link}>
												{cta.url}
											</Link>
										</Text>
									</Section>
								) : null}
							</Section>
							<Hr style={styles.divider} />
							<Section style={styles.footer}>
								<Text style={styles.footerText}>
									You received this email because of an action on your Cirrus
									account at {hostname}. If you did not request it, you can
									ignore this message.
								</Text>
							</Section>
						</Section>
					</Container>
				</Section>
			</Body>
		</Html>
	);
}

export async function renderBrandedEmail(
	env: PDSEnv,
	subject: string,
	text: string,
	options?: BrandedEmailOptions,
): Promise<{ html: string; text: string }> {
	const html = await render(
		<EmailDocument env={env} subject={subject} text={text} options={options} />,
	);
	return { html, text };
}

export async function sendBrandedEmail(
	env: PDSEnv,
	to: string,
	subject: string,
	text: string,
	options?: BrandedEmailOptions,
): Promise<boolean> {
	const apiKey = env.RESEND_API_KEY ?? env.EMAIL_API_KEY;
	const from = emailFromAddress(env);
	if (!apiKey) {
		console.warn(
			`[email] provider not configured; skipped "${subject}" to ${to.replace(/^(.).*(@.*)$/, "$1***$2")}`,
		);
		return false;
	}
	try {
		const { html } = await renderBrandedEmail(env, subject, text, options);
		const res = await fetch("https://api.resend.com/emails", {
			method: "POST",
			headers: {
				Authorization: `Bearer ${apiKey}`,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({ from, to: [to], subject, text, html }),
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
