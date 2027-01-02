import dashboardHtml from "./dashboard.html";

export function renderDashboard(config: {
	hostname: string;
	handle: string;
	did: string;
	version: string;
	spacesEnabled?: boolean;
}): string {
	const serialized = JSON.stringify(config)
		.replace(/</g, "\\u003c")
		.replace(/\u2028/g, "\\u2028")
		.replace(/\u2029/g, "\\u2029");
	const configScript = `<script>window.__CIRRUS_CONFIG=${serialized};</script>`;
	return dashboardHtml.replace("</head>", configScript + "\n</head>");
}
