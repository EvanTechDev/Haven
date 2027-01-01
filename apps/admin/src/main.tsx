import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import AdminApp from "./AdminApp";
import AccountPortal from "./AccountPortal";

const root = document.getElementById("root");
if (root) {
	const path = window.location.pathname;
	createRoot(root).render(
		<StrictMode>
			{path === "/account" || path.startsWith("/account/") ? (
				<AccountPortal />
			) : (
				<AdminApp />
			)}
		</StrictMode>,
	);
}
