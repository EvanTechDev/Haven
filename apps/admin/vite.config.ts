import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
	base: "/admin/",
	plugins: [react(), tailwindcss()],
	build: {
		outDir: "../../packages/create-pds/templates/pds-worker/public/admin",
		emptyOutDir: true,
	},
	server: {
		proxy: {
			"/admin": "http://localhost:8787",
			"/xrpc": "http://localhost:8787",
			"/oauth": "http://localhost:8787",
			"/account/reset-password": "http://localhost:8787",
			"/account/confirm-email": "http://localhost:8787",
		},
	},
});
