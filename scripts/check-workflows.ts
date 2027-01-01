#!/usr/bin/env bun
/**
 * Parse every GitHub Actions workflow to catch YAML syntax errors before CI
 * rejects the workflow itself.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const dir = ".github/workflows";
const files = readdirSync(dir)
	.filter((file) => file.endsWith(".yml") || file.endsWith(".yaml"))
	.sort();

if (files.length === 0) {
	console.error(`No workflow files found in ${dir}`);
	process.exit(1);
}

let failed = false;
for (const file of files) {
	const path = join(dir, file);
	const source = readFileSync(path, "utf8");
	try {
		Bun.YAML.parse(source);
		console.log(`${path} OK`);
	} catch (error) {
		failed = true;
		console.error(`${path} FAILED: ${error instanceof Error ? error.message : error}`);
	}
}

if (failed) process.exit(1);
