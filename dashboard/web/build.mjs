#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const upstreamPath = path.join(__dirname, "upstream.json");
const overlayDir = path.join(__dirname, "overlay");
const workDir = path.join(repoRoot, ".tmp", "bifrost-ui-build");
const uiDir = path.join(workDir, "ui");
const outDir = path.join(uiDir, "out");
const embedDir = path.join(repoRoot, "cmd", "o2router-ui", "ui");
const siteLockPath = path.join(repoRoot, "site", "package-lock.json");
const fontsWorkDir = path.join(repoRoot, ".tmp", "o2router-fonts");

// Brand typefaces, served from the bundle's o2router-fonts/ directory and referenced
// by dashboard/branding/branding.go. Versions and integrity come from site/package-lock.json
// so the dashboard and the site ship the same files.
const fontPackages = {
	"@fontsource-variable/archivo": ["latin-wdth-normal"],
	"@fontsource/fragment-mono": ["latin-400-normal"],
};

const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
const npxBin = process.platform === "win32" ? "npx.cmd" : "npx";

function run(cmd, args, options = {}) {
	const result = spawnSync(cmd, args, {
		stdio: "inherit",
		...options,
	});
	if (result.error) {
		throw result.error;
	}
	if (result.status !== 0) {
		throw new Error(`Command failed (${result.status}): ${cmd} ${args.join(" ")}`);
	}
}

function capture(cmd, args, options = {}) {
	const result = spawnSync(cmd, args, {
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		...options,
	});
	if (result.error) {
		throw result.error;
	}
	return result;
}

function tryGit(args) {
	const res = capture("git", args);
	return res.status === 0 ? res.stdout.trim() : null;
}

// upstream.json pins the Bifrost UI by commit, so what is embedded cannot move.
// internal/archtest checks its version and commit against go.mod.
function readUpstream() {
	const upstream = JSON.parse(fs.readFileSync(upstreamPath, "utf8"));
	for (const key of ["repo", "version", "commit"]) {
		if (typeof upstream[key] !== "string" || upstream[key] === "") {
			throw new Error(`${upstreamPath} is missing "${key}"`);
		}
	}
	return upstream;
}

function isAtCommit(commit) {
	return fs.existsSync(path.join(workDir, ".git")) && tryGit(["-C", workDir, "rev-parse", "HEAD"]) === commit;
}

function syncUpstreamUI({ repo, commit }) {
	fs.mkdirSync(path.dirname(workDir), { recursive: true });

	if (!fs.existsSync(path.join(workDir, ".git"))) {
		fs.rmSync(workDir, { recursive: true, force: true });
		run("git", ["init", "--quiet", workDir]);
		run("git", ["-C", workDir, "remote", "add", "origin", repo]);
	}
	run("git", ["-C", workDir, "sparse-checkout", "set", "--cone", "ui"]);
	if (!isAtCommit(commit)) {
		run("git", ["-C", workDir, "fetch", "--depth", "1", "--filter=blob:none", "origin", commit]);
		run("git", ["-C", workDir, "checkout", "--force", "--detach", commit]);
	}

	// Restore tracked upstream UI files and drop stale untracked overlay files
	// while preserving node_modules and out for faster incremental builds.
	run("git", ["-C", workDir, "checkout", "--", "ui"]);
	run("git", ["-C", workDir, "clean", "-fd", "-e", "node_modules", "-e", "out", "--", "ui"]);
}

function verifyPinnedCommit({ commit }) {
	const actual = tryGit(["-C", workDir, "rev-parse", "HEAD"]);
	if (actual !== commit) {
		throw new Error(`Upstream UI commit mismatch: got ${actual}, expected pinned ${commit}.`);
	}
}

function listFilesRecursive(rootDir, baseDir = rootDir) {
	const files = [];
	for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
		const fullPath = path.join(rootDir, entry.name);
		if (entry.isDirectory()) {
			files.push(...listFilesRecursive(fullPath, baseDir));
		} else if (entry.isFile()) {
			files.push(path.relative(baseDir, fullPath));
		}
	}
	return files.sort();
}

function applyOverlay() {
	const forbiddenOverlayEnterprise = path.join(overlayDir, "app", "enterprise");
	if (fs.existsSync(forbiddenOverlayEnterprise)) {
		throw new Error(
			"Refusing to apply overlay: dashboard/web/overlay/app/enterprise must not exist (IS_ENTERPRISE must remain false).",
		);
	}

	const enterpriseDir = path.join(uiDir, "app", "enterprise");
	fs.rmSync(enterpriseDir, { recursive: true, force: true });

	if (!fs.existsSync(overlayDir)) {
		throw new Error(`Overlay directory not found: ${overlayDir}`);
	}
	const overlayFiles = listFilesRecursive(overlayDir);
	fs.cpSync(overlayDir, uiDir, { recursive: true, force: true });

	if (fs.existsSync(enterpriseDir)) {
		throw new Error("Invariant violated: app/enterprise exists after overlay copy.");
	}
	return overlayFiles;
}

const modifiedUpstreamFiles = new Map();

function recordUpstreamChange(relPath, label) {
	const normalized = relPath.replaceAll(path.sep, "/");
	const labels = modifiedUpstreamFiles.get(normalized) ?? [];
	if (!labels.includes(label)) {
		labels.push(label);
		modifiedUpstreamFiles.set(normalized, labels);
	}
}

function patchFileExact(relPath, target, replacement, label) {
	const fullPath = path.join(uiDir, relPath);
	const source = fs.readFileSync(fullPath, "utf8");
	if (source.includes(replacement)) {
		recordUpstreamChange(relPath, label);
		return;
	}
	if (!source.includes(target)) {
		throw new Error(`UI build patch failed for ${label}: expected anchor not found in ${relPath}.`);
	}
	const updated = source.replace(target, replacement);
	fs.writeFileSync(fullPath, updated, "utf8");
	recordUpstreamChange(relPath, label);
}

function addAppRankingLogos() {
	const file = "app/workspace/dashboard/components/dimensionRankingsTab.tsx";
	patchFileExact(file, 'import { Card }', 'import { useCustomAppIcons } from "@/hooks/useCustomAppIcons";\nimport { Card }', "ranking icon hook");
	patchFileExact(file, "const [sortField, setSortField]", `const appIcons = useCustomAppIcons({ skip: data?.dimension !== "app" });
	const [sortField, setSortField]`, "ranking icon inventory");
	patchFileExact(file, '<span className="font-medium">{entry.name || entry.id}</span>', `<span className="font-medium">
												{data.dimension === "app" && appIcons[entry.id] && (
													<img src={appIcons[entry.id]} alt="" width={20} height={20} className="me-2 inline-block rounded-sm object-contain" />
												)}
												{entry.name || entry.id}
											</span>`, "ranking row logo");
}

function applyAirGapPatches() {
	// Keep Monaco usable offline; see ADR-0009.
	patchFileExact(
		path.join("components", "ui", "codeEditor.tsx"),
		'const MonacoEditorLazy = lazy(() => import("@monaco-editor/react").then((mod) => ({ default: mod.default })));',
		`const MonacoEditorLazy = lazy(async () => {
	const [mod, monaco] = await Promise.all([import("@monaco-editor/react"), import("monaco-editor")]);
	mod.loader.config({ monaco });
	return { default: mod.default };
});`,
		"local Monaco ESM bundling",
	);

	// Short-circuit the public release check when the gateway injects the air-gap meta tag.
	patchFileExact(
		path.join("lib", "store", "apis", "configApi.ts"),
		`		getLatestRelease: builder.query<LatestReleaseResponse, void>({
			queryFn: async (_arg, { signal }) => {
				try {`,
		`		getLatestRelease: builder.query<LatestReleaseResponse | null, void>({
			queryFn: async (_arg, { signal }) => {
				if (
					typeof document !== "undefined" &&
					document.head?.querySelector('meta[name="o2router-air-gap"][content="true"]') !== null
				) {
					return { data: null };
				}
				try {`,
		"air-gap release check suppression",
	);
}

function neutralizeMonacoCDNDefaults() {
	// Remove the loader fallback as well; see ADR-0009.
	const configFiles = [
		path.join(uiDir, "node_modules", "@monaco-editor", "loader", "lib", "es", "config", "index.js"),
		path.join(uiDir, "node_modules", "@monaco-editor", "loader", "lib", "cjs", "config", "index.js"),
	];
	for (const filePath of configFiles) {
		if (!fs.existsSync(filePath)) {
			continue;
		}
		const content = fs.readFileSync(filePath, "utf8");
		const replaced = content.replace(/https:\/\/cdn\.jsdelivr\.net\/npm\/monaco-editor@[^'"]+/g, "");
		if (replaced !== content) {
			fs.writeFileSync(filePath, replaced, "utf8");
		}
	}
}

function assertZeroMonacoCDNRefs(rootDir) {
	if (!fs.existsSync(rootDir)) {
		throw new Error(`Air-gap invariant check failed: output directory not found: ${rootDir}`);
	}
	const files = listFilesRecursive(rootDir);
	if (files.length === 0) {
		throw new Error(`Air-gap invariant check failed: output directory is empty: ${rootDir}`);
	}
	const cdnPattern = /cdn\.jsdelivr\.net|unpkg\.com/i;
	for (const rel of files) {
		const fullPath = path.join(rootDir, rel);
		const content = fs.readFileSync(fullPath, "utf8");
		if (cdnPattern.test(content)) {
			throw new Error(`Air-gap invariant violated: CDN URL found in built output ${rel}.`);
		}
	}
}

function buildUI(upstream, overlayFiles) {
	patchFileExact(
		"vite.config.mts",
		'outDir: "out",',
		'outDir: "out",\n\t\tlicense: { fileName: "notices/npm.json" },',
		"bundled npm notices",
	);
	// Ensure devDependencies (vite, typescript) install even if NODE_ENV=production is set in the shell.
	run(npmBin, ["ci", "--include=dev"], { cwd: uiDir });
	neutralizeMonacoCDNDefaults();
	// Set Zod's jitless option before any schema runs. Its eval capability
	// probe otherwise fires a CSP violation even when the exception is caught.
	for (const entry of ["core.js", "core.cjs"]) {
		patchFileExact(
			path.join("node_modules", "zod", "v4", "core", entry),
			"__zod_globalConfig = {}",
			"__zod_globalConfig = { jitless: true }",
			"Zod strict-CSP configuration",
		);
	}

	const uiEnv = {
		...process.env,
		IS_ENTERPRISE: "false",
		BIFROST_IS_ENTERPRISE: "false",
	};

	// Run Vite first so @tanstack/router-plugin generates app/routeTree.gen.ts before tsc checks the tree.
	// Never invoke `npm run build` because upstream's copy-build copies into ../transports/bifrost-http/ui.
	run(npxBin, ["vite", "build"], {
		cwd: uiDir,
		env: { ...uiEnv, NODE_ENV: "production" },
	});
	// The pinned UI's typecheck can exceed Node's default heap on hosted runners.
	// Give only the installed compiler more heap, not npm or the dashboard runtime.
	run(process.execPath, ["--max-old-space-size=4096", path.join("node_modules", "typescript", "bin", "tsc"), "--noEmit"], {
		cwd: uiDir,
		env: uiEnv,
	});
	assertZeroMonacoCDNRefs(outDir);
	const notices = path.join(outDir, "notices");
	const bundled = JSON.parse(fs.readFileSync(path.join(notices, "npm.json"), "utf8"));
	if (!bundled.some((entry) => entry.text)) {
		throw new Error("Vite did not collect any bundled dependency license texts.");
	}
	for (const name of ["LICENSE", "THIRD_PARTY_NOTICES.md"]) {
		fs.copyFileSync(path.join(workDir, name), path.join(notices, `Bifrost-${name}`));
	}
	// Apache-2.0 Section 4(b): record build-time patches and overlay replacements applied to upstream Bifrost UI files.
	const changeLines = [
		"O2 Router modifications applied at build time to Bifrost OSS UI (Apache-2.0)",
		`Upstream repository: ${upstream.repo}`,
		`Upstream version: ${upstream.version}`,
		`Upstream commit: ${upstream.commit}`,
		"",
		"Overlay files applied from dashboard/web/overlay/:",
		...overlayFiles.map((f) => `- ui/${f.replaceAll(path.sep, "/")}`),
		"",
		"Build-time patches applied by dashboard/web/build.mjs:",
		...[...modifiedUpstreamFiles.entries()]
			.sort(([a], [b]) => a.localeCompare(b))
			.map(([file, labels]) => `- ui/${file}: ${labels.join(", ")}`),
		"",
	];
	fs.writeFileSync(path.join(notices, "Bifrost-CHANGES.txt"), changeLines.join("\n"));
	return bundled;
}

function sriOf(file) {
	return `sha512-${crypto.createHash("sha512").update(fs.readFileSync(file)).digest("base64")}`;
}

function addO2RouterFonts() {
	const lock = JSON.parse(fs.readFileSync(siteLockPath, "utf8"));
	const fonts = [];
	const fontsOut = path.join(outDir, "o2router-fonts");
	fs.rmSync(fontsWorkDir, { recursive: true, force: true });
	fs.mkdirSync(fontsWorkDir, { recursive: true });
	fs.mkdirSync(fontsOut, { recursive: true });

	for (const [pkg, faces] of Object.entries(fontPackages)) {
		const entry = lock.packages?.[`node_modules/${pkg}`];
		if (!entry?.version || !entry?.integrity) {
			throw new Error(`${siteLockPath} does not pin ${pkg}`);
		}
		const res = capture(npmBin, ["pack", `${pkg}@${entry.version}`, "--pack-destination", fontsWorkDir, "--json"], {
			cwd: fontsWorkDir,
		});
		if (res.status !== 0) {
			throw new Error(`npm pack ${pkg}@${entry.version} failed: ${res.stderr}`);
		}
		const tarball = path.join(fontsWorkDir, JSON.parse(res.stdout)[0].filename);
		if (sriOf(tarball) !== entry.integrity) {
			throw new Error(`${pkg}@${entry.version} does not match the integrity pinned in ${siteLockPath}`);
		}
		const extractDir = path.join(fontsWorkDir, pkg.replace("/", "__"));
		fs.mkdirSync(extractDir, { recursive: true });
		run("tar", ["-xzf", tarball, "-C", extractDir]);

		const family = pkg.split("/")[1];
		for (const face of faces) {
			const name = `${family}-${face}.woff2`;
			fs.copyFileSync(path.join(extractDir, "package", "files", name), path.join(fontsOut, name));
		}
		// The SIL OFL requires the license to travel with the font files.
		fs.copyFileSync(path.join(extractDir, "package", "LICENSE"), path.join(fontsOut, `${family}-OFL.txt`));
		fonts.push({ name: pkg, version: entry.version });
	}
	return fonts;
}

function copyOutputToEmbedDir() {
	const indexHtml = path.join(outDir, "index.html");
	if (!fs.existsSync(indexHtml)) {
		throw new Error(`Expected Vite build output at ${indexHtml}, but it was not found.`);
	}

	fs.mkdirSync(embedDir, { recursive: true });
	for (const entry of fs.readdirSync(embedDir)) {
		if (entry === ".gitkeep") {
			continue;
		}
		fs.rmSync(path.join(embedDir, entry), { recursive: true, force: true });
	}

	fs.cpSync(outDir, embedDir, { recursive: true, force: true });

	const gitkeepPath = path.join(embedDir, ".gitkeep");
	if (!fs.existsSync(gitkeepPath)) {
		fs.writeFileSync(gitkeepPath, "");
	}

	return listFilesRecursive(embedDir).filter((f) => f !== ".gitkeep");
}

function main() {
	const upstream = readUpstream();
	console.log(`[o2router-ui] Bifrost UI ${upstream.version} (${upstream.commit})`);

	syncUpstreamUI(upstream);
	verifyPinnedCommit(upstream);
	// The dashboard Dockerfile fetches upstream in its own stage, so overlay edits do not refetch it.
	if (process.argv.includes("--fetch-only")) {
		return;
	}
	const overlayFiles = applyOverlay();
	console.log(`[o2router-ui] Applied ${overlayFiles.length} overlay file(s):`);
	for (const file of overlayFiles) {
		console.log(`  - ${file}`);
	}

	addAppRankingLogos();
	applyAirGapPatches();
	const packages = [...buildUI(upstream, overlayFiles), ...addO2RouterFonts()];
	// Trivy cannot recover bundled npm versions from the single Go executable.
	const components = packages.map(({ name, version }) => ({
		type: "library", name, version,
		purl: `pkg:npm/${name.split("/").map(encodeURIComponent).join("/")}@${encodeURIComponent(version)}`,
	}));
	fs.writeFileSync(path.join(outDir, "notices", "ui.cdx.json"), JSON.stringify({
		bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components,
	}));

	const builtFiles = copyOutputToEmbedDir();
	console.log(
		`[o2router-ui] Built ${builtFiles.length} static file(s) into ${path.relative(repoRoot, embedDir)}/`,
	);
}

main();
