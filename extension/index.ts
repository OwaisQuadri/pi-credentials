import { DynamicBorder, getAgentDir, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { accessSync, constants, existsSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Type } from "@earendil-works/pi-ai";
import { Container, Text } from "@earendil-works/pi-tui";
import { callHelper, describeLeaks, describeListing, describeScope, HelperError, helperBuild, kinds, prepareHelper, type Catalog, type Kind, type LeakReport } from "./helper.ts";
import { isBuildNeeded } from "pi-compiled";
import { createCredentialRedactionProvider, credentialRedactionDiscoveryEvent } from "./redaction-service.ts";

const subcommands: Record<string, string> = {
	list: "Show registered credentials and where agents may use them",
	add: "Store a new credential value",
	register: "Take over an existing Keychain item",
	edit: "Change a credential's value, description, kind, hosts, apps, rotation link, or environment variable",
	grant: "Let agents use a credential globally, in a project, or in a remote group",
	revoke: "Remove a grant",
	group: "Set or remove a project group's Git remote patterns",
	delete: "Unregister a credential, optionally deleting its Keychain item",
	env: "Write a .env file with the credentials granted to this project",
	scan: "Scan all saved sessions for leaked credentials",
	rotated: "Clear leak warnings: a credential, a key format, a fingerprint, or all",
	scrub: "Rewrite leaked values in saved sessions to [cred-scrubbed:name] markers",
};

const projectSubcommands: Record<string, string> = {
	create: "Create a project with a stable identifier",
	list: "Show projects and their identifiers",
	rename: "Change a project's readable name without changing access",
	inspect: "Show approved repositories and credential grants",
	membership: "Add or remove an approved repository",
};

interface EnvResult {
	path: string;
	variables: string[];
	unavailable: string[];
	skipped: string[];
}

function describeEnv(result: EnvResult): string {
	return [
		`Wrote ${result.path} with ${result.variables.join(", ")}.`,
		result.unavailable.length ? `Could not read: ${result.unavailable.join(", ")}.` : "",
		result.skipped.length ? `Skipped (under 8 characters): ${result.skipped.join(", ")}.` : "",
	].filter(Boolean).join(" ");
}

function isKeychainLocked(error: unknown): boolean {
	return error instanceof Error && error.message.includes("User interaction is not allowed");
}

function describeCheckFailure(error: unknown): string {
	const message = error instanceof Error ? error.message : String(error);
	return isKeychainLocked(error) ? `the login Keychain is locked (${message}). Unlock it with: security unlock-keychain ~/Library/Keychains/login.keychain-db` : message;
}

function sessionDirectory(ctx: ExtensionContext): { sessionDir?: string } {
	const directory = ctx.sessionManager.getSessionDir();
	return directory ? { sessionDir: resolve(directory) } : {};
}

function sessionFile(ctx: ExtensionContext): string | undefined {
	const file = ctx.sessionManager.getSessionFile();
	return file ? resolve(file) : undefined;
}

let currentRun = "";
let ready: Promise<void> = Promise.resolve();
const secretHandles: Map<string, string> = (globalThis as any).__piCredentialsSecretHandles ??= new Map<string, string>();

let leakReport: LeakReport = { leaks: [], unknown: [], scanned: 0 };

function setLeakReport(report: LeakReport) {
	leakReport = report;
}

interface ProcessResult {
	status: number;
	stdout: string;
	stderr: string;
	isTruncated: boolean;
	isTimedOut: boolean;
}

const templateSuffixes = [".example", ".sample", ".template", ".dist"];

function realPath(path: string): string {
	try { return realpathSync.native(path); }
	catch { return path; }
}

const unicodeSpaces = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;

export function resolvePiPath(input: string, cwd: string): string | undefined {
	let text = input.replace(unicodeSpaces, " ");
	if (text.startsWith("@")) text = text.slice(1);
	if (text === "~") text = homedir();
	else if (text.startsWith("~/")) text = join(homedir(), text.slice(2));
	if (/^file:\/\//.test(text)) {
		try { text = fileURLToPath(text); }
		catch { return undefined; }
	}
	return isAbsolute(text) ? resolve(text) : resolve(cwd, text);
}

function isProtectedFile(input: string, cwd: string, agent: string): boolean {
	const resolved = resolvePiPath(input, cwd);
	if (resolved === undefined) return true;
	const full = realPath(resolved).toLowerCase();
	const base = basename(full);
	if (base === ".env" || (base.startsWith(".env.") && !templateSuffixes.some((suffix) => base.endsWith(suffix)))) return true;
	return ["auth.json", "mcp-auth.json"].some((name) => full === join(agent, name));
}

export function isProtectedPath(input: string, cwd: string): boolean {
	const agent = agentDirectory();
	return [input, input.trim(), input.trim().replace(/^file:\/\//i, "file://")].some((form) => isProtectedFile(form, cwd, agent));
}

function agentDirectory(): string {
	return realPath(getAgentDir()).toLowerCase();
}

function ripgrepPath(): string {
	const bundled = join(getAgentDir(), "bin", "rg");
	return existsSync(bundled) ? bundled : "rg";
}

function isInside(file: string, root: string): boolean {
	return file === root || file.startsWith(root.endsWith("/") ? root : `${root}/`);
}

const grepProtectedMessage = "pi-credentials refused this grep: it would search a .env file or a Pi auth file. Narrow the path or glob.";

export function grepRefusal(path: string | undefined, glob: string | undefined, cwd: string, timeoutMs = 10_000): Promise<string | undefined> {
	const root = resolvePiPath(path ?? ".", cwd);
	if (root === undefined) return Promise.resolve("pi-credentials could not read this path.");
	if (path !== undefined && isProtectedPath(path, cwd)) return Promise.resolve(grepProtectedMessage);
	const agent = agentDirectory();
	const args = ["--files", "--hidden", "--null", "--color=never", "--path-separator", "/", ...(glob === undefined ? [] : ["--glob", glob]), "--", root];
	return new Promise((done) => {
		let isSettled = false;
		let pending = "";
		const finish = (reason: string | undefined) => {
			if (isSettled) return;
			isSettled = true;
			clearTimeout(timer);
			child.kill("SIGKILL");
			done(reason);
		};
		const child = spawn(ripgrepPath(), args, { stdio: ["ignore", "pipe", "ignore"] });
		const timer = setTimeout(() => finish("pi-credentials could not list the files that this grep would search within 10 seconds. Narrow the path or glob."), timeoutMs);
		child.stdout.setEncoding("utf8");
		child.stdout.on("data", (chunk: string) => {
			const parts = (pending + chunk).split("\0");
			pending = parts.pop() ?? "";
			if (parts.some((file) => !isInside(file, root) || isProtectedFile(file, cwd, agent))) finish(grepProtectedMessage);
		});
		child.on("error", () => finish("pi-credentials could not run ripgrep to check this grep."));
		child.on("close", (code) => {
			if (pending && (!isInside(pending, root) || isProtectedFile(pending, cwd, agent))) finish(grepProtectedMessage);
			else if (code === 0 || code === 1 || (code === 2 && existsSync(root))) finish(undefined);
			else finish("ripgrep could not list this path. It may be missing or unreadable.");
		});
	});
}

interface HTTPResponse {
	status: number;
	contentType?: string;
	body?: string;
	outputFile?: string;
	byteCount?: number;
	isTruncated: boolean;
	redacted: string[];
	unavailable: string[];
}

let cache: Catalog = { credentials: [], groups: {}, projectGroups: [], projects: {}, projectIDs: [] };
const active = new Map<string, number>();

function showActive(ctx: ExtensionContext) {
	ctx.ui.setStatus("pi-credentials", active.size ? `🔑 ${[...active.keys()].join(", ")}` : undefined);
}

async function withActive<T>(name: string, ctx: ExtensionContext, run: () => Promise<T>): Promise<T> {
	active.set(name, (active.get(name) ?? 0) + 1);
	showActive(ctx);
	try { return await run(); }
	finally {
		const remaining = (active.get(name) ?? 1) - 1;
		if (remaining > 0) active.set(name, remaining);
		else active.delete(name);
		showActive(ctx);
	}
}

function describeProcess(result: ProcessResult): string {
	const stopNote = result.status === -1 ? "Could not stop the command. It may still be running, as root for cred_sudo." : result.isTimedOut ? "Timed out and stopped." : "";
	const notes = [stopNote, result.isTruncated ? "Output truncated at 1 MB." : ""].filter(Boolean);
	return [`Exit status ${result.status}`, ...notes, result.stdout && `stdout:\n${result.stdout}`, result.stderr && `stderr:\n${result.stderr}`].filter(Boolean).join("\n");
}

interface Redaction {
	text: string;
	redacted: string[];
	unknown?: string[];
	unavailable: string[];
}

async function redactPieces(pieces: string[], signal = AbortSignal.timeout(10_000)): Promise<{ pieces: string[]; unavailable: string[] } | undefined> {
	let separator = `\u0000${randomUUID()}\u0000`;
	while (pieces.some((piece) => piece.includes(separator))) separator = `\u0000${randomUUID()}\u0000`;
	const text = pieces.join(separator);
	const result = await callHelper<Redaction>("redact", { text }, signal);
	const isStringArray = (value: unknown): value is string[] => Array.isArray(value) && value.every((item) => typeof item === "string");
	if (!result || typeof result.text !== "string" || /[\uD800-\uDFFF]/u.test(result.text) || !isStringArray(result.redacted) || !isStringArray(result.unavailable)
		|| (result.unknown !== undefined && !isStringArray(result.unknown))) throw new Error("invalid redaction result.");
	const redacted = pieces.length === 0 && result.text === "" ? [] : result.text.split(separator);
	if (redacted.length !== pieces.length) throw new Error("redaction changed its structure.");
	if (!result.redacted.length && !result.unknown?.length && !result.unavailable.length) {
		if (result.text !== text) throw new Error("invalid redaction result.");
		return undefined;
	}
	return { pieces: redacted, unavailable: result.unavailable };
}

const remoteUncertainty = "Remote completion was not confirmed. Remote privileged work may still be running.";

function describeRemoteProcess(value: unknown): { text: string; status?: number; isError: boolean } {
	if (!value || typeof value !== "object") return { text: remoteUncertainty, isError: true };
	const result = value as ProcessResult;
	if (!Number.isSafeInteger(result.status) || typeof result.stdout !== "string" || typeof result.stderr !== "string"
		|| typeof result.isTruncated !== "boolean" || typeof result.isTimedOut !== "boolean") {
		return { text: remoteUncertainty, isError: true };
	}
	const isUncertain = result.isTimedOut || result.status === -1 || result.status === 255;
	return {
		text: [`Exit status ${result.status}`, isUncertain ? remoteUncertainty : "", result.isTruncated ? "Output truncated at 1 MB." : "",
			result.stdout && `stdout:\n${result.stdout}`, result.stderr && `stderr:\n${result.stderr}`].filter(Boolean).join("\n"),
		status: result.status, isError: isUncertain || result.status !== 0,
	};
}

async function stripCredentialVariables(): Promise<string[]> {
	const names = Object.keys(process.env).filter((name) => (process.env[name]?.length ?? 0) >= 8);
	if (!names.length) return [];
	const separator = `\u0000${randomUUID()}\u0000`;
	const result = await callHelper<{ text: string; redacted: string[] }>("redact", { text: names.map((name) => process.env[name]).join(separator) }, AbortSignal.timeout(10_000));
	if (!result.redacted.length) return [];
	const values = result.text.split(separator);
	if (values.length !== names.length) return [];
	const stripped = names.filter((_name, index) => result.redacted.some((credential) => values[index].includes(`[cred:${credential}]`)));
	for (const name of stripped) delete process.env[name];
	return stripped;
}

async function refresh(cwd: string): Promise<Catalog> {
	cache = await callHelper<Catalog>("list", { cwd });
	return cache;
}

function isFuzzyMatch(query: string, text: string): boolean {
	let index = 0;
	for (const character of text.toLowerCase()) if (character === query[index]) index += 1;
	return index === query.length;
}

function completions(argumentText: string, catalog: Catalog, suite: "cred" | "project" = "cred"): { value: string; label: string; description?: string }[] | null {
	const parts = argumentText.split(/\s+/);
	let current = (parts.pop() ?? "").toLowerCase();
	let head = parts.length ? `${parts.join(" ")} ` : "";
	const options: { label: string; description?: string }[] = [];
	const [subcommand, name] = parts;
	if (suite === "project") {
		if (parts.length === 0) {
			for (const [label, description] of Object.entries(projectSubcommands)) options.push({ label, description });
		} else if (subcommand === "membership" && parts.length === 1) {
			options.push({ label: "add", description: "Approve a repository and its linked worktrees" }, { label: "remove", description: "Remove only project-derived access" });
		} else if ((["rename", "inspect"].includes(subcommand) && parts.length === 1) || (subcommand === "membership" && parts.length === 2)) {
			for (const [label, project] of Object.entries(catalog.projects)) options.push({ label, description: project.name });
		} else if (subcommand === "membership" && name === "remove" && parts.length >= 3) {
			current = [...parts.slice(3), current].join(" ").toLowerCase();
			head = `${parts.slice(0, 3).join(" ")} `;
			for (const repository of catalog.projects[parts[2]]?.repositories ?? []) options.push({ label: repository });
		}
	} else if (parts.length === 0) {
		for (const [label, description] of Object.entries(subcommands)) options.push({ label, description });
	} else if (parts.length === 1 && !["list", "env", "scan", "scrub"].includes(subcommand)) {
		if (subcommand === "rotated") {
			options.push({ label: "all", description: "clear every leak warning" });
			for (const leak of leakReport.leaks) options.push({ label: leak.name, description: `${leak.sessions} sessions, last ${leak.last}` });
			for (const prefix of new Set(leakReport.unknown.map((leak) => leak.prefix))) options.push({ label: prefix, description: `all unregistered ${prefix}… keys` });
			for (const leak of leakReport.unknown) options.push({ label: leak.fingerprint, description: `unregistered ${leak.prefix}…, ${leak.sessions} sessions` });
		} else if (subcommand === "group") {
			for (const [label, patterns] of Object.entries(catalog.groups)) options.push({ label, description: patterns.join(", ") });
		} else if (subcommand !== "add" && subcommand !== "register") {
			for (const listing of catalog.credentials) options.push({ label: listing.name, description: describeListing(listing, catalog) });
		}
	} else if (parts.length === 2 && (subcommand === "grant" || subcommand === "revoke")) {
		const listing = catalog.credentials.find((item) => item.name === name);
		const scopes = subcommand === "revoke" ? listing?.grants ?? [] : ["global", ...Object.keys(catalog.groups), ...Object.keys(catalog.projects).map((id) => `project:${id}`)];
		for (const scope of scopes) {
			options.push({ label: scope, description: scope === "global" ? "Every project" : scope.startsWith("project:") ? describeScope(scope, catalog) : (catalog.groups[scope] ?? []).join(", ") });
		}
	} else if (parts.length === 2 && subcommand === "add" || parts.length === 3 && subcommand === "register") {
		for (const kind of kinds) options.push({ label: kind });
	}
	const isPrefix = (label: string) => label.toLowerCase().startsWith(current);
	const items = options.filter((option) => isFuzzyMatch(current, option.label))
		.sort((first, second) => Number(isPrefix(second.label)) - Number(isPrefix(first.label)))
		.map((option) => ({ value: `${head}${option.label} `, ...option }));
	return items.length ? items : null;
}

function parseKind(text: string | undefined): Kind | undefined {
	if (text === undefined) return undefined;
	if (!kinds.includes(text as Kind)) throw new HelperError("invalid-kind", `Kind must be one of: ${kinds.join(", ")}.`);
	return text as Kind;
}

function isExecutableFile(path: string): boolean {
	try {
		accessSync(path, constants.X_OK);
		return statSync(path).isFile();
	} catch {
		return false;
	}
}

function parseApps(text: string): string[] {
	const apps = text.split(",").map((app) => app.trim()).filter(Boolean);
	for (const app of apps) {
		if (app.includes("/") && !(isAbsolute(app) && isExecutableFile(app))) throw new HelperError("invalid-apps", `${app} is not an absolute path to an executable file.`);
	}
	return apps;
}

async function askMetadata(ctx: ExtensionContext, kind?: Kind) {
	const selectedKind = kind ?? await ctx.ui.select("Kind", kinds) as Kind | undefined;
	if (!selectedKind) return undefined;
	const description = await ctx.ui.input("Description", "What is this credential for?");
	if (!description?.trim()) return undefined;
	let hosts: string[] = [];
	let apps: string[] = [];
	if (selectedKind === "api-key") {
		const text = await ctx.ui.input("Allowed hosts", "api.example.com, *.example.org (empty means any host)");
		if (text === undefined) return undefined;
		hosts = text.split(",").map((host) => host.trim()).filter(Boolean);
	} else if (selectedKind === "password" || selectedKind === "passcode") {
		const text = await ctx.ui.input("Apps that may receive it by typing", "Bundle identifiers or absolute executable paths, such as com.apple.ScreenContinuity (empty means no typing)");
		if (text === undefined) return undefined;
		apps = parseApps(text);
	}
	return { kind: selectedKind, description: description.trim(), hosts, apps };
}

async function chooseAddGrant(name: string, catalog: Catalog, ctx: ExtensionContext, signal?: AbortSignal): Promise<{ scope?: string } | undefined> {
	if (!catalog.projectIDs.length) return {};
	const scopes = catalog.projectIDs.map((id) => `project:${id}`);
	const choices = scopes.map((scope) => `Store and grant to ${describeScope(scope, catalog)}`);
	const choice = await ctx.ui.select(`Grant ${name} to a project that includes this repository?`, [...choices, "Store only"], { signal });
	if (!choice) return undefined;
	const index = choices.indexOf(choice);
	return index < 0 ? {} : { scope: scopes[index] };
}

function describeGrantedStore(name: string, scope: string, catalog: Catalog): string {
	return `Stored ${name}. Agents may use it in ${describeScope(scope, catalog)}.`;
}

async function runCommand(argumentText: string, ctx: ExtensionContext, pi: ExtensionAPI): Promise<string | undefined> {
	const [subcommand = "list", name, ...rest] = argumentText.trim().split(/\s+/).filter(Boolean);
	const cwd = ctx.cwd;
	const catalog = await refresh(cwd);
	const requireName = () => {
		if (!name) throw new HelperError("missing-name", `Usage: /cred ${subcommand} <name>`);
		return name;
	};
	switch (subcommand) {
		case "list": {
			if (!catalog.credentials.length) return "No credentials are registered. Use /cred add or /cred register.";
			const lines = catalog.credentials.map((listing) => `${listing.isGranted ? "●" : "○"} ${listing.name} · ${describeListing(listing, catalog)}`);
			const scopes = [...catalog.projectIDs.map((id) => catalog.projects[id].name), ...catalog.projectGroups];
			const choice = await ctx.ui.select(`Credentials · ● usable here${scopes.length ? ` (${scopes.join(", ")})` : ""}`, lines);
			if (!choice) return undefined;
			const listing = catalog.credentials[lines.indexOf(choice)];
			return [`${listing.name}: ${listing.description}`, `Kind: ${listing.kind}`, `Last use: ${listing.lastUse ?? "never"}`, `Hosts: ${listing.hosts.join(", ") || "any"}`, `Apps: ${listing.apps.join(", ") || "none (never typed)"}`, `Grants: ${listing.grants.map((scope) => describeScope(scope, catalog)).join(", ") || "none"}`, listing.rotation ? `Rotate at: ${listing.rotation}` : ""].filter(Boolean).join("\n");
		}
		case "add": {
			requireName();
			const kind = parseKind(rest[0]);
			if (catalog.credentials.some((item) => item.name === name)) throw new HelperError("exists", `${name} is already registered. Use /cred edit.`);
			const metadata = await askMetadata(ctx, kind);
			if (!metadata) return undefined;
			const value = await ctx.ui.input(`Value for ${name}`, "Paste the secret");
			if (!value) return undefined;
			const grant = await chooseAddGrant(name, catalog, ctx);
			if (!grant) return undefined;
			const result = await callHelper<{ granted?: string }>("add", { name, value, cwd, ...metadata, ...grant });
			return result.granted ? describeGrantedStore(name, result.granted, catalog) : `Stored ${name}. Grant it with /cred grant ${name} <scope>.`;
		}
		case "register": {
			requireName();
			const service = rest[0];
			if (!service) throw new HelperError("missing-service", "Usage: /cred register <name> <keychain service> [kind]");
			const kind = parseKind(rest[1]);
			if (catalog.credentials.some((item) => item.name === name)) throw new HelperError("exists", `${name} is already registered. Use /cred edit.`);
			const metadata = await askMetadata(ctx, kind);
			if (!metadata) return undefined;
			await callHelper("register", { name, service, ...metadata });
			return `Registered ${name}. Other programs now get a macOS dialog before reading it.`;
		}
		case "edit": {
			const listing = catalog.credentials.find((item) => item.name === requireName());
			if (!listing) throw new HelperError("unknown-credential", `No credential is named ${name}.`);
			const fields = ["value", "description", "kind", "hosts", "apps", "rotation link", "environment variable"];
			const requested = rest.join(" ");
			const field = fields.includes(requested) ? requested : await ctx.ui.select(`Edit ${name}`, fields);
			if (!field) return undefined;
			const change: Record<string, unknown> = {};
			if (field === "value") {
				const value = await ctx.ui.input(`New value for ${name}`, "Paste the new secret. This counts as a rotation.");
				if (!value) return undefined;
				change.value = value;
			} else if (field === "kind") {
				const kind = await ctx.ui.select("Kind", kinds);
				if (!kind) return undefined;
				change.kind = kind;
			} else {
				const current = field === "hosts" ? listing.hosts.join(", ") : field === "apps" ? listing.apps.join(", ") : field === "description" ? listing.description : field === "environment variable" ? listing.env : listing.rotation ?? "";
				const text = await ctx.ui.input(`New ${field} (now: ${current || "none"})`, field === "hosts" ? "comma separated, empty means any host" : field === "apps" ? "comma separated bundle identifiers or absolute executable paths, empty means never typed" : "");
				if (text === undefined || (field === "description" && !text.trim())) return undefined;
				const list = text.split(",").map((item) => item.trim()).filter(Boolean);
				if (field === "hosts") change.hosts = list;
				else if (field === "apps") change.apps = parseApps(text);
				else if (field === "description") change.description = text.trim();
				else if (field === "environment variable") change.env = text.trim();
				else change.rotation = text.trim();
			}
			const isLeakedBefore = leakReport.leaks.some((leak) => leak.name === name);
			const result = await callHelper<{ report: LeakReport }>("edit", { name, ...change });
			setLeakReport(result.report);
			if (field === "value" && isLeakedBefore && !result.report.leaks.some((leak) => leak.name === name)) return `Edited ${name}. Its leak warnings are resolved.`;
			return `Edited ${name}.`;
		}
		case "grant":
		case "revoke": {
			const scope = rest[0];
			if (!scope) throw new HelperError("missing-scope", `Usage: /cred ${subcommand} <name> <global|group|project:identifier>`);
			await callHelper(subcommand, { name: requireName(), scope });
			return subcommand === "grant" ? `Agents may use ${name} in ${scope}.` : `Revoked ${name} from ${scope}.`;
		}
		case "group": {
			const patterns = rest;
			if (!patterns.length && !(await ctx.ui.confirm(`Remove project group ${requireName()}?`, "Its grants are removed too."))) return undefined;
			await callHelper("group", { name: requireName(), patterns });
			return patterns.length ? `Group ${name}: ${patterns.join(", ")}` : `Removed group ${name}.`;
		}
		case "delete": {
			const choice = await ctx.ui.select(`Delete ${requireName()}`, ["Unregister only; keep the Keychain item", "Unregister and delete the Keychain item"]);
			if (!choice) return undefined;
			await callHelper("delete", { name, isValueDeleted: choice.startsWith("Unregister and") });
			return `Deleted ${name}.`;
		}
		case "scan": {
			ctx.ui.notify("Scanning saved sessions. This can take a few minutes.", "info");
			const report = await callHelper<LeakReport>("scan", { isFull: true, ...sessionDirectory(ctx) });
			setLeakReport(report);
			const lines = describeLeaks(report);
			if (lines && ctx.hasUI) pi.appendEntry("pi-credentials-leaks", { lines, run: currentRun });
			return `Scanned ${report.scanned} files. ${report.leaks.length + report.unknown.length ? "See the warning above." : "No leaked credentials found."}`;
		}
		case "rotated": {
			const choices = ["all", ...leakReport.leaks.map((leak) => leak.name), ...new Set(leakReport.unknown.map((leak) => leak.prefix))];
			const target = name ?? await ctx.ui.select("Clear leak warnings for", choices);
			if (!target) return undefined;
			setLeakReport(await callHelper<LeakReport>("rotated", { name: target }));
			return target === "all" ? "Cleared every leak warning." : `Cleared the leak warnings of ${target}.`;
		}
		case "scrub": {
			if (!(await ctx.ui.confirm("Rewrite leaked values in saved sessions?", "Matches become [cred-scrubbed:name] or [cred:unknown-…] markers. Sessions changed in the last 10 minutes are skipped."))) return undefined;
			const result = await callHelper<{ rewritten: number; skipped: number; report: LeakReport }>("scrub", { exclude: sessionFile(ctx) });
			setLeakReport(result.report);
			return `Rewrote ${result.rewritten} files.${result.skipped ? ` Skipped ${result.skipped} recently active files; run /cred scrub again later.` : ""}`;
		}
		case "env": {
			const result = await callHelper<EnvResult>("env", { cwd, path: name, session: ctx.sessionManager.getSessionId() });
			return describeEnv(result);
		}
		default:
			throw new HelperError("unknown-subcommand", `Unknown subcommand ${subcommand}. Use ${Object.keys(subcommands).join(", ")}.`);
	}
}

async function runProjectCommand(argumentText: string, ctx: ExtensionContext): Promise<string> {
	const [subcommand = "list", rest = ""] = argumentText.trim().split(/\s+(.*)/s, 2).filter(Boolean);
	const catalog = await refresh(ctx.cwd);
	const requireArgument = (value: string | undefined, usage: string) => {
		if (!value) throw new HelperError("missing-argument", `Usage: /project ${usage}`);
		return value;
	};
	switch (subcommand) {
		case "create": {
			const name = requireArgument(rest, "create <readable name>");
			const result = await callHelper<{ project: string }>("project-create", { name });
			return `Created ${name} (${result.project}). No repositories or credentials are assigned.`;
		}
		case "list":
			return Object.entries(catalog.projects).map(([id, project]) => `${catalog.projectIDs.includes(id) ? "●" : "○"} ${id} · ${project.name} · ${project.repositories.length} repositories`).join("\n") || "No projects exist. Use /project create <readable name>.";
		case "rename": {
			const [identifier, nameText] = rest.split(/\s+(.*)/s, 2);
			const project = requireArgument(identifier, "rename <identifier> <readable name>");
			const name = requireArgument(nameText, "rename <identifier> <readable name>");
			await callHelper("project-rename", { project, name });
			return `Renamed ${project} to ${name}. Membership and grants stay unchanged.`;
		}
		case "inspect": {
			const id = requireArgument(rest, "inspect <identifier>");
			const project = catalog.projects[id];
			if (!project) throw new HelperError("unknown-project", `No project has identifier '${id}'. Use /project list.`);
			const credentials = catalog.credentials.filter((item) => item.grants.includes(`project:${id}`)).map((item) => item.name);
			return [`${project.name} (${id})`, `Repositories: ${project.repositories.join(", ") || "none"}`, `Credential grants: ${credentials.join(", ") || "none"}`].join("\n");
		}
		case "membership": {
			const [operation, membership = ""] = rest.split(/\s+(.*)/s, 2);
			if (operation !== "add" && operation !== "remove") throw new HelperError("invalid-operation", "Usage: /project membership <add|remove> <identifier> [repository directory]");
			const [identifier, path] = membership.split(/\s+(.*)/s, 2);
			const project = requireArgument(identifier, "membership <add|remove> <identifier> [repository directory]");
			await callHelper("project-membership", { project, operation, cwd: ctx.cwd, path });
			return operation === "add" ? `Approved repository membership in ${project}. Linked worktrees share it.` : `Removed repository membership from ${project}. Independent grants stay unchanged.`;
		}
		default:
			throw new HelperError("unknown-subcommand", `Unknown subcommand ${subcommand}. Use ${Object.keys(projectSubcommands).join(", ")}.`);
	}
}

async function offerGrant(name: string, ctx: ExtensionContext, usableKinds: Kind[], signal?: AbortSignal): Promise<boolean> {
	if (!ctx.hasUI) return false;
	const catalog = await refresh(ctx.cwd);
	const kind = catalog.credentials.find((item) => item.name === name)?.kind;
	if (!kind || !usableKinds.includes(kind)) return false;
	const scopes = [...catalog.projectIDs.map((id) => `project:${id}`), ...catalog.projectGroups, "global"];
	const choices = scopes.map((scope) => `Grant to ${describeScope(scope, catalog)}`);
	const choice = await ctx.ui.select(`An agent wants to use ${name}. Grant it?`, [...choices, "Do not grant"], { signal });
	if (!choice || !choices.includes(choice)) return false;
	await callHelper("grant", { name, scope: scopes[choices.indexOf(choice)] });
	await refresh(ctx.cwd);
	return true;
}

export default function piCredentials(pi: ExtensionAPI) {
	currentRun = randomUUID();
	let redactionProvider = createCredentialRedactionProvider(redactPieces);
	let stopRedactionDiscovery: (() => void) | undefined = pi.events.on(credentialRedactionDiscoveryEvent, (payload) => redactionProvider.discover(payload));
	pi.on("session_shutdown", async () => {
		redactionProvider.dispose();
		stopRedactionDiscovery?.();
		stopRedactionDiscovery = undefined;
	});
	pi.registerEntryRenderer<{ lines: string[]; run: string }>("pi-credentials-leaks", (entry, _options, theme) => {
		const [header, ...rest] = entry.data?.lines ?? [];
		if (!header || entry.data?.run !== currentRun) return undefined;
		const box = new Container();
		box.addChild(new DynamicBorder((text) => theme.fg("warning", text)));
		box.addChild(new Text(`${theme.bold(theme.fg("warning", header))}\n${rest.join("\n")}`, 1, 0));
		box.addChild(new DynamicBorder((text) => theme.fg("warning", text)));
		return box;
	});
	pi.on("session_start", async (_event, ctx) => {
		if (!stopRedactionDiscovery) {
			redactionProvider = createCredentialRedactionProvider(redactPieces);
			stopRedactionDiscovery = pi.events.on(credentialRedactionDiscoveryEvent, (payload) => redactionProvider.discover(payload));
		}
		const startup = start(ctx);
		redactionProvider.initialize(startup);
		ready = startup.then(() => undefined);
		if (!(await isBuildNeeded(helperBuild).catch(() => true))) await ready;
	});

	async function start(ctx: ExtensionContext): Promise<boolean> {
		const note = (text?: string) => { try { if (ctx.hasUI) ctx.ui.setWidget("pi-credentials-notice", text === undefined ? undefined : [`pi-credentials: ${text}`]); } catch {} };
		note();
		try {
			await prepareHelper(ctx);
			await refresh(ctx.cwd);
			const stripped = await stripCredentialVariables();
			if (stripped.length) note(`removed ${stripped.join(", ")} from this Pi process. Tools now reach those credentials through the broker.`);
			void callHelper<LeakReport>("scan", sessionDirectory(ctx)).then(setLeakReport).catch(() => undefined);
			return true;
		} catch (error) { note((error as Error).message); return false; }
	}

	pi.on("input", async (event, ctx) => {
		await ready;
		if (ctx.hasUI) for (const key of ["pi-credentials-build", "pi-credentials-notice"]) ctx.ui.setWidget(key, undefined);
		try {
			const result = await redactPieces([event.text]);
			if (result?.unavailable.length) throw new Error(`could not read ${result.unavailable.join(", ")} from the Keychain. Unlock the Keychain, or delete those credentials`);
			if (!result || result.pieces[0] === event.text) return { action: "continue" };
			ctx.ui.notify("pi-credentials replaced a credential in your message before sending it.", "warning");
			return { action: "transform", text: result.pieces[0], images: event.images };
		} catch (error) {
			const reason = `did not send this message because it could not check it for credentials: ${describeCheckFailure(error)}`;
			if (ctx.hasUI) ctx.ui.setWidget("pi-credentials-notice", [`pi-credentials: ${reason}`]);
			else ctx.ui.notify(`pi-credentials ${reason}`, "error");
			return { action: "handled" };
		}
	});

	pi.on("tool_call", async (event) => {
		await ready;
		try {
			const text = JSON.stringify(event.input);
			const result = await redactPieces([text]);
			if (result?.unavailable.length) throw new Error(`could not read ${result.unavailable.join(", ")} from the Keychain. Unlock the Keychain, or delete those credentials`);
			if (!result || result.pieces[0] === text) return undefined;
			const redacted = JSON.parse(result.pieces[0]);
			const input = event.input as Record<string, unknown>;
			for (const key of Object.keys(input)) delete input[key];
			Object.assign(input, redacted);
		} catch (error) {
			const advice = isKeychainLocked(error) ? " Every tool call stays blocked until the user unlocks the Keychain. Stop now and do not retry tools. In a plain reply, give the user that command." : "";
			return { block: true, reason: `pi-credentials could not check this call for credentials: ${describeCheckFailure(error)}${advice}` };
		}
		return undefined;
	});

	pi.on("tool_call", async (event, ctx) => {
		await ready;
		if (!["read", "edit", "grep"].includes(event.toolName)) return undefined;
		const input = event.input as { path?: unknown; glob?: unknown };
		const path = typeof input.path === "string" ? input.path : undefined;
		const glob = event.toolName === "grep" && typeof input.glob === "string" ? input.glob : undefined;
		if (event.toolName === "grep") {
			const reason = await grepRefusal(path, glob, ctx.cwd);
			return reason === undefined ? undefined : { block: true, reason: `${reason} Use cred_list and the cred tools for credentials.` };
		}
		if (path === undefined || !isProtectedPath(path, ctx.cwd)) return undefined;
		return { block: true, reason: "pi-credentials protects .env and Pi auth files. Use cred_list and the cred tools, or cred_env to write a .env file." };
	});

	async function useCredential<T>(name: string, ctx: ExtensionContext, usableKinds: Kind[], signal: AbortSignal | undefined, run: () => Promise<T>): Promise<T> {
		return withActive(name, ctx, async () => {
			try { return await run(); }
			catch (error) {
				if (!(error instanceof HelperError) || error.code !== "not-granted" || !(await offerGrant(name, ctx, usableKinds, signal))) throw error;
				return run();
			}
		});
	}

	const base = (ctx: ExtensionContext) => ({ cwd: ctx.cwd, session: ctx.sessionManager.getSessionId() });

	pi.registerTool({
		name: "cred_type",
		label: "Type credential",
		description: "Type a registered password or passcode into a running app, such as a login field or iPhone Mirroring. The helper types it; you never see it. With isActivating (default true) the app comes to the front first; set it false to type into the app in the background.",
		parameters: Type.Object({
			name: Type.String({ description: "Registered password or passcode credential." }),
			app: Type.String({ description: "Running app's bundle identifier or name." }),
			isActivating: Type.Optional(Type.Boolean()),
			isReturnPressed: Type.Optional(Type.Boolean({ description: "Press Return after typing." })),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			const result = await useCredential(input.name, ctx, ["password", "passcode"], signal, () => callHelper<{ typed: string }>("type", { ...base(ctx), ...input }, signal));
			return { content: [{ type: "text", text: `Typed ${input.name} into ${result.typed}.` }], details: result };
		},
	});

	pi.registerTool({
		name: "cred_sudo",
		label: "Run as root",
		description: "Run one command as root with a registered password. The user approves the exact command with Touch ID each time. Needs a user present.",
		parameters: Type.Object({
			name: Type.String({ description: "Registered password credential, such as the Mac login password." }),
			command: Type.Array(Type.String(), { description: "Program and arguments, without sudo. Use an absolute program path for remote execution. The helper quotes remote arguments.", minItems: 1 }),
			sshTarget: Type.Optional(Type.String({ description: "Trusted SSH alias or user@host. Remote execution requires /bin/zsh and an absolute program path. Remote cwd is /." })),
			timeoutSeconds: Type.Optional(Type.Number({ description: "Default 600, at most 3600." })),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			if (!ctx.hasUI) throw new Error("No user is present to approve a root command. Record the need and continue with other work.");
			const isRemote = Object.hasOwn(input, "sshTarget");
			try {
				const result = await useCredential(input.name, ctx, ["password"], signal, () => callHelper<ProcessResult>(isRemote ? "ssh-sudo" : "sudo", {
					...base(ctx), name: input.name, arguments: input.command, timeoutSeconds: input.timeoutSeconds,
					...(isRemote ? { sshTarget: input.sshTarget } : {}),
				}, signal));
				if (isRemote) {
					const remote = describeRemoteProcess(signal?.aborted ? undefined : result);
					return { content: [{ type: "text", text: remote.text }], details: { status: remote.status }, isError: remote.isError };
				}
				return { content: [{ type: "text", text: describeProcess(result) }], details: { status: result.status }, isError: result.status !== 0 };
			} catch (error) {
				if (!isRemote) throw error;
				if (error instanceof HelperError) {
					if (error.code === "unknown-command") throw new HelperError(error.code, "Rebuild the pi-credentials helper to use remote sudo (scripts/build.zsh). No local command was attempted.");
					if (!["aborted", "timeout", "cancelled", "ssh-sudo-interrupted", "ssh-sudo-failed", "helper-output", "helper-unavailable"].includes(error.code)) throw error;
				}
				return { content: [{ type: "text", text: remoteUncertainty }], details: {}, isError: true };
			}
		},
	});

	pi.registerTool({
		name: "cred_notarize",
		label: "Notarize",
		description: "Run xcrun notarytool with a registered app-specific password, which the helper supplies on standard input. Pass the notarytool arguments, including --apple-id and --team-id, without --password.",
		parameters: Type.Object({
			name: Type.String({ description: "Registered app-password credential." }),
			arguments: Type.Array(Type.String(), { description: "notarytool subcommand and arguments: submit, info, wait, log, or history.", minItems: 1 }),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			const result = await useCredential(input.name, ctx, ["app-password"], signal, () => callHelper<ProcessResult>("notarize", { ...base(ctx), ...input }, signal));
			return { content: [{ type: "text", text: describeProcess(result) }], details: { status: result.status }, isError: result.status !== 0 };
		},
	});

	pi.registerTool({
		name: "cred_env",
		label: "Write .env",
		description: "Write a .env file with the api-key and app-password credentials granted to this project, under each credential's variable name from cred_list. Git must ignore the file. You may create it but not read it.",
		parameters: Type.Object({
			path: Type.Optional(Type.String({ description: "File named .env or .env.<suffix>, relative to the session's working directory, or absolute below it. It must be inside the session's working directory and inside a Git work tree that ignores it. Start the session in the project folder or pass a path below it. Default .env." })),
			names: Type.Optional(Type.Array(Type.String(), { description: "Credentials to include. Default: every granted api-key and app-password." })),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			const result = await callHelper<EnvResult>("env", { ...base(ctx), ...input }, signal);
			const text = describeEnv(result);
			return { content: [{ type: "text", text }], details: result };
		},
	});

	pi.registerCommand("cred", {
		description: "Manage credentials that agents can use without seeing them",
		getArgumentCompletions: (argumentText) => completions(argumentText, cache),
		handler: async (argumentText, ctx) => {
			await ready;
			try {
				const message = await runCommand(argumentText, ctx, pi);
				if (message) ctx.ui.notify(message, "info");
			} catch (error) {
				ctx.ui.notify((error as Error).message, "error");
			} finally {
				await refresh(ctx.cwd).catch(() => undefined);
			}
		},
	});

	pi.registerCommand("project", {
		description: "Manage stable projects and approved repository membership",
		getArgumentCompletions: (argumentText) => completions(argumentText, cache, "project"),
		handler: async (argumentText, ctx) => {
			await ready;
			try {
				ctx.ui.notify(await runProjectCommand(argumentText, ctx), "info");
			} catch (error) {
				ctx.ui.notify((error as Error).message, "error");
			} finally {
				await refresh(ctx.cwd).catch(() => undefined);
			}
		},
	});

	pi.registerTool({
		name: "cred_list",
		label: "Credentials",
		description: "List registered credentials: name, kind, purpose, allowed hosts, and whether this project may use each one. Never returns values.",
		parameters: Type.Object({}, { additionalProperties: false }),
		async execute(_id, _input, _signal, _update, ctx) {
			const catalog = await refresh(ctx.cwd);
			const lines = catalog.credentials.map((listing) => `${listing.isGranted ? "usable" : "not granted"} · ${listing.name} · ${describeListing(listing, catalog)}`);
			const text = lines.length ? lines.join("\n") : "No credentials are registered.";
			return { content: [{ type: "text", text }], details: catalog };
		},
	});

	pi.registerTool({
		name: "cred_request",
		label: "Credential request",
		description: "Send an https request authenticated with a registered api-key credential. The helper adds the key; you never see it. Check cred_list first.",
		parameters: Type.Object({
			name: Type.String({ description: "Registered credential name." }),
			method: Type.String({ description: "HTTP method, such as GET or POST." }),
			url: Type.String({ description: "Absolute https URL on one of the credential's allowed hosts." }),
			headers: Type.Optional(Type.Record(Type.String(), Type.String())),
			body: Type.Optional(Type.String()),
			authHeader: Type.Optional(Type.String({ description: "Header for the key. Default Authorization." })),
			authPrefix: Type.Optional(Type.String({ description: "Text before the key. Default 'Bearer '. Use '' for raw keys." })),
			outputFile: Type.Optional(Type.String({ description: "Save response bytes to a new file, relative to the project or absolute. At most 100 MiB; existing paths and symlinks are refused. Only metadata returns." })),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			const { name, ...request } = input;
			const response = await useCredential(name, ctx, ["api-key"], signal, () => callHelper<HTTPResponse>("request", { ...base(ctx), name, request }, signal));
			if (request.outputFile !== undefined) {
				if (response.outputFile === undefined || response.byteCount === undefined) throw new Error("The helper did not confirm a saved file. Rebuild the helper before using outputFile.");
				const { status, contentType, outputFile, byteCount, redacted } = response;
				const text = [`HTTP ${status}${contentType ? ` · ${contentType}` : ""}`, `Saved ${byteCount} bytes to ${outputFile}.`].join("\n");
				return { content: [{ type: "text", text }], details: { status, contentType, outputFile, byteCount, redacted } };
			}
			{
				const notes = [response.isTruncated ? "Body truncated at 1 MB." : "", response.unavailable.length ? `Could not check output for: ${response.unavailable.join(", ")}.` : ""].filter(Boolean);
				const text = [`HTTP ${response.status}${response.contentType ? ` · ${response.contentType}` : ""}`, ...notes, "", response.body].join("\n");
				return { content: [{ type: "text", text }], details: { status: response.status, redacted: response.redacted } };
			}
		},
	});

	pi.events.on("ask-user-question:secret", (payload) => {
		const { handle, value } = (payload ?? {}) as { handle?: unknown; value?: unknown };
		if (typeof handle === "string" && typeof value === "string") secretHandles.set(handle, value);
	});

	pi.registerTool({
		name: "cred_ask",
		label: "Ask for a credential",
		description: "Ask the user to enter a new secret. The value goes straight to Keychain and never returns to you. Returns the stored credential name.",
		parameters: Type.Object({
			name: Type.String({ description: "Name to store it under: letters, digits, '-', '_', '.'" }),
			reason: Type.String({ description: "Why the task needs it, shown to the user." }),
			kind: Type.Union(kinds.map((kind) => Type.Literal(kind))),
			description: Type.String({ description: "What the credential is for, kept in the catalog." }),
			hosts: Type.Optional(Type.Array(Type.String(), { description: "Allowed hosts for an api-key." })),
			secret: Type.Optional(Type.String({ description: "A {{secret:…}} handle from ask_user_question with secure: true. Saves that value instead of asking again." })),
		}, { additionalProperties: false }),
		async execute(_id, input, signal, _update, ctx) {
			if (!ctx.hasUI) throw new Error("No user is present to enter a credential. Record the need and continue with other work.");
			if (!input.description.trim()) throw new Error("Give a description of what the credential is for.");
			if (input.secret !== undefined && !secretHandles.has(input.secret)) throw new Error("Unknown or already used secret handle. If cred_ask already saved it, use that credential; otherwise ask the user again with ask_user_question secure: true.");
			const catalog = await refresh(ctx.cwd);
			const value = input.secret !== undefined
				? secretHandles.get(input.secret)
				: await ctx.ui.input(`${input.reason} · value for ${input.name} (${input.kind})`, "Paste the secret, or press Escape to decline", { signal });
			if (!value) throw new Error("The user declined to enter the credential.");
			const grant = await chooseAddGrant(input.name, catalog, ctx, signal);
			if (!grant) throw new Error("The user declined to store the credential.");
			if (input.secret !== undefined) secretHandles.delete(input.secret);
			let granted: string | undefined;
			try {
				({ granted } = await callHelper<{ granted?: string }>("add", { name: input.name, value, kind: input.kind, description: input.description.trim(), hosts: input.hosts ?? [], cwd: ctx.cwd, ...grant }));
			} catch (error) {
				if (input.secret !== undefined) secretHandles.set(input.secret, value);
				throw error;
			}
			await refresh(ctx.cwd);
			const text = granted ? describeGrantedStore(input.name, granted, catalog) : `Stored as ${input.name}. It is not granted yet; ask the user to run /cred grant ${input.name} <scope>, or call cred_request and accept the grant prompt.`;
			return { content: [{ type: "text", text }], details: { name: input.name, granted } };
		},
	});

	pi.on("tool_result", async (event) => {
		await ready;
		const withheld = (reason: string) => ({ content: [{ type: "text" as const, text: `pi-credentials withheld this output because ${reason}` }], structuredContent: undefined, details: {}, isError: true });
		try {
			const parts = event.content ?? [];
			const texts = parts.filter((part) => part.type === "text").map((part) => part.text);
			const serialize = (value: unknown) => value === undefined ? undefined : JSON.stringify(value);
			const structured = serialize(event.structuredContent);
			const details = serialize(event.details);
			const pieces = [...texts, structured ?? "", details ?? ""];
			const result = await redactPieces(pieces);
			if (!result) return undefined;
			const redacted = result.pieces;
			let index = 0;
			const content = parts.map((part) => part.type === "text" ? { ...part, text: redacted[index++] } : part);
			if (result.unavailable.length) return withheld(`it could not check this output for ${result.unavailable.join(", ")}. Unlock the Keychain, or delete those credentials.`);
			const parse = (text: string | undefined, original: string | undefined) => original === undefined ? undefined : JSON.parse(text ?? "");
			let structuredContent: unknown;
			let parsedDetails: unknown;
			try {
				structuredContent = parse(redacted[index], structured);
				parsedDetails = parse(redacted[index + 1], details);
			} catch {
				return withheld("redaction broke its structured output.");
			}
			return { content, structuredContent: structuredContent as typeof event.structuredContent, details: parsedDetails };
		} catch (error) {
			return withheld(`redaction failed: ${describeCheckFailure(error)}`);
		}
	});
}
