#!/usr/bin/env node
/**
 * Validate release package provenance, required payloads, and rebuild equivalence.
 *
 * Uses only the Node.js standard library. Container metadata/timestamps are excluded
 * from rebuild comparisons; every shipped payload byte (including nuspec) must match.
 */
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  findAllDescendants,
  findChild,
  findChildText,
  findPathText,
  parseXml,
} from "./xml_util.ts";
import { readZipArchive } from "./zip_util.ts";

export const FRAMEWORKS: ReadonlySet<string> = new Set([
  "netstandard2.0",
  "netstandard2.1",
  "net8.0",
  "net9.0",
  "net10.0",
  "net11.0",
]);

export const DOCUMENTS = [
  "README.md",
  "LICENSE",
  "THIRD-PARTY-NOTICES.md",
  "SECURITY.md",
  "PRODUCTION_READINESS.md",
] as const;

const COMMIT_RE = /^[0-9a-f]{40}$/;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const CONTAINER_METADATA_FILES = new Set(["[Content_Types].xml", "_rels/.rels"]);
const CORE_PROPERTIES_PREFIX = "package/services/metadata/core-properties/";

export function readArchive(archivePath: string): Map<string, Buffer> {
  return readZipArchive(archivePath);
}

export function validatePackage(
  packagePath: string,
  version: string,
  commit: string,
  repository: string,
  sourceRoot: string,
): void {
  if (!COMMIT_RE.test(commit)) {
    throw new Error("Expected a full lowercase source commit SHA");
  }
  if (!VERSION_RE.test(version)) {
    throw new Error("Invalid version");
  }
  const symbols = path.extname(packagePath) === ".snupkg";
  const expectedName = `HeroCrypt.${version}.${symbols ? "snupkg" : "nupkg"}`;
  const actualName = path.basename(packagePath);
  if (actualName !== expectedName) {
    throw new Error(`Unexpected package filename: ${actualName}`);
  }

  const files = readArchive(packagePath);
  const nuspecs = [...files.keys()].filter((name) => name.endsWith(".nuspec"));
  if (nuspecs.length !== 1 || nuspecs[0] !== "HeroCrypt.nuspec") {
    throw new Error("Expected exactly HeroCrypt.nuspec");
  }

  let root;
  try {
    root = parseXml(files.get("HeroCrypt.nuspec")!);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Invalid nuspec XML: ${detail}`);
  }

  const metadata = findChild(root, "metadata");
  if (!metadata) {
    throw new Error("Missing package metadata");
  }

  // Bouncy Castle is an independent test oracle, never a production dependency.
  for (const dependency of findAllDescendants(metadata, "dependency")) {
    const depId = dependency.attributes.get("id") ?? "";
    if (depId.toLowerCase().includes("bouncycastle")) {
      throw new Error("Bouncy Castle must not be a runtime package dependency");
    }
  }
  for (const name of files.keys()) {
    if (
      path.posix.basename(name).toLowerCase().includes("bouncycastle") &&
      name.toLowerCase().endsWith(".dll")
    ) {
      throw new Error("Bouncy Castle must not be embedded in the release package");
    }
  }

  for (const [key, expected] of [
    ["id", "HeroCrypt"],
    ["version", version],
  ] as const) {
    if (findChildText(metadata, key) !== expected) {
      throw new Error(`Package ${key} does not match ${expected}`);
    }
  }

  const repo = findChild(metadata, "repository");
  if (
    !repo ||
    repo.attributes.get("type") !== "git" ||
    repo.attributes.get("url") !== repository ||
    repo.attributes.get("commit") !== commit
  ) {
    throw new Error("Package repository provenance does not match the verified source SHA");
  }

  const required = new Set<string>();
  for (const tfm of FRAMEWORKS) {
    for (const suffix of symbols ? (["pdb"] as const) : (["dll", "xml"] as const)) {
      required.add(`lib/${tfm}/HeroCrypt.${suffix}`);
    }
  }

  if (!symbols) {
    for (const doc of DOCUMENTS) {
      required.add(doc);
    }
    const licenseNode = findChild(metadata, "license");
    if (
      !licenseNode ||
      licenseNode.attributes.get("type") !== "expression" ||
      licenseNode.text !== "Apache-2.0"
    ) {
      throw new Error("Expected the declared Apache-2.0 license expression");
    }
    if (findChildText(metadata, "readme") !== "README.md") {
      throw new Error("Expected README.md package readme metadata");
    }
  }

  const missing = [...required].filter((name) => !files.has(name)).sort();
  if (missing.length > 0) {
    throw new Error(`Missing required files: ${JSON.stringify(missing)}`);
  }

  const actualFrameworks = new Set<string>();
  for (const name of files.keys()) {
    if (name.startsWith("lib/")) {
      const parts = name.split("/");
      if (parts.length >= 3) {
        actualFrameworks.add(parts[1]);
      }
    }
  }
  const frameworksMatch =
    actualFrameworks.size === FRAMEWORKS.size &&
    [...actualFrameworks].every((tfm) => FRAMEWORKS.has(tfm));
  if (!frameworksMatch) {
    throw new Error(`Unexpected framework set: ${JSON.stringify([...actualFrameworks].sort())}`);
  }

  for (const name of required) {
    const content = files.get(name)!;
    if (content.length === 0) {
      throw new Error(`Required file is empty: ${name}`);
    }
    if (name.endsWith(".dll") && (content.length < 2 || content[0] !== 0x4d || content[1] !== 0x5a)) {
      throw new Error(`Invalid assembly header: ${name}`);
    }
    if (
      name.endsWith(".pdb") &&
      (content.length < 4 ||
        content[0] !== 0x42 ||
        content[1] !== 0x53 ||
        content[2] !== 0x4a ||
        content[3] !== 0x42)
    ) {
      throw new Error(`Invalid portable PDB header: ${name}`);
    }
    if (name.endsWith(".xml")) {
      let doc;
      try {
        doc = parseXml(content);
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(`Invalid documentation XML: ${name}: ${detail}`);
      }
      if (doc.tag !== "doc" || findPathText(doc, ["assembly", "name"]) !== "HeroCrypt") {
        throw new Error(`Invalid assembly documentation: ${name}`);
      }
    }
  }

  if (!symbols) {
    for (const name of DOCUMENTS) {
      const expectedBytes = readFileSync(path.join(sourceRoot, name));
      if (!files.get(name)!.equals(expectedBytes)) {
        throw new Error(`Package document differs from source: ${name}`);
      }
    }
  }
}

export function comparePackages(first: string, second: string): void {
  function extractPayload(archivePath: string): Map<string, Buffer> {
    const payload = new Map<string, Buffer>();
    for (const [name, data] of readArchive(archivePath)) {
      if (!CONTAINER_METADATA_FILES.has(name) && !name.startsWith(CORE_PROPERTIES_PREFIX)) {
        payload.set(name, data);
      }
    }
    return payload;
  }

  const left = extractPayload(first);
  const right = extractPayload(second);
  const allKeys = new Set<string>([...left.keys(), ...right.keys()]);
  const differences: string[] = [];
  for (const name of allKeys) {
    const l = left.get(name);
    const r = right.get(name);
    if (!l || !r || !l.equals(r)) {
      differences.push(name);
    }
  }
  differences.sort();
  if (differences.length > 0) {
    throw new Error(`Package payload is not reproducible: ${JSON.stringify(differences)}`);
  }
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function releaseNotesSection(
  changelog: string,
  version: string,
  repository: string,
  commit: string,
): string {
  const normalized = changelog.replaceAll("\r\n", "\n");
  const headingRe = new RegExp(`^## \\[${escapeRegExp(version)}\\] - .+$`, "m");
  const heading = headingRe.exec(normalized);
  if (!heading) {
    throw new Error("Prepared release notes are missing");
  }
  const rest = normalized.slice(heading.index + heading[0].length);
  const section = rest.split(/^## /m, 1)[0].trim();
  if (!section) {
    throw new Error("Prepared release notes are empty");
  }
  return section.replace(
    /\]\(((?:docs\/[^)]+)|(?:SECURITY\.md|PRODUCTION_READINESS\.md)(?:#[^)]*)?)\)/g,
    (_full, target: string) => `](https://github.com/${repository}/blob/${commit}/${target})`,
  );
}

const USAGE = `Usage: node scripts/release_validation.ts <command> [options]

Validate release package provenance, required payloads, and rebuild equivalence.

Commands:
  validate <packages...> --version <v> --commit <sha> --repository <url> [--source-root <dir>]
  compare <first> <second>
  release-notes --changelog <path> --version <v> --repository <owner/repo> --commit <sha> --auto-notes <path> --footer <path> --output <path>

Options:
  -h, --help    Show this help message and exit
`;

function main(argv: string[]): void {
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    process.stdout.write(USAGE);
    process.exit(0);
  }

  const command = argv[0];
  const rest = argv.slice(1);

  try {
    if (command === "validate") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: true,
        strict: true,
        options: {
          version: { type: "string" },
          commit: { type: "string" },
          repository: { type: "string" },
          "source-root": { type: "string", default: "." },
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      if (
        parsed.positionals.length === 0 ||
        !parsed.values.version ||
        !parsed.values.commit ||
        !parsed.values.repository
      ) {
        throw new Error("validate requires <packages...>, --version, --commit, and --repository");
      }
      for (const pkg of parsed.positionals) {
        validatePackage(
          pkg,
          parsed.values.version,
          parsed.values.commit,
          parsed.values.repository,
          parsed.values["source-root"] ?? ".",
        );
        process.stdout.write(`Verified identity, provenance and payloads: ${path.basename(pkg)}\n`);
      }
    } else if (command === "compare") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: true,
        strict: true,
        options: {
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      if (parsed.positionals.length !== 2) {
        throw new Error("compare requires exactly two package paths");
      }
      const [first, second] = parsed.positionals;
      comparePackages(first, second);
      process.stdout.write(`Verified reproducible payload: ${path.basename(first)}\n`);
    } else if (command === "release-notes") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: false,
        strict: true,
        options: {
          changelog: { type: "string" },
          version: { type: "string" },
          repository: { type: "string" },
          commit: { type: "string" },
          "auto-notes": { type: "string" },
          footer: { type: "string" },
          output: { type: "string" },
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      const { changelog, version, repository, commit, output } = parsed.values;
      const autoNotesPath = parsed.values["auto-notes"];
      const footerPath = parsed.values.footer;
      if (!changelog || !version || !repository || !commit || !autoNotesPath || !footerPath || !output) {
        throw new Error(
          "release-notes requires --changelog, --version, --repository, --commit, --auto-notes, --footer, and --output",
        );
      }
      const section = releaseNotesSection(readFileSync(changelog, "utf8"), version, repository, commit);
      const autoNotes = readFileSync(autoNotesPath, "utf8");
      const footer = readFileSync(footerPath, "utf8");
      writeFileSync(output, `${section}\n\n${autoNotes}${footer}`, "utf8");
    } else {
      throw new Error(`Unknown command: ${command}`);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`Release validation failed: ${message}\n`);
    process.exit(1);
  }
}

function isMainModule(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return path.resolve(entry) === path.resolve(fileURLToPath(metaUrl));
  }
}

if (isMainModule(import.meta.url)) {
  main(process.argv.slice(2));
}
