#!/usr/bin/env node
/**
 * Run the complete stable-built net10 test assembly on an exact runtime.
 *
 * This qualifies runtime execution, not net11 target compilation or a NuGet release.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { cleanDotnetEnv, verifySdk } from "./release_smoke.ts";
import { findDescendant, parseXml } from "./xml_util.ts";

const EXACT_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;

export interface SuiteCounts {
  total: number;
  executed: number;
  passed: number;
  failed: number;
  notExecuted: number;
}

export function validateRuntime(info: Record<string, unknown>, runtime: string): void {
  const expected: Record<string, string> = {
    "runtime-framework": `.NET ${runtime}`,
    "arch-process": "X64",
    "target-framework": ".NETCoreApp,Version=v10.0",
  };
  for (const [key, value] of Object.entries(expected)) {
    if (info[key] !== value) {
      throw new Error(`Test process runtime/architecture/target mismatch: ${JSON.stringify(info)}`);
    }
  }
}

function parseNonNegativeInt(raw: string | undefined): number {
  if (raw === undefined || !/^-?[0-9]+$/.test(raw)) {
    return -1;
  }
  return Number.parseInt(raw, 10);
}

export function validateReport(reportPath: string): SuiteCounts {
  const root = parseXml(readFileSync(reportPath, "utf8"));
  const counters = findDescendant(root, "Counters");
  if (!counters) {
    throw new Error("Full suite report has no counters");
  }
  const counts: SuiteCounts = {
    total: parseNonNegativeInt(counters.attributes.get("total")),
    executed: parseNonNegativeInt(counters.attributes.get("executed")),
    passed: parseNonNegativeInt(counters.attributes.get("passed")),
    failed: parseNonNegativeInt(counters.attributes.get("failed")),
    notExecuted: parseNonNegativeInt(counters.attributes.get("notExecuted")),
  };
  const values = Object.values(counts);
  if (
    Math.min(...values) < 0 ||
    counts.executed === 0 ||
    counts.failed !== 0 ||
    counts.passed !== counts.executed ||
    counts.total !== counts.executed + counts.notExecuted
  ) {
    throw new Error(`Full suite report is empty, failed or inconsistent: ${JSON.stringify(counts)}`);
  }
  return counts;
}

function isRegularFile(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

const USAGE = `Usage: node scripts/rc_full_tests.ts --dotnet <path> --sdk-version <v> --runtime-version <v> --commit <sha> --output <dir>

Run the complete stable-built net10 test assembly on an exact runtime.

Options:
  --dotnet <path>            Absolute path to dotnet executable (required)
  --sdk-version <v>          Exact SDK version (required)
  --runtime-version <v>      Exact runtime version (required)
  --commit <sha>             Full 40-char lowercase commit SHA (required)
  --output <dir>             Output directory for evidence (required)
  -h, --help                 Show this help message and exit
`;

function failArg(message: string): never {
  process.stderr.write(`error: ${message}\n`);
  process.exit(2);
}

function main(argv: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: false,
      strict: true,
      options: {
        dotnet: { type: "string" },
        "sdk-version": { type: "string" },
        "runtime-version": { type: "string" },
        commit: { type: "string" },
        output: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (error) {
    failArg(error instanceof Error ? error.message : String(error));
  }

  if (parsed.values.help) {
    process.stdout.write(USAGE);
    process.exit(0);
  }

  const dotnetArg = parsed.values.dotnet;
  const sdkVersion = parsed.values["sdk-version"];
  const runtimeVersion = parsed.values["runtime-version"];
  const commitArg = parsed.values.commit;
  const outputArg = parsed.values.output;

  if (!dotnetArg || !sdkVersion || !runtimeVersion || !commitArg || !outputArg) {
    failArg("--dotnet, --sdk-version, --runtime-version, --commit, and --output are required");
  }
  if (!path.isAbsolute(dotnetArg) || !isRegularFile(dotnetArg)) {
    failArg("--dotnet must be an existing absolute executable");
  }
  for (const ver of [sdkVersion, runtimeVersion]) {
    if (!EXACT_VERSION_RE.test(ver)) {
      failArg("SDK/runtime versions must be exact");
    }
  }

  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  if (!COMMIT_RE.test(commitArg) || commit !== commitArg) {
    failArg("Checkout/source SHA mismatch");
  }
  execFileSync("git", ["diff", "--exit-code", "HEAD"], { cwd: root, stdio: "inherit" });

  const assembly = path.join(root, "tests", "HeroCrypt.Tests", "bin", "Release", "net10.0", "HeroCrypt.Tests.dll");
  const library = path.join(path.dirname(assembly), "HeroCrypt.dll");
  const output = path.resolve(outputArg);
  mkdirSync(output, { recursive: true });

  // Refuse stale result files instead of letting a previous success satisfy this run.
  const report = path.join(output, "full-suite.trx");
  if (existsSync(report)) {
    failArg("Output already contains a test report; use a fresh output directory");
  }

  const dotnet = realpathSync(dotnetArg);
  const env = cleanDotnetEnv(process.env, dotnet);

  const temporary = mkdtempSync(path.join(os.tmpdir(), "herocrypt-full-tests-"));
  try {
    writeFileSync(
      path.join(temporary, "global.json"),
      JSON.stringify({
        sdk: {
          version: sdkVersion,
          rollForward: "disable",
          allowPrerelease: sdkVersion.includes("-"),
        },
      }),
      "utf8",
    );
    verifySdk(dotnet, temporary, env, sdkVersion);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }

  const command = [
    dotnet,
    "exec",
    "--fx-version",
    runtimeVersion,
    "--roll-forward",
    "Disable",
    assembly,
  ];
  const infoText = execFileSync(command[0], [...command.slice(1), "-assemblyInfo"], {
    cwd: root,
    env,
    encoding: "utf8",
  });
  const info = JSON.parse(infoText) as Record<string, unknown>;
  validateRuntime(info, runtimeVersion);

  const tree = execFileSync("git", ["rev-parse", "HEAD^{tree}"], { cwd: root, encoding: "utf8" }).trim();
  const identity = {
    source_sha: commit,
    tree,
    sdk: sdkVersion,
    runtime: info,
    dotnet,
    os: `${os.type()}-${os.release()}-${os.arch()}`,
    rid: process.platform === "linux" ? "linux-x64" : process.platform,
    assembly_sha256: createHash("sha256").update(readFileSync(assembly)).digest("hex"),
    library_sha256: createHash("sha256").update(readFileSync(library)).digest("hex"),
    scope: "Complete net10-compiled suite on exact runtime; not net11 compilation or package publication",
  };
  const identityJson = JSON.stringify(identity, null, 2);
  writeFileSync(path.join(output, "identity.json"), identityJson, "utf8");
  process.stdout.write(`${identityJson}\n`);

  // No test filter: execute every test exposed by this assembly with its existing skip policy.
  const logPath = path.join(output, "full-suite.log");
  const logFd = openSync(logPath, "w");
  let result;
  try {
    result = spawnSync(command[0], [...command.slice(1), "-noColor", "-result-trx", report], {
      cwd: root,
      env,
      stdio: ["ignore", logFd, logFd],
    });
  } finally {
    closeSync(logFd);
  }
  process.stdout.write(readFileSync(logPath, "utf8"));
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
  const counts = validateReport(report);
  process.stdout.write(`Verified full suite counters: ${JSON.stringify(counts)}\n`);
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
