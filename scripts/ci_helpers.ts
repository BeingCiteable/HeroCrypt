#!/usr/bin/env node
/**
 * CI workflow helpers replacing inline script blocks in .github/workflows/ci.yml.
 *
 * Uses only the Node.js standard library.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parseXml } from "./xml_util.ts";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

function parseStrictInt(raw: string | undefined, name: string): number {
  if (raw === undefined || !/^-?[0-9]+$/.test(raw)) {
    throw new Error(`Cobertura report contains invalid ${name}`);
  }
  return Number.parseInt(raw, 10);
}

export function verifyCoverage(resultsDir: string, summaryPath: string): void {
  const entries = readdirSync(resultsDir).filter(
    (name) => name.startsWith("coverage.cobertura") && name.endsWith(".xml"),
  );
  if (entries.length !== 1) {
    throw new Error(`Expected one Cobertura report, found ${entries.length}`);
  }

  const coverage = parseXml(readFileSync(path.join(resultsDir, entries[0]), "utf8"));
  if (coverage.tag !== "coverage") {
    throw new Error("Cobertura report has no coverage root element");
  }

  const valid = parseStrictInt(coverage.attributes.get("lines-valid"), "lines-valid");
  const covered = parseStrictInt(coverage.attributes.get("lines-covered"), "lines-covered");
  const rateRaw = coverage.attributes.get("line-rate");
  const rate = rateRaw !== undefined && rateRaw.trim() !== "" ? Number(rateRaw) : Number.NaN;

  if (valid <= 0 || covered < 0 || covered > valid || !Number.isFinite(rate) || rate < 0 || rate > 1) {
    throw new Error("Cobertura report contains invalid coverage totals");
  }

  const formattedCovered = covered.toLocaleString("en-US");
  const formattedValid = valid.toLocaleString("en-US");
  const formattedRate = `${(rate * 100).toFixed(1)}%`;
  const summary =
    `## Test coverage\n\n` +
    `${formattedCovered} of ${formattedValid} lines covered (${formattedRate}).\n` +
    `The Cobertura report is available in the Linux .NET 10 test artifact.\n`;
  appendFileSync(summaryPath, summary, "utf8");
}

export interface ConsumerIdentityOptions {
  packagesDir: string;
  evidenceDir: string;
  rid: string;
  scope: string;
  env?: NodeJS.ProcessEnv;
}

export function writeConsumerIdentity(options: ConsumerIdentityOptions): Record<string, unknown> {
  const env = options.env ?? process.env;
  const releaseVersion = env.RELEASE_VERSION;
  const githubEnv = env.GITHUB_ENV;
  if (!releaseVersion) {
    throw new Error("RELEASE_VERSION environment variable is required");
  }
  if (!githubEnv) {
    throw new Error("GITHUB_ENV environment variable is required");
  }

  const packagePath = path.join(options.packagesDir, `HeroCrypt.${releaseVersion}.nupkg`);
  const digest = createHash("sha256").update(readFileSync(packagePath)).digest("hex");
  const tree = execFileSync("git", ["rev-parse", "HEAD^{tree}"], { encoding: "utf8" }).trim();

  const keys = [
    "GITHUB_SHA",
    "GITHUB_REF",
    "GITHUB_EVENT_NAME",
    "PR_HEAD_SHA",
    "PR_BASE_SHA",
    "RC_SDK",
    "RC_RUNTIME",
    "RELEASE_VERSION",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
  ] as const;

  const record: Record<string, unknown> = {};
  for (const key of keys) {
    record[key] = env[key] ?? null;
  }
  record.package_id = "HeroCrypt";
  record.package_sha256 = digest;
  record.tree = tree;
  record.os = `${os.type()}-${os.release()}-${os.arch()}`;
  record.rid = options.rid;
  record.scope = options.scope;

  mkdirSync(options.evidenceDir, { recursive: true });
  const serialized = JSON.stringify(record, null, 2);
  writeFileSync(path.join(options.evidenceDir, "identity.json"), serialized, "utf8");
  appendFileSync(githubEnv, `PACKAGE_SHA256=${digest}\n`, "utf8");
  process.stdout.write(`${serialized}\n`);
  return record;
}

function findExecutableOnPath(name: string): string {
  const pathValue = process.env.PATH ?? process.env.Path ?? "";
  const dirs = pathValue.split(path.delimiter).filter(Boolean);
  const candidates = process.platform === "win32" ? [`${name}.exe`, name] : [name];
  for (const dir of dirs) {
    for (const candidate of candidates) {
      const full = path.join(dir, candidate);
      try {
        if (statSync(full).isFile()) {
          return realpathSync(full);
        }
      } catch {
        // Keep searching PATH
      }
    }
  }
  throw new Error(`Executable not found on PATH: ${name}`);
}

export interface RunWindowsConsumerOptions {
  packagesDir: string;
  evidenceDir: string;
  version: string;
  commit: string;
  sha256: string;
  framework: string;
  sdkVersion: string;
  runtimeVersion: string;
  rid: string;
  verifyExecution: boolean;
  runnerTemp: string;
}

export function runWindowsConsumer(options: RunWindowsConsumerOptions): void {
  const dotnet = findExecutableOnPath("dotnet");
  const info = execFileSync(dotnet, ["--info"], {
    cwd: options.runnerTemp,
    encoding: "utf8",
  });

  mkdirSync(options.evidenceDir, { recursive: true });
  writeFileSync(path.join(options.evidenceDir, "toolchain.log"), info, "utf8");
  process.stdout.write(info);

  const escapedRid = options.rid.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (!new RegExp(`^\\s*RID:\\s*${escapedRid}\\s*$`, "m").test(info)) {
    throw new Error(`Expected ${options.rid} SDK host RID`);
  }

  const smokeScript = path.join(SCRIPT_DIR, "release_smoke.ts");
  const args = [
    smokeScript,
    options.packagesDir,
    "--version",
    options.version,
    "--commit",
    options.commit,
    "--sha256",
    options.sha256,
    "--framework",
    options.framework,
    "--dotnet",
    dotnet,
    "--sdk-version",
    options.sdkVersion,
    "--runtime-version",
    options.runtimeVersion,
  ];
  if (options.verifyExecution) {
    args.push("--verify-execution");
  }

  const jitLogPath = path.join(options.evidenceDir, "jit.log");
  const logFd = openSync(jitLogPath, "w");
  let result;
  try {
    result = spawnSync(process.execPath, args, {
      stdio: ["ignore", logFd, logFd],
    });
  } finally {
    closeSync(logFd);
  }
  process.stdout.write(readFileSync(jitLogPath, "utf8"));
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

const USAGE = `Usage: node scripts/ci_helpers.ts <command> [options]

CI workflow helpers replacing inline script blocks in .github/workflows/ci.yml.

Commands:
  verify-coverage [--results-dir <dir>]
  write-consumer-identity --packages-dir <dir> --evidence-dir <dir> --rid <rid> --scope <text>
  run-windows-consumer --packages-dir <dir> --evidence-dir <dir> --version <v> --commit <sha> --sha256 <hex> --framework <tfm> --sdk-version <v> --runtime-version <v> --rid <rid> [--verify-execution]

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
    if (command === "verify-coverage") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: false,
        strict: true,
        options: {
          "results-dir": { type: "string", default: "TestResults" },
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      const summaryPath = process.env.GITHUB_STEP_SUMMARY;
      if (!summaryPath) {
        throw new Error("GITHUB_STEP_SUMMARY environment variable is required");
      }
      verifyCoverage(parsed.values["results-dir"] ?? "TestResults", summaryPath);
    } else if (command === "write-consumer-identity") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: false,
        strict: true,
        options: {
          "packages-dir": { type: "string" },
          "evidence-dir": { type: "string" },
          rid: { type: "string" },
          scope: { type: "string" },
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      const packagesDir = parsed.values["packages-dir"];
      const evidenceDir = parsed.values["evidence-dir"];
      const rid = parsed.values.rid;
      const scope = parsed.values.scope;
      if (!packagesDir || !evidenceDir || !rid || !scope) {
        throw new Error(
          "write-consumer-identity requires --packages-dir, --evidence-dir, --rid, and --scope",
        );
      }
      writeConsumerIdentity({ packagesDir, evidenceDir, rid, scope });
    } else if (command === "run-windows-consumer") {
      const parsed = parseArgs({
        args: rest,
        allowPositionals: false,
        strict: true,
        options: {
          "packages-dir": { type: "string" },
          "evidence-dir": { type: "string" },
          version: { type: "string" },
          commit: { type: "string" },
          sha256: { type: "string" },
          framework: { type: "string" },
          "sdk-version": { type: "string" },
          "runtime-version": { type: "string" },
          rid: { type: "string" },
          "verify-execution": { type: "boolean", default: false },
          help: { type: "boolean", short: "h" },
        },
      });
      if (parsed.values.help) {
        process.stdout.write(USAGE);
        process.exit(0);
      }
      const packagesDir = parsed.values["packages-dir"];
      const evidenceDir = parsed.values["evidence-dir"];
      const version = parsed.values.version;
      const commit = parsed.values.commit;
      const sha256 = parsed.values.sha256;
      const framework = parsed.values.framework;
      const sdkVersion = parsed.values["sdk-version"];
      const runtimeVersion = parsed.values["runtime-version"];
      const rid = parsed.values.rid;
      const runnerTemp = process.env.RUNNER_TEMP;
      if (
        !packagesDir ||
        !evidenceDir ||
        !version ||
        !commit ||
        !sha256 ||
        !framework ||
        !sdkVersion ||
        !runtimeVersion ||
        !rid ||
        !runnerTemp
      ) {
        throw new Error(
          "run-windows-consumer requires --packages-dir, --evidence-dir, --version, --commit, --sha256, --framework, --sdk-version, --runtime-version, --rid, and RUNNER_TEMP",
        );
      }
      runWindowsConsumer({
        packagesDir,
        evidenceDir,
        version,
        commit,
        sha256,
        framework,
        sdkVersion,
        runtimeVersion,
        rid,
        verifyExecution: parsed.values["verify-execution"] ?? false,
        runnerTemp,
      });
    } else {
      throw new Error(`Unknown command: ${command}`);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`CI helper failed: ${message}\n`);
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
