#!/usr/bin/env node
/**
 * Compile original library/test TFMs with an exact SDK in a disposable source copy.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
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
import { validateReport, validateRuntime } from "./rc_full_tests.ts";
import { cleanDotnetEnv, verifySdk } from "./release_smoke.ts";
import { extractZipBuffer } from "./zip_util.ts";

const EXACT_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const FORBIDDEN_COMPILER_ENV = [
  "MSBuildSDKsPath",
  "MSBUILD_EXE_PATH",
  "MSBuildExtensionsPath",
  "CscToolPath",
  "CscToolExe",
  "RoslynTargetsPath",
] as const;

export function selectSdk(root: string, version: string): void {
  const globalJsonPath = path.join(root, "global.json");
  const config = JSON.parse(readFileSync(globalJsonPath, "utf8")) as Record<string, unknown>;
  config.sdk = {
    version,
    rollForward: "disable",
    allowPrerelease: version.includes("-"),
  };
  writeFileSync(globalJsonPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
}

function walkFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export function lockHashes(root: string): Record<string, string> {
  const files = walkFiles(root)
    .filter((file) => path.basename(file) === "packages.lock.json")
    .sort();
  const hashes: Record<string, string> = {};
  for (const file of files) {
    const rel = path.relative(root, file);
    hashes[rel] = createHash("sha256").update(readFileSync(file)).digest("hex");
  }
  return hashes;
}

export function verifyLocks(root: string, before: Record<string, string>): void {
  const beforeKeys = Object.keys(before);
  if (beforeKeys.length === 0) {
    throw new Error("Lock files changed or missing during compiler validation");
  }
  const after = lockHashes(root);
  const afterKeys = Object.keys(after);
  if (
    beforeKeys.length !== afterKeys.length ||
    !beforeKeys.every((key) => after[key] === before[key])
  ) {
    throw new Error("Lock files changed or missing during compiler validation");
  }
}

export function compileCommands(dotnet: string, commit: string): string[][] {
  const tests = "tests/HeroCrypt.Tests/HeroCrypt.Tests.csproj";
  return [
    [
      dotnet,
      "restore",
      tests,
      "--locked-mode",
      "-p:NuGetAudit=true",
      "-p:NuGetAuditMode=all",
      "-p:TreatWarningsAsErrors=true",
    ],
    ...[
      "src/HeroCrypt/HeroCrypt.csproj",
      tests,
    ].map((project) => [
      dotnet,
      "build",
      project,
      "--configuration",
      "Release",
      "--no-restore",
      `-p:SourceRevisionId=${commit}`,
      "-p:UseSharedCompilation=false",
      "--verbosity",
      "normal",
    ]),
  ];
}

function stripExtension(filePath: string): string {
  const ext = path.extname(filePath);
  return ext ? filePath.slice(0, -ext.length) : filePath;
}

export function compilerInvocations(log: string, compilerPath: string): string[] {
  const entries = [compilerPath, stripExtension(compilerPath)];
  const lines = log
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(
      (line) =>
        line.includes(" /out:") &&
        entries.some((entry) => line.includes(`${entry} `) || line.includes(`${entry}" `)),
    );
  if (lines.length === 0) {
    throw new Error("Build log does not prove expected compiler invocation");
  }
  return lines;
}

function isRegularFile(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

const USAGE = `Usage: node scripts/rc_compile_tests.ts --dotnet <path> --sdk-version <v> --runtime-version <v> --commit <sha> --output <dir>

Compile original library/test TFMs with an exact SDK in a disposable source copy.

Options:
  --dotnet <path>            Absolute path to dotnet executable (required)
  --sdk-version <v>          Exact SDK version (required)
  --runtime-version <v>      Exact runtime version (required)
  --commit <sha>             Full 40-char lowercase commit SHA (required)
  --output <dir>             Fresh output directory for evidence (required)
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
  const git = (...gitArgs: string[]): string =>
    execFileSync("git", gitArgs, { cwd: root, encoding: "utf8" }).trim();

  if (!COMMIT_RE.test(commitArg) || git("rev-parse", "HEAD") !== commitArg) {
    failArg("Checkout/source SHA mismatch");
  }
  execFileSync("git", ["diff", "--exit-code", "HEAD"], { cwd: root, stdio: "inherit" });

  const output = path.resolve(outputArg);
  if (existsSync(output)) {
    failArg("Use a fresh output directory");
  }
  mkdirSync(output, { recursive: true });

  const dotnet = realpathSync(dotnetArg);
  const envKeysUpper = new Set(Object.keys(process.env).map((key) => key.toUpperCase()));
  for (const key of FORBIDDEN_COMPILER_ENV) {
    if (envKeysUpper.has(key.toUpperCase())) {
      failArg(`Compiler environment override is not allowed: ${key}`);
    }
  }
  const env = cleanDotnetEnv(process.env, dotnet);

  const identity: Record<string, unknown> = {
    source_sha: commitArg,
    tree: git("rev-parse", "HEAD^{tree}"),
    sdk: sdkVersion,
    runtime: runtimeVersion,
    dotnet,
    commands: [] as Array<{ command: string[]; exit_code: number | null }>,
    os: `${os.type()}-${os.release()}-${os.arch()}`,
    scope: "Exact SDK compilation of original library/test TFMs; net10 full suite execution; no package publication",
  };

  const record = (): void => {
    const serialized = JSON.stringify(identity, null, 2);
    writeFileSync(path.join(output, "identity.json"), serialized, "utf8");
    process.stdout.write(`${serialized}\n`);
  };
  record();

  const isolated = mkdtempSync(path.join(os.tmpdir(), "herocrypt-compiler-"));
  try {
    const archive = execFileSync("git", ["archive", "--format=zip", commitArg], {
      cwd: root,
      maxBuffer: 256 * 1024 * 1024,
    });
    extractZipBuffer(archive, isolated);

    const before = lockHashes(isolated);
    selectSdk(isolated, sdkVersion);
    verifySdk(dotnet, isolated, env, sdkVersion);

    const compiler = path.join(path.dirname(dotnet), "sdk", sdkVersion, "Roslyn", "bincore", "csc.dll");
    const compilerSha: Record<string, string> = {};
    for (const candidate of [compiler, stripExtension(compiler)]) {
      if (isRegularFile(candidate)) {
        compilerSha[candidate] = createHash("sha256").update(readFileSync(candidate)).digest("hex");
      }
    }
    const compilerVersion = execFileSync(dotnet, [compiler, "-version"], {
      cwd: isolated,
      env,
      encoding: "utf8",
    }).trim();

    identity.lock_sha256 = before;
    identity.compiler_sha256 = compilerSha;
    identity.compiler_version = compilerVersion;
    record();

    try {
      const commands = compileCommands(dotnet, commitArg);
      const invocationsMap: Record<string, string[]> = {};
      for (let index = 0; index < commands.length; index++) {
        const command = commands[index];
        process.stdout.write(`${JSON.stringify(command)}\n`);
        const logPath = path.join(output, `compile-${index}.log`);
        const logFd = openSync(logPath, "w");
        let result;
        try {
          result = spawnSync(command[0], command.slice(1), {
            cwd: isolated,
            env,
            stdio: ["ignore", logFd, logFd],
          });
        } finally {
          closeSync(logFd);
        }
        const buildLog = readFileSync(logPath, "utf8");
        process.stdout.write(`${buildLog.slice(-12000)}\n`);
        (identity.commands as Array<{ command: string[]; exit_code: number | null }>).push({
          command,
          exit_code: result.status,
        });
        record();
        process.stdout.write(`Command ${index} exit: ${result.status}\n`);
        if (result.error) {
          throw result.error;
        }
        if (result.status !== 0) {
          throw new Error(`Command ${index} failed with exit ${result.status}`);
        }
        if (index > 0) {
          invocationsMap[String(index)] = compilerInvocations(buildLog, compiler);
          identity.compiler_invocations = invocationsMap;
          record();
        }
      }
    } finally {
      verifyLocks(isolated, before);
    }

    const assembly = path.join(
      isolated,
      "tests",
      "HeroCrypt.Tests",
      "bin",
      "Release",
      "net10.0",
      "HeroCrypt.Tests.dll",
    );
    const execCommand = [
      dotnet,
      "exec",
      "--fx-version",
      runtimeVersion,
      "--roll-forward",
      "Disable",
      assembly,
    ];
    const infoText = execFileSync(execCommand[0], [...execCommand.slice(1), "-assemblyInfo"], {
      cwd: isolated,
      env,
      encoding: "utf8",
    });
    const info = JSON.parse(infoText) as Record<string, unknown>;
    validateRuntime(info, runtimeVersion);

    const binariesSha: Record<string, string> = {};
    const dlls = walkFiles(isolated)
      .filter((file) => {
        const relPosix = path.relative(isolated, file).split(path.sep).join("/");
        return /(?:^|\/)bin\/Release\/[^/]+\/HeroCrypt[^/]*\.dll$/.test(relPosix);
      })
      .sort();
    for (const file of dlls) {
      binariesSha[path.relative(isolated, file)] = createHash("sha256")
        .update(readFileSync(file))
        .digest("hex");
    }
    identity.runtime_info = info;
    identity.binaries_sha256 = binariesSha;
    record();

    const report = path.join(output, "full-suite.trx");
    const fullCommand = [...execCommand, "-noColor", "-result-trx", report];
    const suiteLogPath = path.join(output, "full-suite.log");
    const suiteLogFd = openSync(suiteLogPath, "w");
    let suiteResult;
    try {
      suiteResult = spawnSync(fullCommand[0], fullCommand.slice(1), {
        cwd: isolated,
        env,
        stdio: ["ignore", suiteLogFd, suiteLogFd],
      });
    } finally {
      closeSync(suiteLogFd);
    }
    process.stdout.write(readFileSync(suiteLogPath, "utf8"));
    (identity.commands as Array<{ command: string[]; exit_code: number | null }>).push({
      command: fullCommand,
      exit_code: suiteResult.status,
    });
    record();
    if (suiteResult.error) {
      throw suiteResult.error;
    }
    if (suiteResult.status !== 0) {
      process.exit(suiteResult.status ?? 1);
    }
    identity.counts = validateReport(report);
    record();
  } finally {
    rmSync(isolated, { recursive: true, force: true });
  }

  execFileSync("git", ["diff", "--exit-code", "HEAD"], { cwd: root, stdio: "inherit" });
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
