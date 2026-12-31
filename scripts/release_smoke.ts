#!/usr/bin/env node
/**
 * Consume the actual nupkg from an isolated cache; requires installed .NET SDKs.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdtempSync,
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
import { escapeXml } from "./xml_util.ts";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_FRAMEWORKS = ["net8.0", "net9.0", "net10.0", "net11.0"] as const;
const EXACT_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
const PACKAGE_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

export const PROGRAM = `
using System.Reflection;
using System.Text;
using HeroCrypt;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.OpenPgp;

var info = typeof(HeroCryptBuilder).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
if (info != args[0] + "+" + args[1])
    throw new Exception("Loaded assembly version/source commit mismatch: " + info);
if (args.Length > 2)
{
    var runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;
    if (runtime != ".NET " + args[2])
        throw new Exception("Runtime identity mismatch: " + runtime);
    Console.WriteLine("Verified runtime: " + runtime);
}
if (args.Length > 3)
{
    var supported = System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported;
    var compiled = System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeCompiled;
    Console.WriteLine($"Execution: {args[3]}; DynamicCodeSupported={supported}; DynamicCodeCompiled={compiled}");
    var expected = args[3] == "jit";
    if ((args[3] != "jit" && args[3] != "aot") || supported != expected || compiled != expected)
        throw new Exception("Execution mode mismatch");
}
using var hasher = HeroCryptBuilder.Blake2b().WithOutputLength(32);
var hash = Convert.ToHexString(hasher.ComputeHash(Encoding.UTF8.GetBytes("abc")));
if (hash != "BDDD813C634239723171EF3FEE98579B94964E3BB1CB3E427262C8C068D52319")
    throw new Exception("BLAKE2b-256 known-answer smoke test failed");
const string password = "packaged OpenPGP GCM smoke fixture";
foreach (var length in new[] { 0, 4087, 4088 })
{
    var data = Enumerable.Repeat((byte)0x42, length).ToArray();
    using var encryptor = PgpMessageEncryptor.Create().WithPassphrase(password)
        .WithAead(AeadAlgorithm.Gcm).WithFileName(string.Empty)
        .WithFileDate(DateTimeOffset.FromUnixTimeSeconds(1700000000));
    var message = encryptor.Encrypt(data).ToArray();
    using var decryptor = PgpMessageDecryptor.Create().WithMessagePassphrase(password);
    if (!decryptor.Decrypt(message).Data.Span.SequenceEqual(data))
        throw new Exception("Packaged OpenPGP GCM round trip failed");
    using var input = new MemoryStream(message);
    using var reader = new PgpPacketReader(input);
    using var output = new MemoryStream();
    using (var writer = new PgpPacketWriter(output, leaveOpen: true))
    {
        while (reader.ReadNextPacket(out var tag, out var body))
        {
            if (tag == PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData)
            {
                var packet = PgpSymEncryptedIntegrityProtectedDataPacket.Read(body.Span);
                var encrypted = packet.EncryptedData.ToArray();
                encrypted[^1] ^= 1;
                var modified = PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(
                    packet.CipherAlgorithm, packet.AeadAlgorithm, packet.ChunkSize, packet.Salt, encrypted);
                writer.WritePacket(tag, modified.ToArray());
            }
            else writer.WritePacket(tag, body.Span);
        }
    }
    using var verifier = PgpMessageDecryptor.Create().WithMessagePassphrase(password);
    if (verifier.TryDecrypt(output.ToArray(), out var plaintext, out var error)
        || !plaintext.Data.IsEmpty || string.IsNullOrEmpty(error))
        throw new Exception("Packaged OpenPGP accepted a modified authentication tag");
    VerifyRecovery();
    foreach (var invalid in new byte[][] { [], [0], message[..^1], message[..(message.Length / 2)] })
    {
        if (verifier.TryDecrypt(invalid, out plaintext, out error)
            || !plaintext.Data.IsEmpty || string.IsNullOrEmpty(error))
            throw new Exception("Packaged OpenPGP invalid input did not fail closed");
        VerifyRecovery();
    }
    void VerifyRecovery()
    {
        if (!verifier.TryDecrypt(message, out var recovered, out var recoveryError)
            || !recovered.Data.Span.SequenceEqual(data) || recoveryError != null)
            throw new Exception("Packaged OpenPGP same-instance recovery failed");
    }
    verifier.Dispose();
    verifier.Dispose();
    ExpectDisposed(() => verifier.TryDecrypt(message, out _, out _));
    ExpectDisposed(() => verifier.Decrypt(message));
    ExpectDisposed(() => verifier.WithMessagePassphrase(password));
}
Console.WriteLine("Package consumer: source identity, BLAKE2b vector, OpenPGP GCM boundaries/tamper rejection passed");
Console.WriteLine("Package consumer: invalid-input rejection, same-instance recovery and disposal passed");

// Compiled against the exact nupkg, rather than linked source or a guessed API.
// These cover the Ed25519 signing/verification and password-verifier builder
// chains corrected in README.md. They do NOT validate every README example.
{
    using var signer = HeroCryptBuilder.Ed25519();
    var (privateKey, publicKey) = signer.GenerateKeyPair();
    var message = Encoding.UTF8.GetBytes("HeroCrypt packaged README Ed25519");
    try
    {
        var signature = signer.WithPrivateKey(privateKey).WithMessage(message).Sign();
        if (!signer.WithPublicKey(publicKey).WithMessage(message).WithSignature(signature).Verify())
            throw new Exception("Packaged README-pattern Ed25519 signature failed verification");

        var altered = (byte[])message.Clone();
        altered[0] ^= 1;
        if (signer.WithMessage(altered).Verify())
            throw new Exception("Packaged README-pattern Ed25519 accepted a changed message");
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature);
    }
    finally
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateKey);
    }
}
{
    const string argon2Password = "HeroCrypt packaged README Argon2 verifier";
    string saltHex;
    string storedKeyHex;
    using (var kdf = HeroCryptBuilder.DeriveKey().WithArgon2id()
        .WithPassword(argon2Password).WithRandomSalt(16))
    {
        saltHex = kdf.GetSaltAsHex();
        byte[] key = kdf.DeriveKey();
        try
        {
            storedKeyHex = Convert.ToHexString(key);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    using var verifier = HeroCryptBuilder.DeriveKey().WithArgon2id()
        .WithPassword(argon2Password).WithSaltFromHex(saltHex);
    byte[] candidate = verifier.DeriveKey();
    byte[] stored = Convert.FromHexString(storedKeyHex);
    try
    {
        if (!System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(candidate, stored))
            throw new Exception("Packaged README-pattern Argon2 password verification failed");

        // A positive-only password test would not catch a verifier that ignores
        // the entered password. Keep the stored salt and KDF parameters fixed.
        using var incorrectVerifier = HeroCryptBuilder.DeriveKey().WithArgon2id()
            .WithPassword(argon2Password + " (incorrect)").WithSaltFromHex(saltHex);
        byte[] incorrectCandidate = incorrectVerifier.DeriveKey();
        try
        {
            if (System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(incorrectCandidate, stored))
                throw new Exception("Packaged README-pattern Argon2 accepted an incorrect password");
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(incorrectCandidate);
        }
    }
    finally
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(candidate);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(stored);
    }
}
Console.WriteLine("Packaged README-pattern Ed25519 and Argon2 verifier builder chains passed");

static void ExpectDisposed(Action operation)
{
    try { operation(); }
    catch (ObjectDisposedException) { return; }
    throw new Exception("Packaged OpenPGP operation after disposal was accepted");
}
`;

export interface WriteProjectOptions {
  frameworks?: readonly string[];
  sdkVersion?: string;
  runtimeVersion?: string;
}

export function writeProject(
  root: string,
  packageDir: string,
  version: string,
  options: WriteProjectOptions = {},
): void {
  const frameworks = options.frameworks ?? DEFAULT_FRAMEWORKS;
  const globalJsonPath = path.join(root, "global.json");
  const repoGlobalJson = readFileSync(path.resolve(SCRIPT_DIR, "..", "global.json"));
  writeFileSync(globalJsonPath, repoGlobalJson);

  if (options.sdkVersion) {
    const config = JSON.parse(readFileSync(globalJsonPath, "utf8")) as Record<string, unknown>;
    config.sdk = {
      version: options.sdkVersion,
      rollForward: "disable",
      allowPrerelease: options.sdkVersion.includes("-"),
    };
    writeFileSync(globalJsonPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  }

  const extraProps = options.runtimeVersion
    ? `\n    <RuntimeFrameworkVersion>${escapeXml(options.runtimeVersion)}</RuntimeFrameworkVersion>\n    <RollForward>Disable</RollForward>\n    <TargetLatestRuntimePatch>false</TargetLatestRuntimePatch>`
    : "";

  const csproj = `<?xml version="1.0" encoding="utf-8"?>
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFrameworks>${escapeXml(frameworks.join(";"))}</TargetFrameworks>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>${extraProps}
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HeroCrypt" Version="[${escapeXml(version)}]" />
  </ItemGroup>
</Project>
`;
  writeFileSync(path.join(root, "Smoke.csproj"), csproj, "utf8");

  const resolvedPackageDir = path.resolve(packageDir);
  const nugetConfig = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="release" value="${escapeXml(resolvedPackageDir)}" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="release">
      <package pattern="HeroCrypt" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
  <auditSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </auditSources>
</configuration>
`;
  writeFileSync(path.join(root, "NuGet.Config"), nugetConfig, "utf8");
  writeFileSync(path.join(root, "Program.cs"), PROGRAM, "utf8");
}

export function cleanDotnetEnv(
  baseEnv: NodeJS.ProcessEnv,
  dotnetPath: string,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  let pathKey = "PATH";
  for (const [key, value] of Object.entries(baseEnv)) {
    if (key.toUpperCase().startsWith("DOTNET_ROOT")) {
      continue;
    }
    if (key.toUpperCase() === "PATH") {
      pathKey = key;
    }
    env[key] = value;
  }
  const dotnetDir = path.dirname(dotnetPath);
  env.DOTNET_ROOT = dotnetDir;
  env.DOTNET_HOST_PATH = dotnetPath;
  env[pathKey] = env[pathKey] ? `${dotnetDir}${path.delimiter}${env[pathKey]}` : dotnetDir;
  env.DOTNET_ROLL_FORWARD = "Disable";
  return env;
}

export function verifySdk(
  dotnet: string,
  root: string,
  env: NodeJS.ProcessEnv,
  expected: string,
): void {
  const result = spawnSync(dotnet, ["--version"], {
    cwd: root,
    env,
    encoding: "utf8",
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`dotnet --version failed with exit ${result.status}: ${result.stderr ?? ""}`);
  }
  const actual = (result.stdout ?? "").trim();
  if (actual !== expected) {
    throw new Error(`SDK identity mismatch: expected ${expected}, got ${actual}`);
  }
  process.stdout.write(`Verified SDK: ${actual}; executable: ${dotnet}\n`);
}

export function verifyLinuxElf(filePath: string): void {
  const header = readFileSync(filePath).subarray(0, 20);
  if (
    header.length < 20 ||
    header[0] !== 0x7f ||
    header[1] !== 0x45 ||
    header[2] !== 0x4c ||
    header[3] !== 0x46 ||
    header[4] !== 0x02 ||
    header[5] !== 0x01 ||
    header[18] !== 0x3e ||
    header[19] !== 0x00
  ) {
    throw new Error("Expected Linux x64 ELF native executable");
  }
  process.stdout.write("Verified native ELF: Linux x64\n");
}

export function assertExpectedFailure(
  status: number | null,
  signal: NodeJS.Signals | null,
  output: string,
  expected: string,
): void {
  const failed = (status !== null && status !== 0) || signal !== null;
  const detail = `exit=${status}${signal ? ` signal=${signal}` : ""}`;
  process.stdout.write(`Negative control: ${expected}; ${detail}\n`);
  if (!failed || !output.includes(expected)) {
    throw new Error(`Expected failure ${expected}; ${detail}: ${output}`);
  }
}

export function expectFailure(
  command: readonly string[],
  expected: string,
  options: { cwd?: string; env?: NodeJS.ProcessEnv } = {},
): void {
  const result = spawnSync(command[0], command.slice(1), {
    cwd: options.cwd,
    env: options.env,
    encoding: "utf8",
  });
  if (result.error) {
    throw result.error;
  }
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
  assertExpectedFailure(result.status, result.signal, output, expected);
}

export function verifyControls(
  command: readonly string[],
  root: string,
  env: NodeJS.ProcessEnv,
): void {
  const last = command[command.length - 1];
  const cases: ReadonlyArray<readonly [number, string, string]> = [
    [-3, "0".repeat(40), "Loaded assembly version/source commit mismatch"],
    [-2, "0.0.0", "Runtime identity mismatch"],
    [-1, last === "aot" ? "jit" : "aot", "Execution mode mismatch"],
  ];
  for (const [offset, replacement, expectedError] of cases) {
    const negative = [...command];
    negative[negative.length + offset] = replacement;
    expectFailure(negative, expectedError, { cwd: root, env });
  }
}

function isRegularFile(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function runInherit(command: readonly string[], cwd: string, env: NodeJS.ProcessEnv): void {
  const result = spawnSync(command[0], command.slice(1), {
    cwd,
    env,
    stdio: "inherit",
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`Command failed with exit ${result.status}: ${command.join(" ")}`);
  }
}

const USAGE = `Usage: node scripts/release_smoke.ts <package_dir> --version <v> --commit <sha> [options]

Consume the actual nupkg from an isolated cache; requires installed .NET SDKs.

Options:
  --version <v>              Exact package version (required)
  --commit <sha>             Full 40-char lowercase commit SHA (required)
  --framework <tfm>          Explicit consumer TFM (repeatable for JIT)
  --aot                      Publish and execute a native consumer
  --rid <rid>                Native consumer runtime identifier
  --sha256 <hex>             Expected SHA256 of the exact nupkg
  --dotnet <path>            Absolute path to an already installed dotnet executable
  --sdk-version <v>          Exact SDK version; no roll-forward
  --runtime-version <v>      Exact runtime version, checked inside the consumer
  --verify-execution         Verify JIT/AOT mode and source/runtime/mode negative controls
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
      allowPositionals: true,
      strict: true,
      options: {
        version: { type: "string" },
        commit: { type: "string" },
        framework: { type: "string", multiple: true },
        aot: { type: "boolean", default: false },
        rid: { type: "string" },
        sha256: { type: "string" },
        dotnet: { type: "string" },
        "sdk-version": { type: "string" },
        "runtime-version": { type: "string" },
        "verify-execution": { type: "boolean", default: false },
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

  if (parsed.positionals.length !== 1 || !parsed.values.version || !parsed.values.commit) {
    failArg("Requires <package_dir>, --version, and --commit");
  }

  const packageDir = parsed.positionals[0];
  const version = parsed.values.version;
  const commit = parsed.values.commit;
  const frameworkArgs = parsed.values.framework;
  const aot = parsed.values.aot ?? false;
  const rid = parsed.values.rid;
  const sha256 = parsed.values.sha256;
  const dotnetArg = parsed.values.dotnet;
  const sdkVersion = parsed.values["sdk-version"];
  const runtimeVersion = parsed.values["runtime-version"];
  const verifyExecution = parsed.values["verify-execution"] ?? false;

  const explicitToolchain = Boolean(dotnetArg || sdkVersion || runtimeVersion);
  if (explicitToolchain) {
    if (
      !dotnetArg ||
      !sdkVersion ||
      !runtimeVersion ||
      !sha256 ||
      !frameworkArgs ||
      frameworkArgs.length !== 1
    ) {
      failArg(
        "Exact toolchain requires --dotnet, --sdk-version, --runtime-version, --sha256 and one --framework",
      );
    }
    if (!path.isAbsolute(dotnetArg) || !isRegularFile(dotnetArg)) {
      failArg("--dotnet must be an existing absolute executable path");
    }
    for (const ver of [sdkVersion, runtimeVersion]) {
      if (!EXACT_VERSION_RE.test(ver)) {
        failArg("SDK/runtime versions must be exact versions");
      }
    }
  }

  if (verifyExecution && (!explicitToolchain || (aot && rid !== "linux-x64"))) {
    failArg("--verify-execution requires exact toolchain inputs; AOT requires linux-x64");
  }
  if (aot && (!frameworkArgs || frameworkArgs.length === 0 || !rid || !sha256)) {
    failArg("AOT requires --framework, --rid and --sha256");
  }
  if (aot && frameworkArgs && frameworkArgs.length !== 1) {
    failArg("AOT requires exactly one --framework");
  }
  if (rid && !aot) {
    failArg("--rid requires --aot");
  }
  if (!PACKAGE_VERSION_RE.test(version)) {
    failArg("Invalid version");
  }
  if (!COMMIT_RE.test(commit)) {
    failArg("Invalid source commit");
  }

  const frameworks =
    frameworkArgs && frameworkArgs.length > 0 ? frameworkArgs : [...DEFAULT_FRAMEWORKS];

  if (sha256) {
    const pkgPath = path.join(packageDir, `HeroCrypt.${version}.nupkg`);
    const actualSha = createHash("sha256").update(readFileSync(pkgPath)).digest("hex");
    if (!SHA256_RE.test(sha256) || actualSha !== sha256) {
      failArg("Package SHA256 mismatch");
    }
    process.stdout.write(`Package: HeroCrypt ${version} source=${commit} sha256=${sha256}\n`);
  }

  const root = mkdtempSync(path.join(os.tmpdir(), "herocrypt-consumer-"));
  try {
    writeProject(root, packageDir, version, {
      frameworks,
      sdkVersion,
      runtimeVersion,
    });
    const dotnet = explicitToolchain ? realpathSync(dotnetArg!) : "dotnet";
    let env: NodeJS.ProcessEnv = {
      ...process.env,
      NUGET_PACKAGES: path.join(root, ".packages"),
    };
    const consumerArgs = [version, commit];

    if (explicitToolchain) {
      env = cleanDotnetEnv(env, dotnet);
      verifySdk(dotnet, root, env, sdkVersion!);
      consumerArgs.push(runtimeVersion!);
    }
    if (verifyExecution) {
      consumerArgs.push(aot ? "aot" : "jit");
    }

    const nativeArgs = aot ? ["--runtime", rid!, "-p:PublishAot=true"] : [];
    runInherit(
      [
        dotnet,
        "restore",
        "Smoke.csproj",
        ...nativeArgs,
        "--configfile",
        "NuGet.Config",
        "-p:NuGetAudit=true",
        "-p:NuGetAuditMode=all",
        "-p:TreatWarningsAsErrors=true",
      ],
      root,
      env,
    );

    if (aot) {
      const outputDir = path.join(root, "native");
      runInherit(
        [
          dotnet,
          "publish",
          "Smoke.csproj",
          "--configuration",
          "Release",
          "--framework",
          frameworks[0],
          ...nativeArgs,
          "--no-restore",
          "-p:TreatWarningsAsErrors=true",
          "--output",
          outputDir,
        ],
        root,
        env,
      );
      const executable = path.join(outputDir, rid!.startsWith("win-") ? "Smoke.exe" : "Smoke");
      const nativeHash = createHash("sha256").update(readFileSync(executable)).digest("hex");
      process.stdout.write(`Native artifact SHA256: ${nativeHash}\n`);
      if (verifyExecution) {
        verifyLinuxElf(executable);
      }
      const command = [executable, ...consumerArgs];
      runInherit(command, root, env);
      if (verifyExecution) {
        verifyControls(command, root, env);
      }
      return;
    }

    for (const framework of frameworks) {
      const command = [
        dotnet,
        "run",
        "--project",
        "Smoke.csproj",
        "--configuration",
        "Release",
        "--framework",
        framework,
        "--no-restore",
        "--",
        ...consumerArgs,
      ];
      runInherit(command, root, env);
      if (verifyExecution) {
        const noBuildCommand = [...command];
        noBuildCommand.splice(noBuildCommand.indexOf("--no-restore"), 0, "--no-build");
        verifyControls(noBuildCommand, root, env);
      }
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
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
