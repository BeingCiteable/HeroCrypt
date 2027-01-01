/**
 * Contract tests for the package, CI, and release gates; run with `node --test`.
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { checkXmlDocs, validateXmlDocSyntax } from "./check_xml_docs.ts";
import { verifyCoverage } from "./ci_helpers.ts";
import {
  compileCommands,
  compilerInvocations,
  lockHashes,
  selectSdk,
  verifyLocks,
} from "./rc_compile_tests.ts";
import { validateReport, validateRuntime } from "./rc_full_tests.ts";
import {
  REQUIRED_JOBS,
  selectRun,
  validateJobs,
  type WorkflowInfo,
  type WorkflowJob,
  type WorkflowRun,
} from "./release_ci.ts";
import {
  assertExpectedFailure,
  expectFailure,
  verifyLinuxElf,
  verifySdk,
  writeProject,
} from "./release_smoke.ts";
import {
  comparePackages,
  releaseNotesSection,
  validatePackage,
} from "./release_validation.ts";
import {
  findAllDescendants,
  findDescendant,
  findPathText,
  parseXml,
} from "./xml_util.ts";
import {
  createZipBuffer,
  readZipBuffer,
  type ZipCreateEntry,
} from "./zip_util.ts";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");

const SHA = "a".repeat(40);
const VERSION = "1.0.0";
const REPOSITORY = "https://github.com/KoalaFacts/HeroCrypt";
const FRAMEWORKS = [
  "netstandard2.0",
  "netstandard2.1",
  "net8.0",
  "net9.0",
  "net10.0",
  "net11.0",
] as const;
const DOCS = [
  "README.md",
  "LICENSE",
  "THIRD-PARTY-NOTICES.md",
  "SECURITY.md",
  "PRODUCTION_READINESS.md",
] as const;

function contents(symbols = false): Map<string, Buffer> {
  const nuspec = `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>
    <id>HeroCrypt</id><version>${VERSION}</version><license type="expression">Apache-2.0</license>
    <readme>README.md</readme><repository type="git" url="${REPOSITORY}" commit="${SHA}"/>
    </metadata></package>`;
  const files = new Map<string, Buffer>([
    ["HeroCrypt.nuspec", Buffer.from(nuspec, "utf8")],
    ["_rels/.rels", Buffer.from("container metadata", "utf8")],
  ]);
  for (const tfm of FRAMEWORKS) {
    if (symbols) {
      files.set(`lib/${tfm}/HeroCrypt.pdb`, Buffer.from("BSJB portable-pdb-fixture", "utf8"));
    } else {
      files.set(`lib/${tfm}/HeroCrypt.dll`, Buffer.from("MZ assembly-fixture", "utf8"));
      files.set(
        `lib/${tfm}/HeroCrypt.xml`,
        Buffer.from("<doc><assembly><name>HeroCrypt</name></assembly></doc>", "utf8"),
      );
    }
  }
  if (!symbols) {
    for (const name of DOCS) {
      files.set(name, Buffer.from(`${name} contents`, "utf8"));
    }
  }
  return files;
}

function writeZipFile(
  root: string,
  files: Map<string, Buffer> | readonly ZipCreateEntry[],
  name = "HeroCrypt.1.0.0.nupkg",
  method: 0 | 8 = 0,
): string {
  const entries: ZipCreateEntry[] =
    files instanceof Map
      ? [...files.entries()].map(([entryName, data]) => ({ name: entryName, data, method }))
      : [...files];
  const filePath = path.join(root, name);
  writeFileSync(filePath, createZipBuffer(entries));
  return filePath;
}

function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(path.join(os.tmpdir(), "herocrypt-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("PackageValidationTests", () => {
  let root = "";

  beforeEach(() => {
    root = mkdtempSync(path.join(os.tmpdir(), "herocrypt-pkg-"));
    for (const name of DOCS) {
      writeFileSync(path.join(root, name), `${name} contents`, "utf8");
    }
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  function validate(files?: Map<string, Buffer>, symbols = false, method: 0 | 8 = 0): void {
    const name = symbols ? "HeroCrypt.1.0.0.snupkg" : "HeroCrypt.1.0.0.nupkg";
    const pkgPath = writeZipFile(root, files ?? contents(symbols), name, method);
    validatePackage(pkgPath, VERSION, SHA, REPOSITORY, root);
  }

  it("validates valid package and symbols (stored and deflated)", () => {
    validate(undefined, false, 0);
    validate(undefined, true, 0);
    validate(undefined, false, 8);
    validate(undefined, true, 8);
  });

  it("accepts dotted semver2 prereleases and rejects malformed versions", () => {
    for (const validVersion of ["1.3.0-rc.1", "1.2.0-alpha.1.2", "1.2.0-preview-1.0"]) {
      const files = contents();
      files.set(
        "HeroCrypt.nuspec",
        Buffer.from(
          files.get("HeroCrypt.nuspec")!.toString("utf8").replace(">1.0.0</version>", `>${validVersion}</version>`),
          "utf8",
        ),
      );
      const pkgPath = writeZipFile(root, files, `HeroCrypt.${validVersion}.nupkg`);
      validatePackage(pkgPath, validVersion, SHA, REPOSITORY, root);
    }
    for (const badVersion of ["1.3.0-", "1.3.0-rc..1", "1.3.0-.rc", "1.3.0-rc."]) {
      const pkgPath = writeZipFile(root, contents(), `HeroCrypt.${badVersion}.nupkg`);
      assert.throws(() => validatePackage(pkgPath, badVersion, SHA, REPOSITORY, root), /Invalid version/);
    }
  });

  it("rejects stale MIT license expression", () => {
    const files = contents();
    files.set(
      "HeroCrypt.nuspec",
      Buffer.from(
        files.get("HeroCrypt.nuspec")!.toString("utf8").replace(">Apache-2.0</license>", ">MIT</license>"),
        "utf8",
      ),
    );
    assert.throws(() => validate(files), /Apache-2\.0/);
  });

  it("rejects Bouncy Castle runtime dependencies", () => {
    for (const pkg of ["BouncyCastle.Cryptography", "Portable.BouncyCastle", "bouncycastle"]) {
      const files = contents();
      const dep = `<dependencies><group targetFramework="net8.0"><dependency id="${pkg}" version="2.7.0"/></group></dependencies>`;
      files.set(
        "HeroCrypt.nuspec",
        Buffer.from(
          files.get("HeroCrypt.nuspec")!.toString("utf8").replace("</metadata>", `${dep}</metadata>`),
          "utf8",
        ),
      );
      assert.throws(() => validate(files), /Bouncy Castle/);
    }
  });

  it("rejects embedded Bouncy Castle assembly", () => {
    const files = contents();
    files.set("lib/net8.0/BouncyCastle.Cryptography.dll", Buffer.from("MZ dependency-fixture", "utf8"));
    assert.throws(() => validate(files), /Bouncy Castle/);
  });

  it("requires each framework assembly, documentation, and symbol", () => {
    for (const tfm of FRAMEWORKS) {
      for (const suffix of ["dll", "xml", "pdb"] as const) {
        const isSymbols = suffix === "pdb";
        const files = contents(isSymbols);
        files.delete(`lib/${tfm}/HeroCrypt.${suffix}`);
        assert.throws(() => validate(files, isSymbols), /Missing/);
      }
    }
  });

  it("requires each document to match checked-out source", () => {
    for (const name of DOCS) {
      const files = contents();
      files.set(name, Buffer.from("stale or substituted document", "utf8"));
      assert.throws(() => validate(files), /source/);
    }
  });

  it("rejects missing LICENSE", () => {
    const files = contents();
    files.delete("LICENSE");
    assert.throws(() => validate(files), /Missing/);
  });

  it("rejects wrong identity, version, repository, commit, license, or readme", () => {
    const replacements: ReadonlyArray<readonly [string, string]> = [
      [">HeroCrypt</id>", ">Other</id>"],
      [">1.0.0</version>", ">0.9.0</version>"],
      [SHA, "b".repeat(40)],
      [REPOSITORY, "https://example.com/repo"],
      [">Apache-2.0</license>", ">UNLICENSED</license>"],
      [">README.md</readme>", ">other.md</readme>"],
    ];
    for (const [before, after] of replacements) {
      const files = contents();
      files.set(
        "HeroCrypt.nuspec",
        Buffer.from(files.get("HeroCrypt.nuspec")!.toString("utf8").replace(before, after), "utf8"),
      );
      assert.throws(() => validate(files));
    }
  });

  it("rejects wrong archive name", () => {
    const pkgPath = writeZipFile(root, contents(), "Other.1.0.0.nupkg");
    assert.throws(() => validatePackage(pkgPath, VERSION, SHA, REPOSITORY, root), /filename/);
  });

  it("rejects short expected SHA", () => {
    const pkgPath = writeZipFile(root, contents());
    assert.throws(() => validatePackage(pkgPath, VERSION, "aaaaaaa", REPOSITORY, root), /SHA/);
  });

  it("rejects extra framework", () => {
    const files = contents();
    files.set("lib/net7.0/HeroCrypt.dll", Buffer.from("MZ assembly-fixture", "utf8"));
    assert.throws(() => validate(files), /framework/);
  });

  it("rejects empty required file", () => {
    const files = contents();
    files.set("lib/net8.0/HeroCrypt.dll", Buffer.alloc(0));
    assert.throws(() => validate(files), /empty/);
  });

  it("rejects invalid assembly and portable PDB magic", () => {
    for (const suffix of ["dll", "pdb"] as const) {
      const isSymbols = suffix === "pdb";
      const files = contents(isSymbols);
      files.set(`lib/netstandard2.0/HeroCrypt.${suffix}`, Buffer.from("not a managed artifact", "utf8"));
      assert.throws(() => validate(files, isSymbols), /Invalid/);
    }
  });

  it("rejects malformed XML documentation", () => {
    const files = contents();
    files.set("lib/net8.0/HeroCrypt.xml", Buffer.from("not XML", "utf8"));
    assert.throws(() => validate(files), /Invalid/);
  });

  it("rejects duplicate ZIP entries", () => {
    const files = contents();
    const entries: ZipCreateEntry[] = [...files.entries()].map(([name, data]) => ({ name, data }));
    entries.push({ name: "HeroCrypt.nuspec", data: files.get("HeroCrypt.nuspec")! });
    const pkgPath = writeZipFile(root, entries);
    assert.throws(() => validatePackage(pkgPath, VERSION, SHA, REPOSITORY, root), /Duplicate/);
  });

  it("rejects traversal, absolute, and backslash ZIP paths", () => {
    for (const name of ["../escape", "/absolute", "lib\\net8.0\\HeroCrypt.dll"]) {
      const files = contents();
      files.set(name, Buffer.from("unsafe", "utf8"));
      assert.throws(() => validate(files), /Unsafe/);
    }
  });

  it("rejects raw backslash ZIP paths without Windows normalization", () => {
    for (const name of ["lib\\net8.0\\HeroCrypt.dll", "extra\\payload.txt"]) {
      const files = contents();
      files.set(name, Buffer.from("unsafe", "utf8"));
      const pkgPath = writeZipFile(root, files);
      // Confirm raw archive bytes contain the unnormalized backslash entry.
      assert.ok(readFileSync(pkgPath).includes(Buffer.from(name, "utf8")));
      assert.throws(() => validatePackage(pkgPath, VERSION, SHA, REPOSITORY, root), /Unsafe/);
    }
  });

  it("ignores only ZIP container metadata during reproducibility comparison", () => {
    const first = writeZipFile(root, contents(), "first.nupkg");
    const files = contents();
    files.set("_rels/.rels", Buffer.from("different relationship UUID", "utf8"));
    files.set("package/services/metadata/core-properties/new.psmdcp", Buffer.from("new timestamp", "utf8"));
    const second = writeZipFile(root, files, "second.nupkg", 8);
    comparePackages(first, second);
  });

  it("rejects different payload or file set during reproducibility comparison", () => {
    const first = writeZipFile(root, contents(), "first.nupkg");
    for (const key of ["lib/net8.0/HeroCrypt.dll", "HeroCrypt.nuspec", "LICENSE"]) {
      const files = contents();
      files.set(key, Buffer.concat([files.get(key)!, Buffer.from("tampered", "utf8")]));
      const second = writeZipFile(root, files, "second.nupkg");
      assert.throws(() => comparePackages(first, second), /reproducible/);
    }
    const extraFiles = contents();
    extraFiles.set("extra.txt", Buffer.from("extra", "utf8"));
    const extraPkg = writeZipFile(root, extraFiles, "extra.nupkg");
    assert.throws(() => comparePackages(first, extraPkg), /reproducible/);
  });

  it("rejects ZIP trailing bytes, bad CRC-32, LFH/CD mismatch, symlinks, encrypted entries, and size limits", () => {
    const validBuf = createZipBuffer([{ name: "hello.txt", data: Buffer.from("hello world", "utf8"), method: 8 }]);
    assert.equal(readZipBuffer(validBuf).get("hello.txt")!.toString("utf8"), "hello world");

    // Trailing bytes after EOCD
    const withTrailing = Buffer.concat([validBuf, Buffer.from("junk")]);
    assert.throws(() => readZipBuffer(withTrailing), /trailing bytes|End of Central Directory/);

    // Corrupted CRC-32 in both LFH and CD
    const badCrc = Buffer.from(validBuf);
    badCrc.writeUInt32LE(0xdeadbeef, 14);
    const cdOffset = badCrc.readUInt32LE(badCrc.length - 6);
    badCrc.writeUInt32LE(0xdeadbeef, cdOffset + 16);
    assert.throws(() => readZipBuffer(badCrc), /CRC-32 mismatch/);

    // LFH vs CD filename mismatch
    const diffName = createZipBuffer([{ name: "aaaa.txt", data: Buffer.from("data", "utf8"), method: 0 }]);
    diffName.write("bbbb.txt", 30, "utf8");
    assert.throws(() => readZipBuffer(diffName), /filenames differ/);

    // Encrypted entry flag
    const encrypted = Buffer.from(validBuf);
    const encCdOffset = encrypted.readUInt32LE(encrypted.length - 6);
    encrypted.writeUInt16LE(0x0801, encCdOffset + 8);
    assert.throws(() => readZipBuffer(encrypted), /encrypted/);

    // Unix symlink entry
    const symlink = Buffer.from(validBuf);
    const symCdOffset = symlink.readUInt32LE(symlink.length - 6);
    symlink.writeUInt16LE((3 << 8) | 20, symCdOffset + 4); // version made by Unix
    symlink.writeUInt32LE((0o120777 << 16) >>> 0, symCdOffset + 38); // symlink mode
    assert.throws(() => readZipBuffer(symlink), /symbolic link/);

    // Archive limits (entry count and uncompressed size)
    assert.throws(() => readZipBuffer(validBuf, "test.zip", { maxEntries: 0 }), /maximum entry limit/);
    assert.throws(() => readZipBuffer(validBuf, "test.zip", { maxEntryBytes: 4 }), /exceeds size limit/);
  });
});

describe("ReleaseNotesTests", () => {
  it("scopes prepared notes and resolves relative links to exact commit", () => {
    const changelog = `# Changelog
## [1.0.0] - 2026-10-04
See [readiness](PRODUCTION_READINESS.md), [security](SECURITY.md#scope),
[migration](docs/migration-guide.md), and [upstream](https://example.com/doc.md).
## [0.9.0] - 2026-09-01
Old notes.
`;
    const result = releaseNotesSection(changelog, VERSION, "KoalaFacts/HeroCrypt", SHA);
    assert.ok(result.includes(`https://github.com/KoalaFacts/HeroCrypt/blob/${SHA}/PRODUCTION_READINESS.md`));
    assert.ok(result.includes(`https://github.com/KoalaFacts/HeroCrypt/blob/${SHA}/SECURITY.md#scope`));
    assert.ok(result.includes(`https://github.com/KoalaFacts/HeroCrypt/blob/${SHA}/docs/migration-guide.md`));
    assert.ok(result.includes("https://example.com/doc.md"));
    assert.ok(!result.includes("Old notes"));
  });

  it("fails on missing or empty release notes", () => {
    for (const changelog of [
      "# Changelog",
      "## [1.0.0] - 2026-10-04\n\n## [0.9.0] - 2026-09-01\nOld notes",
    ]) {
      assert.throws(() => releaseNotesSection(changelog, VERSION, "KoalaFacts/HeroCrypt", SHA), /release notes/);
    }
  });
});

describe("WorkflowContractTests", () => {
  function workflow(name: string): string {
    return readFileSync(path.join(REPO_ROOT, ".github", "workflows", name), "utf8");
  }

  it("tests Release build in ci and create-release without rebuilding Debug", () => {
    for (const name of ["ci.yml", "create-release.yml"]) {
      const content = workflow(name);
      const testLines = content.split(/\r?\n/).filter((line) => line.includes("run: dotnet test "));
      assert.ok(testLines.length > 0, `${name} should have dotnet test lines`);
      for (const line of testLines) {
        assert.ok(line.includes("--configuration Release"));
        assert.ok(line.includes("--no-build"));
      }
    }
  });

  it("runs package validation on Linux and Windows with distinct artifacts", () => {
    const content = workflow("ci.yml");
    const job = content.split("  package-validation:")[1].split("  dependency-review:")[0];
    assert.ok(job.includes("name: Validate Release Package (${{ matrix.os }})"));
    assert.ok(job.includes("runs-on: ${{ matrix.os }}"));
    assert.ok(job.includes("os: [ubuntu-26.04, windows-2025]"));
    assert.ok(job.includes("shell: bash"));
    assert.ok(job.includes("name: validated-release-packages-${{ matrix.os }}"));
    assert.ok(job.includes("node scripts/release_smoke.ts"));
    assert.ok(job.includes("actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"));
    for (const osName of ["ubuntu-26.04", "windows-2025"]) {
      assert.ok(Object.hasOwn(REQUIRED_JOBS, `Validate Release Package (${osName})`));
    }
  });

  it("compares rebuilt source payload before OIDC in publish-nuget", () => {
    const content = workflow("publish-nuget.yml");
    assert.ok(content.includes("dotnet build src/HeroCrypt/HeroCrypt.csproj"));
    assert.ok(content.includes("--locked-mode"));
    assert.ok(content.includes("release_validation.ts compare"));
    assert.ok(content.indexOf("release_validation.ts compare") < content.indexOf("uses: NuGet/login@"));
    assert.ok(!content.includes("attest-build-provenance"));
    assert.ok(content.includes('test "$GITHUB_REF" = refs/heads/main'));
    assert.ok(content.includes("-p:RepositoryBranch=refs/heads/main"));
  });

  it("requires exact SHA CI before creating release tag", () => {
    const content = workflow("create-release.yml");
    assert.ok(content.includes("actions: read"));
    assert.ok(content.includes("scripts/release_ci.ts"));
    assert.ok(
      content.indexOf("scripts/release_ci.ts") < content.indexOf('gh api "repos/$GITHUB_REPOSITORY/git/refs"'),
    );
    assert.ok(workflow("ci.yml").includes("name: Build and Test (${{ matrix.os }}, ${{ matrix.framework }})"));
  });

  it("sets release temp path after runner starts", () => {
    const content = workflow("create-release.yml");
    assert.ok(!content.includes("RELEASE_ARTIFACTS: ${{ runner.temp }}"));
    assert.ok(content.includes('echo "RELEASE_ARTIFACTS=$RUNNER_TEMP/release-artifacts" >> "$GITHUB_ENV"'));
  });

  it("never commits workflow-mutated sources in create-release", () => {
    const content = workflow("create-release.yml");
    for (const cmd of ["git add", "git commit", "git push", "sed -i"]) {
      assert.ok(!content.includes(cmd));
    }
    assert.ok(content.includes("git diff --exit-code"));
    assert.ok(content.includes("ref: ${{ github.sha }}"));
  });

  it("uses locked and audited restore in ci and create-release", () => {
    for (const name of ["create-release.yml", "ci.yml"]) {
      const content = workflow(name);
      assert.ok(content.includes("--locked-mode"));
      assert.ok(content.includes("-p:NuGetAuditMode=all"));
      assert.ok(content.includes("-p:TreatWarningsAsErrors=true"));
      assert.ok(content.includes("<auditSources>"));
    }
  });

  it("guards existing tag and verifies artifacts before release publication", () => {
    const content = workflow("create-release.yml");
    assert.ok(content.includes("git ls-remote --tags origin"));
    assert.ok(content.includes('releases" --paginate'));
    assert.ok(content.indexOf("release_validation.ts validate") < content.indexOf("gh release create"));
    assert.ok(content.includes("release_validation.ts compare"));
    assert.ok(content.includes("release_validation.ts release-notes"));
    assert.ok(content.includes("netstandard2.0 netstandard2.1 net8.0 net9.0 net10.0 net11.0"));
  });

  it("uses verified SHA and validates before OIDC in publish-nuget", () => {
    const content = workflow("publish-nuget.yml");
    assert.ok(content.includes("ref: ${{ needs.get-version.outputs.sha }}"));
    assert.ok(content.includes("sha256sum --check --strict SHA256SUMS"));
    assert.ok(content.indexOf("release_validation.ts validate") < content.indexOf("uses: NuGet/login@"));
    assert.ok(!content.includes("--skip-duplicate"));
  });

  it("has zero Python invocations and sets up Node 24 in every workflow invoking node", () => {
    for (const name of ["ci.yml", "create-release.yml", "publish-nuget.yml"]) {
      const content = workflow(name);
      assert.ok(!/\bpython3?\b/i.test(content), `${name} must not invoke python`);
      assert.ok(
        content.includes("uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"),
        `${name} must use SHA-pinned actions/setup-node`,
      );
      assert.ok(content.includes("node-version: '24.24.0'"), `${name} must pin Node 24.24.0`);
    }
  });

  it("configures nightly multi-seed chaos security workflow safely with exact pins", () => {
    const content = workflow("chaos-security.yml");
    assert.ok(content.includes("cron: '0 3 * * *'"), "chaos-security.yml must schedule nightly at 03:00 UTC");
    assert.ok(content.includes("workflow_dispatch:"), "chaos-security.yml must allow manual workflow_dispatch");
    assert.ok(content.includes("contents: read"), "chaos-security.yml must request read-only contents permission");
    assert.ok(content.includes("runs-on: ubuntu-26.04"), "chaos-security.yml must pin ubuntu-26.04");
    assert.ok(
      content.includes("uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"),
      "chaos-security.yml must use SHA-pinned actions/checkout",
    );
    assert.ok(
      content.includes("uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"),
      "chaos-security.yml must use SHA-pinned actions/setup-node",
    );
    assert.ok(content.includes("node-version: '24.24.0'"), "chaos-security.yml must pin Node 24.24.0");
    assert.ok(content.includes("./.github/actions/extract-build-config"));
    assert.ok(content.includes("./.github/actions/setup-dotnet-sdks"));
    assert.ok(content.includes("HEROCRYPT_CHAOS_SEED"), "chaos-security.yml must set HEROCRYPT_CHAOS_SEED");
    assert.ok(content.includes("HEROCRYPT_CHAOS_SCALE"), "chaos-security.yml must set HEROCRYPT_CHAOS_SCALE");
    assert.ok(content.includes("GITHUB_STEP_SUMMARY"), "chaos-security.yml must write repro summary");
    assert.ok(content.includes("ChaosFormatParsersTests"));
    assert.ok(content.includes("ChaosCompressionAndStreamTests"));
    assert.ok(content.includes("ChaosAeadAndSignaturesTests"));
    assert.ok(content.includes("ChaosKemAndProtocolsTests"));
    assert.doesNotMatch(content, /\bpython3?\b/i, "chaos-security.yml must not invoke python");
    assert.doesNotMatch(content, /\blatest\b/i, "chaos-security.yml must not use floating latest tags/runners");
    assert.doesNotMatch(
      content,
      /run:\s*[^\n]*\$\{\{\s*inputs\./,
      "chaos-security.yml must not interpolate inputs.* directly in run: commands",
    );
    const runBlocks = content.split(/\n\s+run:\s*\|?\n/).slice(1);
    for (const block of runBlocks) {
      const body = block.split(/\n\s{4,}-\s+name:/)[0];
      assert.doesNotMatch(
        body,
        /\$\{\{\s*inputs\./,
        "chaos-security.yml must pass inputs.* via env:, never raw interpolation inside run:",
      );
    }
  });
});

describe("CiGateTests", () => {
  const repository = "KoalaFacts/HeroCrypt";
  let workflowInfo: WorkflowInfo;
  let runInfo: WorkflowRun;
  let jobsList: WorkflowJob[];

  beforeEach(() => {
    workflowInfo = { id: 42, name: "Build and Test", path: ".github/workflows/ci.yml", state: "active" };
    runInfo = {
      id: 123,
      run_attempt: 2,
      workflow_id: 42,
      name: "Build and Test",
      path: ".github/workflows/ci.yml",
      event: "push",
      head_branch: "main",
      head_sha: SHA,
      status: "completed",
      conclusion: "success",
      head_repository: { full_name: repository },
    };
    jobsList = Object.entries(REQUIRED_JOBS).map(([name, steps], idx) => ({
      id: idx + 1,
      run_id: 123,
      head_sha: SHA,
      name,
      status: "completed",
      conclusion: "success",
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    }));
  });

  it("accepts latest exact main push and all 21 required jobs", () => {
    const chosen = selectRun(workflowInfo, [runInfo], SHA, repository);
    assert.equal(chosen.run_attempt, 2);
    validateJobs(chosen, jobsList);
    assert.equal(jobsList.length, 21);
  });

  it("requires Linux .NET 11 GA consumer job and each critical step", () => {
    const name = ".NET 11 GA consumer (linux-x64 JIT and NativeAOT)";
    const steps = [
      "Checkout exact package source",
      "Download this run's stable-built Linux package",
      "Setup exact .NET 11 GA SDK",
      "Verify exact source and package identity",
      "Execute .NET 11 GA JIT and native consumers with negative controls",
      "Retain .NET 11 GA consumer evidence",
    ];
    const withoutJob = jobsList.filter((j) => j.name !== name);
    assert.throws(() => validateJobs(runInfo, withoutJob));
    const rc2: WorkflowJob = {
      ...jobsList[0],
      name,
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    };
    validateJobs(runInfo, [...withoutJob, rc2]);
    for (const step of steps) {
      for (const state of ["absent", "skipped", "failure"] as const) {
        const changed = structuredClone(rc2);
        if (state === "absent") {
          changed.steps = changed.steps!.filter((s) => s.name !== step);
        } else {
          changed.steps!.find((s) => s.name === step)!.conclusion = state;
        }
        assert.throws(() => validateJobs(runInfo, [...withoutJob, changed]));
      }
    }
  });

  it("requires Windows .NET 11 GA consumer job and each critical step", () => {
    const name = ".NET 11 GA consumer (win-x64 managed JIT)";
    const steps = [
      "Checkout exact package source",
      "Download this run's stable-built Windows package",
      "Setup exact .NET 11 GA SDK",
      "Verify exact source and package identity",
      "Execute Windows .NET 11 GA JIT consumer with negative controls",
      "Retain Windows .NET 11 GA consumer evidence",
    ];
    const withoutJob = jobsList.filter((j) => j.name !== name);
    assert.throws(() => validateJobs(runInfo, withoutJob));
    const rc2: WorkflowJob = {
      ...jobsList[0],
      name,
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    };
    validateJobs(runInfo, [...withoutJob, rc2]);
    for (const step of steps) {
      for (const state of ["absent", "skipped", "failure"] as const) {
        const changed = structuredClone(rc2);
        if (state === "absent") {
          changed.steps = changed.steps!.filter((s) => s.name !== step);
        } else {
          changed.steps!.find((s) => s.name === step)!.conclusion = state;
        }
        assert.throws(() => validateJobs(runInfo, [...withoutJob, changed]));
      }
    }
  });

  it("requires netstandard2.0 memory-clear consumer job and steps", () => {
    const name = "netstandard2.0 memory-clear consumer (.NET 10 host)";
    const steps = [
      "Checkout exact source",
      "Setup .NET SDKs",
      "Build the netstandard2.0 library with locked dependencies",
      "Build .NET 10 consumer against the exact netstandard2.0 DLL",
      "Cross-check digest, zeroization, and forced-collection regression",
      "Retain raw assembly identity and per-call GC evidence",
    ];
    assert.ok(Object.hasOwn(REQUIRED_JOBS, name));
    const withoutJob = jobsList.filter((j) => j.name !== name);
    assert.throws(() => validateJobs(runInfo, withoutJob));
    const consumer: WorkflowJob = {
      ...jobsList[0],
      name,
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    };
    validateJobs(runInfo, [...withoutJob, consumer]);
    for (const step of steps) {
      const changed = structuredClone(consumer);
      changed.steps!.find((s) => s.name === step)!.conclusion = "failure";
      assert.throws(() => validateJobs(runInfo, [...withoutJob, changed]));
    }
  });

  it("requires netstandard2.1 consumer job and steps", () => {
    const name = "netstandard2.1 consumer (.NET 10 host)";
    const steps = [
      "Checkout exact source",
      "Setup .NET SDKs",
      "Build the netstandard2.1 library with locked dependencies",
      "Build .NET 10 consumer against the exact netstandard2.1 DLL",
      "Run netstandard2.1 KDF, JOSE signature, and protocol verification",
      "Retain netstandard2.1 consumer evidence",
    ];
    assert.ok(Object.hasOwn(REQUIRED_JOBS, name));
    const withoutJob = jobsList.filter((j) => j.name !== name);
    assert.throws(() => validateJobs(runInfo, withoutJob));
    const consumer: WorkflowJob = {
      ...jobsList[0],
      name,
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    };
    validateJobs(runInfo, [...withoutJob, consumer]);
    for (const step of steps) {
      const changed = structuredClone(consumer);
      changed.steps!.find((s) => s.name === step)!.conclusion = "failure";
      assert.throws(() => validateJobs(runInfo, [...withoutJob, changed]));
    }
  });

  it("rejects wrong workflow, event, branch, SHA, repository, and incomplete runs", () => {
    const mutations: ReadonlyArray<readonly [keyof WorkflowRun, unknown]> = [
      ["workflow_id", 99],
      ["path", ".github/workflows/other.yml"],
      ["name", "Other"],
      ["event", "pull_request"],
      ["head_branch", "feature"],
      ["head_sha", "b".repeat(40)],
      ["head_repository", { full_name: "Other/Repository" }],
      ["status", "in_progress"],
      ["conclusion", "failure"],
      ["conclusion", "cancelled"],
      ["run_attempt", 0],
    ];
    for (const [key, value] of mutations) {
      const mutated = structuredClone(runInfo);
      (mutated as Record<string, unknown>)[key] = value;
      assert.throws(() => selectRun(workflowInfo, [mutated], SHA, repository));
    }
  });

  it("rejects absent run and changed workflow identity", () => {
    assert.throws(() => selectRun(workflowInfo, [], SHA, repository));
    for (const [key, value] of [
      ["path", "other.yml"],
      ["name", "Other"],
      ["state", "disabled_manually"],
    ] as const) {
      assert.throws(() => selectRun({ ...workflowInfo, [key]: value }, [runInfo], SHA, repository));
    }
  });

  it("refuses falling back to an older success when a newer run failed or is pending", () => {
    for (const [status, conclusion] of [
      ["completed", "failure"],
      ["in_progress", null],
    ] as const) {
      const newer: WorkflowRun = { ...runInfo, id: 124, status, conclusion };
      assert.throws(() => selectRun(workflowInfo, [runInfo, newer], SHA, repository));
    }
  });

  it("requires every job and step to succeed", () => {
    for (let i = 0; i < jobsList.length; i++) {
      assert.throws(() => validateJobs(runInfo, [...jobsList.slice(0, i), ...jobsList.slice(i + 1)]));
      for (const conclusion of ["failure", "skipped", null] as const) {
        const mutated = structuredClone(jobsList);
        mutated[i].conclusion = conclusion;
        assert.throws(() => validateJobs(runInfo, mutated));
      }
      const skippedStep = structuredClone(jobsList);
      skippedStep[i].steps![0].conclusion = "skipped";
      assert.throws(() => validateJobs(runInfo, skippedStep));
    }
  });

  it("fails on wrong commit, wrong run_id, queued status, or duplicate jobs", () => {
    for (const [key, value] of [
      ["run_id", 321],
      ["head_sha", "b".repeat(40)],
      ["status", "queued"],
    ] as const) {
      const mutated = structuredClone(jobsList);
      (mutated[0] as Record<string, unknown>)[key] = value;
      assert.throws(() => validateJobs(runInfo, mutated));
    }
    assert.throws(() => validateJobs(runInfo, [...jobsList, jobsList[0]]));
  });
});

describe("SmokeProjectTests", () => {
  it("generates consumer with only exact PackageReference and local source mapping", () => {
    withTempDir((root) => {
      writeProject(root, path.join(root, "packages"), VERSION);
      assert.deepEqual(
        readFileSync(path.join(root, "global.json")),
        readFileSync(path.join(REPO_ROOT, "global.json")),
      );
      const project = parseXml(readFileSync(path.join(root, "Smoke.csproj"), "utf8"));
      const refs = findAllDescendants(project, "PackageReference").map((p) => [
        p.attributes.get("Include"),
        p.attributes.get("Version"),
      ]);
      assert.deepEqual(refs, [["HeroCrypt", "[1.0.0]"]]);
      assert.equal(findAllDescendants(project, "ProjectReference").length, 0);

      const config = parseXml(readFileSync(path.join(root, "NuGet.Config"), "utf8"));
      const mappingSources = findAllDescendants(config, "packageSource");
      const releaseMapping = mappingSources.find((el) => el.attributes.get("key") === "release");
      assert.ok(releaseMapping);
      const pkg = findDescendant(releaseMapping, "package");
      assert.equal(pkg?.attributes.get("pattern"), "HeroCrypt");

      const program = readFileSync(path.join(root, "Program.cs"), "utf8");
      assert.ok(program.includes("TryDecrypt"));
      assert.ok(program.includes("AssemblyInformationalVersionAttribute"));
    });
  });
});

function invokeSmoke(directory: string, ...extra: string[]) {
  return spawnSync(
    process.execPath,
    [
      path.join(SCRIPT_DIR, "release_smoke.ts"),
      directory,
      "--version",
      "1.1.0",
      "--commit",
      "a".repeat(40),
      ...extra,
    ],
    { encoding: "utf8" },
  );
}

describe("ConsumerInputsTests", () => {
  it("rejects wrong package hash before execution", () => {
    withTempDir((dir) => {
      writeFileSync(path.join(dir, "HeroCrypt.1.1.0.nupkg"), "wrong package");
      const result = invokeSmoke(dir, "--sha256", "0".repeat(64));
      assert.notEqual(result.status, 0);
      assert.ok(result.stderr.includes("Package SHA256 mismatch"));
    });
  });

  it("requires explicit framework, rid, and hash for AOT", () => {
    withTempDir((dir) => {
      const result = invokeSmoke(dir, "--aot");
      assert.notEqual(result.status, 0);
      assert.ok(result.stderr.includes("AOT requires --framework, --rid and --sha256"));
    });
  });

  it("targets one explicit framework when specified", () => {
    withTempDir((root) => {
      writeProject(root, root, "1.1.0", { frameworks: ["net10.0"] });
      const project = parseXml(readFileSync(path.join(root, "Smoke.csproj"), "utf8"));
      assert.equal(findPathText(project, ["PropertyGroup", "TargetFrameworks"]), "net10.0");
    });
  });
});

describe("ExactToolchainTests", () => {
  it("writes exact SDK configuration and preserves package identity", () => {
    withTempDir((root) => {
      writeProject(root, root, VERSION, {
        frameworks: ["net11.0"],
        sdkVersion: "11.0.100-rc.2.99999.1",
        runtimeVersion: "11.0.0-rc.2.99999.1",
      });
      const sdk = (JSON.parse(readFileSync(path.join(root, "global.json"), "utf8")) as { sdk: unknown }).sdk;
      assert.deepEqual(sdk, {
        version: "11.0.100-rc.2.99999.1",
        rollForward: "disable",
        allowPrerelease: true,
      });
      const project = parseXml(readFileSync(path.join(root, "Smoke.csproj"), "utf8"));
      assert.equal(findPathText(project, ["PropertyGroup", "RuntimeFrameworkVersion"]), "11.0.0-rc.2.99999.1");
      assert.equal(findPathText(project, ["PropertyGroup", "RollForward"]), "Disable");
      assert.equal(findDescendant(project, "PackageReference")?.attributes.get("Version"), "[1.0.0]");
    });
  });

  it("rejects wrong SDK identity using a real process", () => {
    withTempDir((dir) => {
      assert.throws(() => verifySdk(process.execPath, dir, process.env, "10.0.402"), /SDK identity mismatch/);
    });
  });

  it("rejects partial toolchain selection", () => {
    const result = invokeSmoke(".", "--sdk-version", "10.0.402");
    assert.notEqual(result.status, 0);
    assert.ok(result.stderr.includes("Exact toolchain requires"));
  });

  it("rejects exact toolchain without package hash", () => {
    const result = invokeSmoke(
      ".",
      "--dotnet",
      process.execPath,
      "--sdk-version",
      "10.0.402",
      "--runtime-version",
      "10.0.13",
      "--framework",
      "net10.0",
    );
    assert.notEqual(result.status, 0);
    assert.ok(result.stderr.includes("Exact toolchain requires"));
  });
});

describe("RcConsumerEvidenceTests", () => {
  it("verifies CI has exact nonpublishing Linux .NET 11 consumer job", () => {
    const content = readFileSync(path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    assert.ok(content.includes("  net11-consumer:"));
    const job = content.split("  net11-consumer:")[1].split("  dependency-review:")[0];
    for (const required of [
      "needs: package-validation",
      "ubuntu-26.04",
      "11.0.100",
      "11.0.0",
      "validated-release-packages-ubuntu-26.04",
      "--verify-execution",
      "--aot --rid linux-x64",
      "actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73",
      "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    ]) {
      assert.ok(job.includes(required), `Missing ${required} in net11-consumer`);
    }
    for (const forbidden of ["sudo ", "secrets.", "nuget push", "gh release", "contents: write"]) {
      assert.ok(!job.includes(forbidden), `Forbidden ${forbidden} in net11-consumer`);
    }
  });

  it("verifies Windows .NET 11 consumer uses same-run package without AOT or publication", () => {
    const content = readFileSync(path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    assert.ok(content.includes("  net11-windows-consumer:"));
    const job = content.split("  net11-windows-consumer:")[1].split("  dependency-review:")[0];
    for (const required of [
      "windows-2025",
      "needs: package-validation",
      "validated-release-packages-windows-2025",
      "11.0.100",
      "11.0.0",
      "--verify-execution",
      "--sha256",
      "--commit",
      "GITHUB_SHA",
      "win-x64",
      "actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73",
      "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    ]) {
      assert.ok(job.includes(required), `Missing ${required} in net11-windows-consumer`);
    }
    for (const forbidden of ["--aot", "sudo ", "secrets.", "nuget push", "gh release", "contents: write"]) {
      assert.ok(!job.includes(forbidden), `Forbidden ${forbidden} in net11-windows-consumer`);
    }
  });

  it("rejects managed PE binary in Linux ELF validation", () => {
    withTempDir((dir) => {
      const binary = path.join(dir, "Smoke");
      writeFileSync(binary, Buffer.concat([Buffer.from("MZ", "utf8"), Buffer.alloc(62)]));
      assert.throws(() => verifyLinuxElf(binary), /ELF/);
    });
  });

  it("requires specific failure message in negative controls", () => {
    assert.throws(
      () => expectFailure([process.execPath, "-e", "throw new Error('unrelated')"], "Runtime identity mismatch"),
      /Expected failure/,
    );
    assert.throws(
      () => expectFailure([process.execPath, "-e", "console.log('Runtime identity mismatch')"], "Runtime identity mismatch"),
      /Expected failure/,
    );
    expectFailure(
      [process.execPath, "-e", "throw new Error('Runtime identity mismatch')"],
      "Runtime identity mismatch",
    );
  });

  it("accepts signal-aborted negative controls and rejects zero/null-signal/wrong-message exits", () => {
    assertExpectedFailure(1, null, "Loaded assembly version/source commit mismatch", "Loaded assembly version/source commit mismatch");
    assertExpectedFailure(null, "SIGABRT", "Loaded assembly version/source commit mismatch", "Loaded assembly version/source commit mismatch");
    assert.throws(
      () => assertExpectedFailure(0, null, "Loaded assembly version/source commit mismatch", "Loaded assembly version/source commit mismatch"),
      /Expected failure/,
    );
    assert.throws(
      () => assertExpectedFailure(null, null, "Loaded assembly version/source commit mismatch", "Loaded assembly version/source commit mismatch"),
      /Expected failure/,
    );
    assert.throws(
      () => assertExpectedFailure(null, "SIGABRT", "unrelated crash", "Loaded assembly version/source commit mismatch"),
      /Expected failure/,
    );
  });
});

describe("FullRuntimeQualificationTests", () => {
  it("verifies rc_full_tests.ts exists", () => {
    assert.ok(existsSync(path.join(SCRIPT_DIR, "rc_full_tests.ts")));
  });

  it("rejects mismatched runtime, architecture, or target framework", () => {
    const info: Record<string, unknown> = {
      "runtime-framework": ".NET 11.0.0-rc.2.26504.105",
      "arch-process": "X64",
      "target-framework": ".NETCoreApp,Version=v10.0",
    };
    validateRuntime(info, "11.0.0-rc.2.26504.105");
    for (const [key, value] of [
      ["runtime-framework", ".NET 10.0.13"],
      ["arch-process", "Arm64"],
      ["target-framework", ".NETCoreApp,Version=v8.0"],
    ] as const) {
      assert.throws(() => validateRuntime({ ...info, [key]: value }, "11.0.0-rc.2.26504.105"));
    }
  });

  it("rejects empty, failed, or inconsistent full-suite TRX reports", () => {
    withTempDir((dir) => {
      const report = path.join(dir, "suite.trx");
      const cases: ReadonlyArray<readonly [number, number, number, number, number, boolean]> = [
        [10, 9, 9, 0, 1, true],
        [0, 0, 0, 0, 0, false],
        [10, 10, 9, 1, 0, false],
        [10, 0, 0, 0, 10, false],
        [10, 8, 9, 0, 1, false],
      ];
      for (const [total, executed, passed, failed, skipped, valid] of cases) {
        writeFileSync(
          report,
          `<TestRun xmlns="urn:test"><ResultSummary><Counters total="${total}" executed="${executed}" passed="${passed}" failed="${failed}" notExecuted="${skipped}" /></ResultSummary></TestRun>`,
          "utf8",
        );
        if (valid) {
          assert.equal(validateReport(report).passed, 9);
        } else {
          assert.throws(() => validateReport(report));
        }
      }
    });
  });

  it("verifies full-suite job is required and unfiltered", () => {
    const name = ".NET 11 GA full suite (linux-x64 runtime)";
    assert.ok(Object.hasOwn(REQUIRED_JOBS, name));
    const content = readFileSync(path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    assert.ok(content.includes("  net11-full-suite:"));
    const job = content.split("  net11-full-suite:")[1].split("  dependency-review:")[0];
    for (const required of ["--locked-mode", "--framework net10.0", "rc_full_tests.ts", "11.0.100", "11.0.0"]) {
      assert.ok(job.includes(required), `Missing ${required} in net11-full-suite`);
    }
    for (const forbidden of ["--filter", "-filter", "secrets.", "nuget push", "contents: write"]) {
      assert.ok(!job.includes(forbidden), `Forbidden ${forbidden} in net11-full-suite`);
    }
  });
});

describe("RcCompileTests", () => {
  it("accepts SDK native or managed compiler entry only", () => {
    const compiler = "/sdk/11/Roslyn/bincore/csc.dll";
    for (const cmd of [
      "/sdk/11/Roslyn/bincore/csc /noconfig /out:test.dll",
      'dotnet exec "/sdk/11/Roslyn/bincore/csc.dll" /out:test.dll',
    ]) {
      assert.deepEqual(compilerInvocations(cmd, compiler), [cmd]);
    }
    for (const cmd of ["/sdk/10/Roslyn/bincore/csc /out:test.dll", "no compiler here"]) {
      assert.throws(() => compilerInvocations(cmd, compiler), /compiler invocation/);
    }
  });

  it("uses locked restore and all original targets in compile commands", () => {
    const commands = compileCommands("/sdk/dotnet", "a".repeat(40));
    assert.equal(commands.length, 3);
    assert.ok(commands[0].includes("--locked-mode"));
    assert.ok(commands[0].includes("-p:NuGetAuditMode=all"));
    assert.ok(commands[0].includes("-p:TreatWarningsAsErrors=true"));
    for (const command of commands.slice(1)) {
      assert.ok(command.includes("--no-restore"));
      assert.ok(!command.includes("--framework"));
      assert.ok(command.includes(`-p:SourceRevisionId=${"a".repeat(40)}`));
    }
  });

  it("preserves test runner in isolated SDK selection", () => {
    withTempDir((root) => {
      const config = { test: { runner: "Microsoft.Testing.Platform" }, sdk: { version: "10.0.402" } };
      writeFileSync(path.join(root, "global.json"), JSON.stringify(config), "utf8");
      selectSdk(root, "11.0.100-rc.2.26504.105");
      const result = JSON.parse(readFileSync(path.join(root, "global.json"), "utf8")) as {
        test: unknown;
        sdk: unknown;
      };
      assert.deepEqual(result.test, config.test);
      assert.deepEqual(result.sdk, {
        version: "11.0.100-rc.2.26504.105",
        rollForward: "disable",
        allowPrerelease: true,
      });
    });
  });

  it("rejects lock file mutation", () => {
    withTempDir((root) => {
      const lock = path.join(root, "packages.lock.json");
      writeFileSync(lock, "original", "utf8");
      const before = lockHashes(root);
      writeFileSync(lock, "changed", "utf8");
      assert.throws(() => verifyLocks(root, before), /Lock files changed/);
    });
  });
});

describe("CiHelpersTests", () => {
  it("validates Cobertura XML and writes summary", () => {
    withTempDir((dir) => {
      const summary = path.join(dir, "summary.md");
      writeFileSync(
        path.join(dir, "coverage.cobertura.xml"),
        '<?xml version="1.0" encoding="utf-8"?><!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd"><coverage lines-valid="1000" lines-covered="855" line-rate="0.855" />',
        "utf8",
      );
      verifyCoverage(dir, summary);
      const written = readFileSync(summary, "utf8");
      assert.ok(written.includes("855 of 1,000 lines covered (85.5%)."));
    });
  });

  it("fails closed on missing or invalid Cobertura report", () => {
    withTempDir((dir) => {
      const summary = path.join(dir, "summary.md");
      assert.throws(() => verifyCoverage(dir, summary), /Expected one Cobertura report/);
      writeFileSync(
        path.join(dir, "coverage.cobertura.xml"),
        '<coverage lines-valid="10" lines-covered="11" line-rate="1.1" />',
        "utf8",
      );
      assert.throws(() => verifyCoverage(dir, summary), /invalid coverage totals/);
    });
  });
});

describe("XmlDocCheckerAndScriptPolicyTests", () => {
  it("passes on a clean temp src/ fixture", () => {
    withTempDir((dir) => {
      const srcDir = path.join(dir, "src", "Lib");
      mkdirSync(srcDir, { recursive: true });
      writeFileSync(
        path.join(srcDir, "Clean.cs"),
        [
          "namespace Lib;",
          "/// <summary>Clean type.</summary>",
          "public class Clean",
          "{",
          "    /// <summary>Clean method.</summary>",
          "    public void DoWork(byte[] publicKey)",
          "    {",
          "        var k = publicKey;",
          "        publicKey.ToString();",
          "    }",
          "    /// <summary>Clean property.</summary>",
          "    public string Name { get; set; } = string.Empty;",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );
      // Ignored build output directories must not be scanned.
      const objDir = path.join(dir, "src", "Lib", "obj");
      mkdirSync(objDir, { recursive: true });
      writeFileSync(path.join(objDir, "Generated.cs"), "public class IgnoredObj {}\n", "utf8");
      const binDir = path.join(dir, "src", "Lib", "bin");
      mkdirSync(binDir, { recursive: true });
      writeFileSync(path.join(binDir, "Generated.cs"), "public class IgnoredBin {}\n", "utf8");

      const result = checkXmlDocs(dir);
      assert.equal(result.totalFiles, 1);
      assert.equal(result.filesWithIssues, 0);
      assert.equal(result.totalUndocumented, 0);
      assert.deepEqual(result.issues, []);
    });
  });

  it("catches undocumented public class and method while ignoring false positives", () => {
    withTempDir((dir) => {
      const srcDir = path.join(dir, "src", "Lib");
      mkdirSync(srcDir, { recursive: true });
      writeFileSync(
        path.join(srcDir, "Issues.cs"),
        [
          "namespace Lib;",
          "public class UndocumentedType",
          "{",
          "    public void UndocumentedMethod()",
          "    {",
          "        var x = publicKey;",
          "        Foo(publicKey);",
          "        publicKey.ToString();",
          "    }",
          "    /// <summary>Documented method.</summary>",
          "    public void DocumentedMethod() { }",
          "    public get;",
          "    public set;",
          "    public string AutoProp { get; set; }",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );

      const result = checkXmlDocs(dir);
      assert.equal(result.totalFiles, 1);
      assert.equal(result.filesWithIssues, 1);
      assert.equal(result.totalUndocumented, 2);
      assert.equal(result.issues[0].file, "src/Lib/Issues.cs");
      assert.equal(result.issues[0].line, 2);
      assert.equal(result.issues[0].text, "public class UndocumentedType");
      assert.equal(result.issues[1].file, "src/Lib/Issues.cs");
      assert.equal(result.issues[1].line, 4);
      assert.equal(result.issues[1].text.trim(), "public void UndocumentedMethod()");
    });
  });

  it("has zero tracked .py or .sh files in the repository", () => {
    const tracked = execFileSync("git", ["ls-files", "*.py", "*.sh"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    }).trim();
    assert.equal(tracked, "", `Expected no tracked .py or .sh files, found:\n${tracked}`);
  });

  it("validates XML doc comment syntax and catches malformed XML", () => {
    withTempDir((dir) => {
      const srcDir = path.join(dir, "src", "Lib");
      mkdirSync(srcDir, { recursive: true });
      writeFileSync(
        path.join(srcDir, "Valid.cs"),
        [
          "namespace Lib;",
          "/// <summary>",
          "/// Valid multiline summary.",
          "/// </summary>",
          "public class Valid { }",
          "",
        ].join("\n"),
        "utf8",
      );
      const clean = validateXmlDocSyntax(dir);
      assert.equal(clean.totalFiles, 1);
      assert.equal(clean.filesWithIssues, 0);
      assert.deepEqual(clean.issues, []);

      writeFileSync(
        path.join(srcDir, "Broken.cs"),
        [
          "namespace Lib;",
          "/// <summary>Unclosed tag",
          "public class Broken { }",
          "",
        ].join("\n"),
        "utf8",
      );
      const broken = validateXmlDocSyntax(dir);
      assert.equal(broken.totalFiles, 2);
      assert.equal(broken.filesWithIssues, 1);
      assert.equal(broken.issues[0].file, "src/Lib/Broken.cs");
    });
  });

  it("invokes scripts/check_xml_docs.ts with SHA-pinned setup-node in documentation-check.yml", () => {
    const content = readFileSync(
      path.join(REPO_ROOT, ".github", "workflows", "documentation-check.yml"),
      "utf8",
    );
    assert.ok(content.includes("scripts/check_xml_docs.ts"));
    assert.ok(content.includes("scripts/check_xml_docs.ts --validate-xml"));
    assert.ok(content.includes("uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"));
    assert.ok(content.includes("node-version: '24.24.0'"));
    assert.ok(!content.includes("check-xml-docs.sh"));
    assert.ok(!content.includes("apt-get install"));
    assert.ok(!content.includes("xmlstarlet"));
  });
});

describe("PinningPolicyTests", () => {
  function listWorkflowAndActionFiles(): { workflows: string[]; actions: string[]; all: string[] } {
    const workflowsDir = path.join(REPO_ROOT, ".github", "workflows");
    const workflows = readdirSync(workflowsDir)
      .filter((name) => name.endsWith(".yml"))
      .sort()
      .map((name) => path.join(workflowsDir, name));

    const actionsDir = path.join(REPO_ROOT, ".github", "actions");
    const actions = readdirSync(actionsDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => path.join(actionsDir, entry.name, "action.yml"))
      .filter((filePath) => existsSync(filePath))
      .sort();

    return { workflows, actions, all: [...workflows, ...actions] };
  }

  it("pins every external uses: reference to a 40-char lowercase hex commit SHA", () => {
    const { all } = listWorkflowAndActionFiles();
    assert.ok(all.length > 0);
    for (const filePath of all) {
      const rel = path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
      const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const match = /^\s*(?:-\s*)?uses:\s*(['"]?)([^\s'"#]+)\1/.exec(lines[i]);
        if (!match) continue;
        const target = match[2];
        if (target.startsWith("./")) continue;
        assert.match(
          target,
          /@[0-9a-f]{40}$/,
          `${rel}:${i + 1} external action is not pinned to a 40-char lowercase hex SHA: ${target}`,
        );
      }
    }
  });

  it("forbids floating -latest runner labels in workflows", () => {
    const { workflows } = listWorkflowAndActionFiles();
    for (const filePath of workflows) {
      const rel = path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
      const content = readFileSync(filePath, "utf8");
      assert.doesNotMatch(
        content,
        /\b(ubuntu-latest|windows-latest|macos-latest)\b/,
        `${rel} must not use floating -latest runner labels`,
      );
    }
  });

  it("pins every node-version to exact X.Y.Z in workflows", () => {
    const { workflows } = listWorkflowAndActionFiles();
    let count = 0;
    for (const filePath of workflows) {
      const rel = path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
      const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const match = /^\s*node-version:\s*(['"]?)([^'"#\s]+)\1/.exec(lines[i]);
        if (!match) continue;
        count++;
        assert.match(
          match[2],
          /^\d+\.\d+\.\d+$/,
          `${rel}:${i + 1} node-version must be exact X.Y.Z, got: ${match[2]}`,
        );
      }
    }
    assert.ok(count > 0, "Expected at least one node-version in workflows");
  });

  it("forbids .x and * wildcards in dotnet-version across workflows and actions", () => {
    const { all } = listWorkflowAndActionFiles();
    for (const filePath of all) {
      const rel = path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
      const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const match = /^\s*dotnet-version:\s*(.+)$/.exec(lines[i]);
        if (!match) continue;
        const value = match[1].trim();
        if (value.startsWith("${{")) continue;
        assert.doesNotMatch(
          value,
          /(\.x\b|\*)/i,
          `${rel}:${i + 1} dotnet-version must not contain wildcards: ${value}`,
        );
      }
    }
  });

  it("forbids unpinned apt-get install commands in workflows", () => {
    const { workflows } = listWorkflowAndActionFiles();
    for (const filePath of workflows) {
      const rel = path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
      const content = readFileSync(filePath, "utf8");
      assert.doesNotMatch(content, /\bapt-get\s+install\b/, `${rel} must not run apt-get install`);
    }
  });

  it("enforces central transitive pinning and exact versions in Directory.Packages.props", () => {
    const xml = parseXml(readFileSync(path.join(REPO_ROOT, "Directory.Packages.props"), "utf8"));
    assert.equal(findPathText(xml, ["PropertyGroup", "ManagePackageVersionsCentrally"]), "true");
    assert.equal(findPathText(xml, ["PropertyGroup", "CentralPackageTransitivePinningEnabled"]), "true");
    const packages = findAllDescendants(xml, "PackageVersion");
    assert.ok(packages.length > 0);
    for (const pkg of packages) {
      const id = pkg.attributes.get("Include") ?? "<unknown>";
      const version = pkg.attributes.get("Version") ?? "";
      assert.ok(version.length > 0, `PackageVersion ${id} is missing Version`);
      assert.doesNotMatch(version, /[*[\]()]/, `PackageVersion ${id} uses non-exact version: ${version}`);
    }
  });

  it("enforces lock files and exact SDK versions in Directory.Build.props", () => {
    const xml = parseXml(readFileSync(path.join(REPO_ROOT, "Directory.Build.props"), "utf8"));
    assert.equal(
      findDescendant(xml, "RestorePackagesWithLockFile")?.text,
      "true",
      "Directory.Build.props must set RestorePackagesWithLockFile=true",
    );
    const sdkVersionsRaw = findDescendant(xml, "SupportedRuntimeSdkVersions")?.text ?? "";
    const sdkVersions = sdkVersionsRaw.split(";").map((s) => s.trim()).filter(Boolean);
    assert.ok(sdkVersions.length > 0);
    for (const ver of sdkVersions) {
      assert.match(ver, /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/, `Non-exact SDK version: ${ver}`);
    }
  });

  it("enforces exact sdk.version and disabled rollForward in global.json", () => {
    const config = JSON.parse(readFileSync(path.join(REPO_ROOT, "global.json"), "utf8")) as {
      sdk?: { version?: unknown; rollForward?: unknown };
    };
    assert.equal(typeof config.sdk?.version, "string");
    assert.match(
      config.sdk!.version as string,
      /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/,
      `global.json sdk.version must be exact semver, got: ${String(config.sdk?.version)}`,
    );
    assert.equal(config.sdk?.rollForward, "disable");
  });
});
