# HeroCrypt Build Scripts

This directory contains code-quality and release-validation helpers. Node 24 native TypeScript package validation and XML-source checks do not require .NET or npm packages; the package consumer smoke test requires the pinned .NET SDK and runtimes.

## check_xml_docs.ts

Systematic XML documentation checker that verifies all public APIs have documentation comments. A lightweight sibling script, `quick_doc_check.ts`, checks only public type declarations for rapid local feedback (`node scripts/quick_doc_check.ts`).

### Features

- ✅ **No .NET SDK Required** - Uses regex pattern matching with zero-dependency Node 24 TypeScript
- ✅ **Fast** - Scans entire codebase in seconds
- ✅ **Accurate** - Handles edge cases like auto-properties, method calls, variables named "publicKey"
- ✅ **CI/CD Ready** - Returns proper exit codes (0 = success, 1 = failure)
- ✅ **Color-Coded Output** - Easy to read results
- ✅ **Detailed Reporting** - Shows exact file and line numbers

### Usage

```bash
# Run from project root
node scripts/check_xml_docs.ts

# Validate /// XML comment syntax (zero-dep xml_util.ts, replaces xmlstarlet)
node scripts/check_xml_docs.ts --validate-xml

# Quick type-level check from project root
node scripts/quick_doc_check.ts

# Run from scripts directory
cd scripts && node check_xml_docs.ts

# Run with custom directory
node scripts/check_xml_docs.ts /path/to/project
```

### Output

**Success (all documented):**
```
========================================
XML Documentation Checker
========================================

Project root: /home/user/HeroCrypt
Source directory: /home/user/HeroCrypt/src

----------------------------------------
Results:
----------------------------------------

✓ All public members are documented!

========================================
SUCCESS: Zero documentation warnings
========================================
```

**Failure (missing documentation):**
```
========================================
XML Documentation Checker
========================================

Project root: /home/user/HeroCrypt
Source directory: /home/user/HeroCrypt/src

----------------------------------------
Results:
----------------------------------------

src/HeroCrypt/Services/MyService.cs:
  Line 15: public class MyService
  Line 20:     public void DoSomething()

========================================
FAILED: Missing XML Documentation
========================================
Files with issues: 1
Total undocumented members: 2

Please add XML documentation (///) to all public members.
Example:
  /// <summary>
  /// Description of the member
  /// </summary>
  public void MyMethod() { }
```

### Integration with CI/CD

The script returns appropriate exit codes for automated builds:
- **Exit 0**: All public members documented ✅
- **Exit 1**: Missing documentation found ❌

#### GitHub Actions Example

```yaml
name: Documentation Check

on: [push, pull_request]

jobs:
  check-docs:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: '24.24.0'

      - name: Check XML Documentation
        run: node scripts/check_xml_docs.ts

      - name: Validate XML Documentation Syntax
        run: node scripts/check_xml_docs.ts --validate-xml
```

#### GitLab CI Example

```yaml
check-documentation:
  stage: test
  script:
    - node scripts/check_xml_docs.ts
```

#### Pre-commit Hook Example

```bash
#!/bin/bash
# .git/hooks/pre-commit

echo "Checking XML documentation..."
node scripts/check_xml_docs.ts

if [ $? -ne 0 ]; then
    echo "❌ Commit rejected: Add XML documentation to public members"
    exit 1
fi

echo "✅ Documentation check passed"
```

### What It Checks

The script identifies undocumented public members including:

- **Classes**: `public class MyClass`
- **Interfaces**: `public interface IMyInterface`
- **Enums**: `public enum MyEnum`
- **Structs**: `public struct MyStruct`
- **Records**: `public record MyRecord`
- **Methods**: `public void MyMethod()`
- **Properties**: `public string MyProperty { get; set; }`
- **Fields**: `public readonly int MyField`
- **Events**: `public event EventHandler MyEvent`
- **Delegates**: `public delegate void MyDelegate()`
- **Operators**: `public static MyClass operator +(MyClass a, MyClass b)`
- **Constructors**: `public MyClass()`

### What It Ignores

The script intelligently skips false positives:

- ❌ Method calls containing "public": `DoSomething(publicKey)`
- ❌ Variable assignments: `var key = publicKey;`
- ❌ Method parameters: `void Method(byte[] publicKey)`
- ❌ Variables named "publicSomething": `publicKey.CopyTo(buffer)`
- ❌ Auto-property accessors: `public get; set;`
- ❌ Comments and preprocessor directives
- ❌ Using statements and namespaces

### How It Works

The script uses zero-dependency Node.js TypeScript to:

1. **Parse each C# file** line by line
2. **Track previous 5 lines** to detect XML comments (`///`)
3. **Pattern match** for public declarations
4. **Filter false positives** using intelligent heuristics
5. **Report** any public member without `///` above it

### Requirements

- **Node.js 24+** (native erasable TypeScript, zero npm packages)

Works on:
- ✅ Linux
- ✅ macOS
- ✅ Windows
- ✅ CI/CD platforms (GitHub Actions, GitLab CI, Azure Pipelines, Jenkins)

### Troubleshooting

**"Source directory not found: .../src"**
- Ensure you're running from the project root
- Or provide the correct path: `node scripts/check_xml_docs.ts /path/to/project`

**False positives**
- The script uses heuristics to avoid false positives
- If you find one, it's likely an edge case
- File an issue with the specific code pattern

### Comparison with dotnet build

| Feature | check_xml_docs.ts | dotnet build |
|---------|-------------------|--------------|
| **Requires .NET SDK** | ❌ No | ✅ Yes |
| **Speed** | ⚡ Fast (< 1 second) | 🐌 Slow (full build) |
| **Checks XML docs** | ✅ Yes | ✅ Yes (with flags) |
| **Compiles code** | ❌ No | ✅ Yes |
| **Type checking** | ❌ No | ✅ Yes |
| **CI/CD friendly** | ✅ Yes | ⚠️ Requires SDK |
| **Offline mode** | ✅ Yes | ⚠️ Needs packages |

**Recommendation**: Use both!
- Use `check_xml_docs.ts` (or `quick_doc_check.ts`) for quick feedback during development
- Use `dotnet build` for full validation before release

### Contributing

To improve the script:
1. Test your changes on various codebases
2. Ensure it handles edge cases correctly
3. Maintain backward compatibility
4. Update this README with changes

### License

Apache License 2.0 - Same as HeroCrypt project


## Release validation

- `release_ci.ts`: requires a complete successful latest main-push CI attempt for
  the exact source SHA before creating or publishing a release
- `release_validation.ts`: verifies package identity, source SHA, framework payloads,
  symbols and source-matching documents; compares repeated-build payloads; renders
  commit-pinned release notes
- `release_smoke.ts`: creates a temporary consumer with an exact package reference
  and isolated NuGet cache, then checks the actual package on .NET 8/9/10/11.
  Its synthetic OpenPGP GCM fixture checks authentication/input rejection without
  plaintext, recovery on the same decryptor after each failure, repeated disposal,
  and rejection of calls after disposal. These assertions also run in the existing
  explicit RC JIT/AOT modes; they do not establish memory zeroization.
- `ci_helpers.ts`: CI helpers for coverage verification and consumer evidence
- `zip_util.ts` / `xml_util.ts`: zero-dependency Node.js stdlib ZIP and XML parsers
- `test_release_validation.ts`: Node 24 built-in `node:test` regressions for
  validators, smoke-project configuration, workflow contracts, and
  `PinningPolicyTests` (SHA-pinned actions, exact runner images and toolchains,
  central transitive NuGet pinning, lock files, and `global.json`)

Run `node --test scripts/test_release_validation.ts`.
An explicit Native AOT baseline can use the same package checks and public API
vectors (this does not establish .NET 11 compatibility):

```bash
node scripts/release_smoke.ts /path/to/packages --version 1.1.0 \
  --commit <full-source-sha> --sha256 <nupkg-sha256> \
  --aot --framework net10.0 --rid linux-x64
```

AOT requires one explicit framework, a host-compatible RID, the matching SDK and
native compiler prerequisites. It runs `dotnet publish -p:PublishAot=true`, then
executes the native output; failures are fatal. The default remains JIT on
.NET 8/9/10/11. `--framework` can also select explicit JIT targets. The repository's
pinned SDK still applies unless an exact toolchain is explicitly supplied.

To use an already installed toolchain, provide all three identity inputs, one
framework, and the package hash. For example, a stable verification uses:

```bash
node scripts/release_smoke.ts /path/to/packages --version 1.1.0 \
  --commit <full-source-sha> --sha256 <nupkg-sha256> --framework net10.0 \
  --dotnet /absolute/path/to/dotnet --sdk-version 10.0.402 --runtime-version 10.0.13
```

Add `--aot --rid linux-x64` to publish and execute a native consumer separately.
The temporary consumer pins the exact SDK with SDK roll-forward disabled and
allows prereleases only for an explicitly supplied prerelease SDK version. It
also pins the runtime without runtime roll-forward, verifies `dotnet --version`
using the specified executable, and checks the executing consumer's exact
`RuntimeInformation.FrameworkDescription` (including prerelease suffix). SDK,
runtime, package hash or assembly source mismatches fail the check. The repository
SDK and library TFMs remain unchanged.

An RC run requires an actually available, authorized official SDK/runtime and
native prerequisites for AOT. These options neither install a toolchain nor prove
its official provenance. RC-shaped versions in regression fixtures test only
configuration generation; stable runs on older SDKs do not establish .NET 11 compatibility.

For publication and partial-failure recovery, follow the
[workflow guide](../.github/workflows/README.md).


Since .NET 11 GA (2026-11-10), net11.0 is a regular library, application and test
target: the ordinary Build and Test matrix builds and runs the full suite on
net11.0 on Linux, Windows and macOS with SDK `11.0.100`.

The Build and Test workflow also keeps the exact-toolchain consumer jobs that were
added for the release candidates, now pinned to the GA SDK `11.0.100` and runtime
`11.0.0` through official `actions/setup-dotnet`. An unavailable or mismatched
version fails; no fallback version is accepted:

- **.NET 11 GA consumer (linux-x64 JIT and NativeAOT)** consumes this same run's
  validated package and runs JIT and NativeAOT consumers with `--verify-execution`
  (dynamic-code state, Linux x64 native ELF identity, source/runtime/mode rejection
  controls).
- **.NET 11 GA consumer (win-x64 managed JIT)** does the same for the Windows-built
  package and checks the host RID is `win-x64`.
- **.NET 11 GA full suite (linux-x64 runtime)** builds the net10 test assembly with
  the stable SDK and committed locks and runs it unfiltered on the exact .NET 11
  runtime (`rc_full_tests.ts`), i.e. net10 binaries rolled forward onto .NET 11.

The retained evidence identifies checkout/PR head/base/tree, package version,
source SHA/hash, SDK/runtime and OS/RID. These jobs and their critical steps are
required by the release CI completeness gate. They create no NuGet publication,
tag or release. Windows NativeAOT and WASM are not covered.

### Exact SDK compilation without changing released targets

`rc_compile_tests.ts` archives the exact clean checkout into a disposable directory,
changes only that copy's SDK selector, and verifies the exact SDK and Roslyn identity.
It restores the original locks with audit enabled and locked mode, then builds all
existing library and test TFMs with that SDK. It executes the newly compiled full
net10 test assembly on the requested exact runtime without a filter. Lock hashes,
compiler and output hashes, source/tree, commands, logs and TRX counts are retained.
The normal Linux ".NET 11 GA compiler" job uses SDK `11.0.100` and runtime
`11.0.0`. A lock incompatibility fails closed; this does not update release locks
or publish packages.
