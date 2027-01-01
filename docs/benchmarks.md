# Benchmarks

`HeroCrypt.Benchmarks` is a [BenchmarkDotNet](https://benchmarkdotnet.org/) suite covering AEAD ciphers, hashing/KDF primitives, classical and post-quantum digital signatures, and post-quantum / hybrid KEMs. All benchmark classes enable `[MemoryDiagnoser]` to track managed allocations alongside execution time.

## Suite Overview

| Class | Scope | Parameters |
| --- | --- | --- |
| `AeadBenchmarks` | `Crypto.TryEncrypt*` / `TryDecrypt*` for AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-EAX, and Ascon-128a | `PayloadSize` ∈ `{64, 1024}` |
| `HashAndKdfBenchmarks` | `Crypto.TryHashSha256`, `TryHashBlake2b`, `TryHashBlake3`, `TryHashSha3_256`, `TryComputeHmacSha256`, and `HkdfBuilder.TryDeriveKey` (SHA-256) | `PayloadSize` ∈ `{64, 1024}` |
| `SignatureBenchmarks` | Ed25519, Ed448, ECDSA P-256 (`EcdsaKeyHandle`), RSA-2048 PKCS#1 v1.5 (`RsaKeyHandle`), and ML-DSA-65 (`MLDsaKeyHandle`) sign and verify | Fixed 256-byte message |
| `PqcBenchmarks` | ML-KEM-768 (keygen/encap/decap), ML-DSA-65 (sign/verify), X-Wing hybrid KEM (keygen/encap/decap), and SLH-DSA-SHA2-128f (sign/verify) | Fixed 256-byte message |

> **Note on `ManagedAesGcm`:** `ManagedAesGcm` and `AesGcmCore` are `internal` to `HeroCrypt`, and `InternalsVisibleTo` is granted only to `HeroCrypt.Tests`. Accordingly, `AeadBenchmarks` benchmarks the public `Crypto.TryEncryptAesGcm` / `Crypto.TryDecryptAesGcm` entry points directly.

## CLI Usage

Build the benchmark suite in `Release` mode (matching CI):

```bash
dotnet build HeroCrypt.slnx -c Release --no-restore /p:TreatWarningsAsErrors=true
```

Run a fast smoke pass across all 56 benchmarks:

```bash
dotnet run -c Release --no-build --framework net11.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --filter * --job dry
```

Run a specific class or method with steady-state measurements:

```bash
# Single benchmark class with short job (faster turnaround)
dotnet run -c Release --no-build --framework net11.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --filter *AeadBenchmarks* --job short

# Full default statistical run on .NET 10 (in-process avoids rebuilding HeroCrypt's NuGet package)
dotnet run -c Release --no-build --framework net10.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --filter * --inProcess

# List available benchmarks
dotnet run -c Release --no-build --framework net11.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --list flat
```

Generated reports (`.csv`, `-github.md`, `.html`) are written under `BenchmarkDotNet.Artifacts/results/`, which is git-ignored.

> **.NET 11 and BenchmarkDotNet 0.15.8:** BenchmarkDotNet `0.15.8` does not yet recognize `RuntimeMoniker.Net11_0` in its out-of-process `CsProjCoreToolchain` (it throws `NotImplementedException: GetRuntimeVersion not implemented for NotRecognized`). When running under `net11.0`, `Program.cs` automatically appends `--inProcess` unless the caller explicitly specifies a toolchain or info flag (`--inProcess`, `--inProcessNoEmit`, `-i`, `--toolchain`, `--help`, `-h`, `--list`). On `net8.0`–`net10.0`, passing `--inProcess` is also recommended to avoid BenchmarkDotNet rebuilding `HeroCrypt` (which sets `GeneratePackageOnBuild=true`) inside a temporary project directory.

## Baseline Methodology

1. **Deterministic setup:** Every class initializes keys, nonces, AAD, and payloads in `[GlobalSetup]` using a fixed seed (`new Random(42)`). Reusable key handles (`EcdsaKeyHandle`, `RsaKeyHandle`, `MLDsaKeyHandle`) and PQC key pairs are created once in `[GlobalSetup]` and disposed in `[GlobalCleanup]`.
2. **Steady-state vs. dry-run:** Always use `--job short` or the default BenchmarkDotNet job (multiple warmup and measurement iterations) for performance comparisons and regression tracking. `--job dry` performs a single cold-start iteration per benchmark to verify executability and does **not** isolate JIT overhead or produce reliable steady-state timings or allocation counts.
3. **Comparing runs:**
   - Capture the full hardware, OS, runtime, and SIMD instruction set header printed by BenchmarkDotNet.
   - Keep power plan, CPU governor, background load, and target framework constant across before/after runs.
   - Prefer comparing CSV outputs (`BenchmarkDotNet.Artifacts/results/*-report.csv`) or running both baselines on the same machine and commit window.
4. **Allocations:** `[MemoryDiagnoser]` verifies that span-based hot paths stay at `0 B` (displayed as `-`) during steady-state runs while surfacing intentional heap allocations such as key-pair generation (`MLKem768GenerateKeyPair`, `XWingGenerateKeyPair`).

## Initial Smoke-Pass Verification (`--job dry`)

The tables below record the initial **dry-run smoke pass** proving all 56 benchmarks execute cleanly. Because `--job dry` uses `IterationCount=1`, `WarmupCount=1`, and `RunStrategy=ColdStart`, timings include first-call/JIT noise and should **not** be treated as steady-state latency baselines.

**Environment:**

- BenchmarkDotNet `v0.15.8`, Windows 11 (`10.0.26320.10270`)
- AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M, 24 logical / 12 physical cores
- .NET SDK `11.0.100`, Host `.NET 11.0.0`, X64 RyuJIT `x86-64-v4`
- Job: `Dry`, Toolchain: `InProcessEmitToolchain` (56/56 benchmarks executed, exit code `0`)

### `AeadBenchmarks`

| Method | PayloadSize | Mean (Dry) | Allocated |
| --- | ---: | ---: | ---: |
| `AesGcmEncrypt` | 64 | 1,684.3 μs | - |
| `AesGcmDecrypt` | 64 | 2,338.4 μs | - |
| `ChaCha20Poly1305Encrypt` | 64 | 1,392.8 μs | - |
| `ChaCha20Poly1305Decrypt` | 64 | 3,082.2 μs | - |
| `XChaCha20Poly1305Encrypt` | 64 | 1,331.2 μs | - |
| `XChaCha20Poly1305Decrypt` | 64 | 3,238.5 μs | - |
| `AesGcmSivEncrypt` | 64 | 1,765.8 μs | - |
| `AesGcmSivDecrypt` | 64 | 11,074.0 μs | - |
| `AesEaxEncrypt` | 64 | 1,398.3 μs | - |
| `AesEaxDecrypt` | 64 | 5,753.1 μs | - |
| `Ascon128aEncrypt` | 64 | 1,041.6 μs | - |
| `Ascon128aDecrypt` | 64 | 4,522.9 μs | - |
| `AesGcmEncrypt` | 1024 | 744.7 μs | - |
| `AesGcmDecrypt` | 1024 | 632.2 μs | - |
| `ChaCha20Poly1305Encrypt` | 1024 | 1,134.3 μs | - |
| `ChaCha20Poly1305Decrypt` | 1024 | 1,101.4 μs | - |
| `XChaCha20Poly1305Encrypt` | 1024 | 1,010.9 μs | - |
| `XChaCha20Poly1305Decrypt` | 1024 | 976.0 μs | - |
| `AesGcmSivEncrypt` | 1024 | 703.0 μs | - |
| `AesGcmSivDecrypt` | 1024 | 990.4 μs | - |
| `AesEaxEncrypt` | 1024 | 12,293.4 μs | - |
| `AesEaxDecrypt` | 1024 | 1,022.1 μs | - |
| `Ascon128aEncrypt` | 1024 | 879.3 μs | - |
| `Ascon128aDecrypt` | 1024 | 663.0 μs | - |

### `HashAndKdfBenchmarks`

| Method | PayloadSize | Mean (Dry) | Allocated |
| --- | ---: | ---: | ---: |
| `Sha256` | 64 | 2,687.5 μs | - |
| `Blake2b` | 64 | 13,716.8 μs | - |
| `Blake3` | 64 | 11,141.5 μs | - |
| `Sha3_256` | 64 | 9,650.6 μs | - |
| `HmacSha256` | 64 | 2,344.0 μs | - |
| `HkdfSha256` | 64 | 3,587.7 μs | - |
| `Sha256` | 1024 | 821.8 μs | - |
| `Blake2b` | 1024 | 940.3 μs | - |
| `Blake3` | 1024 | 900.8 μs | - |
| `Sha3_256` | 1024 | 781.9 μs | - |
| `HmacSha256` | 1024 | 803.0 μs | - |
| `HkdfSha256` | 1024 | 1,054.0 μs | - |

### `SignatureBenchmarks`

| Method | Mean (Dry) | Allocated |
| --- | ---: | ---: |
| `Ed25519Sign` | 12.564 ms | - |
| `Ed25519Verify` | 11.873 ms | - |
| `Ed448Sign` | 16.048 ms | - |
| `Ed448Verify` | 20.596 ms | - |
| `EcdsaP256Sign` | 2.495 ms | - |
| `EcdsaP256Verify` | 3.056 ms | - |
| `Rsa2048Sign` | 2.244 ms | - |
| `Rsa2048Verify` | 2.335 ms | - |
| `MLDsa65Sign` | 2.874 ms | - |
| `MLDsa65Verify` | 1.850 ms | - |

### `PqcBenchmarks`

| Method | Mean (Dry) | Allocated |
| --- | ---: | ---: |
| `MLKem768GenerateKeyPair` | 2.289 ms | 11,496 B |
| `MLKem768Encapsulate` | 1.526 ms | - |
| `MLKem768Decapsulate` | 2.052 ms | - |
| `MLDsa65Sign` | 2.670 ms | - |
| `MLDsa65Verify` | 3.972 ms | - |
| `XWingGenerateKeyPair` | 1.815 ms | 13,192 B |
| `XWingEncapsulate` | 2.529 ms | - |
| `XWingDecapsulate` | 2.614 ms | - |
| `SlhDsaSha2_128fSign` | 66.971 ms | - |
| `SlhDsaSha2_128fVerify` | 11.891 ms | - |
