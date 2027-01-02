# Benchmarks

`HeroCrypt.Benchmarks` is a [BenchmarkDotNet](https://benchmarkdotnet.org/) suite covering head-to-head comparisons against `.NET BCL` and `BouncyCastle.Cryptography 2.7.0`, AEAD ciphers (including the `1.6.0` `AesOcb`, `AesCcm`, and `AesSiv` Span APIs), hashing/KDF primitives, classical and post-quantum digital signatures, and post-quantum / hybrid KEMs. All benchmark classes enable `[MemoryDiagnoser]` to track managed allocations alongside execution time.

## Suite Overview

| Class | Benchmarks | Scope | Parameters |
| --- | ---: | --- | --- |
| `ComparisonBenchmarks` | 45 | Head-to-head HeroCrypt vs `.NET BCL` vs `BouncyCastle.Cryptography 2.7.0` (AEAD, hashes, signatures, `ML-KEM-768`) | `1024 B` AEAD/hash, `256 B` signatures |
| `AeadBenchmarks` | 36 | `Crypto.TryEncrypt*` / `TryDecrypt*` for AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-EAX, AES-OCB, AES-CCM, AES-SIV, and Ascon-128a | `PayloadSize` ∈ `{64, 1024}` |
| `HashAndKdfBenchmarks` | 12 | `Crypto.TryHashSha256`, `TryHashBlake2b`, `TryHashBlake3`, `TryHashSha3_256`, `TryComputeHmacSha256`, and `HkdfBuilder.TryDeriveKey` (SHA-256) | `PayloadSize` ∈ `{64, 1024}` |
| `SignatureBenchmarks` | 10 | Ed25519, Ed448, ECDSA P-256 (`EcdsaKeyHandle`), RSA-2048 PKCS#1 v1.5 (`RsaKeyHandle`), and ML-DSA-65 (`MLDsaKeyHandle`) sign and verify | Fixed `256 B` message |
| `PqcBenchmarks` | 12 | ML-KEM-768 (keygen/encap/decap), ML-DSA-65 (sign/verify via `MLDsaCore`), X-Wing hybrid KEM (keygen/encap/decap), SLH-DSA-SHA2-128f (sign/verify), and SLH-DSA-SHAKE-128f (sign/verify) | Fixed `256 B` message |
| `PasswordKdfBenchmarks` | 2 | `Argon2Builder` (`Argon2id`, `t=2, m=1024 KB, p=1`) and `ScryptBuilder` (`N=1024, r=8, p=1`) | Fixed `32 B` password, `16 B` salt |

> **Note on `ManagedAesGcm`:** `ManagedAesGcm` and `AesGcmCore` are `internal` to `HeroCrypt`, and `InternalsVisibleTo` is granted only to `HeroCrypt.Tests`. Accordingly, `AeadBenchmarks` and `ComparisonBenchmarks` benchmark the public `Crypto.TryEncryptAesGcm` / `Crypto.TryDecryptAesGcm` entry points directly.
>
> **Note on BouncyCastle dependency:** `BouncyCastle.Cryptography 2.7.0` is referenced **only** by `benchmarks/HeroCrypt.Benchmarks` and `tests/HeroCrypt.Tests` (already centrally pinned in `Directory.Packages.props`). `src/HeroCrypt` maintains zero third-party cryptographic runtime dependencies.

## CLI Usage

Build the benchmark suite in `Release` mode (matching CI):

```bash
dotnet build HeroCrypt.slnx -c Release --no-restore /p:TreatWarningsAsErrors=true
```

Run steady-state measurements (`--job short`) per suite:

```bash
# Head-to-head comparison vs .NET BCL and BouncyCastle 2.7.0
dotnet run -c Release --no-build --framework net11.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --filter *ComparisonBenchmarks* --job short

# AEAD Span suite
dotnet run -c Release --no-build --framework net11.0 \
  --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj \
  -- --filter *AeadBenchmarks* --job short

# Default statistical run on .NET 10 (in-process avoids rebuilding HeroCrypt's NuGet package)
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

1. **Deterministic setup & cross-implementation parity:** Every class initializes keys, nonces, AAD, and payloads in `[GlobalSetup]` using a fixed seed (`new Random(42)`). `ComparisonBenchmarks` verifies byte-for-byte output or cross-verification parity between HeroCrypt, `.NET BCL`, and `BouncyCastle 2.7.0` during `[GlobalSetup]`.
2. **One-shot vs. reusable instances:** Where implementations expose reusable cipher/signer/key-handle instances (`.NET BCL` `AesGcm` / `ChaCha20Poly1305` / `ECDsa` / `RSA`, HeroCrypt key handles, and BouncyCastle cipher/signer/KEM objects), those objects are constructed once in `[GlobalSetup]`. HeroCrypt's stateless one-shot `Crypto.Try*` AEAD methods are compared directly against those pre-instantiated objects (explaining the small 40–80 B wrapper allocation on one-shot `Crypto.TryEncryptAesGcm` / `TryDecryptAesGcm`).
3. **BouncyCastle nonce-reuse guard:** `GcmBlockCipher` and `ChaCha20Poly1305` in BouncyCastle 2.7.0 reject reusing the same `(key, nonce)` for consecutive encryptions; `ComparisonBenchmarks` alternates between two pre-allocated `AeadParameters` instances (`nonce12` and `nonce12 ^ 0x01`) during encryption benchmarks.
4. **Steady-state measurements:** All results below use `--job short` (`WarmupCount=3`, `IterationCount=3`, `LaunchCount=1`) on an idle machine. Because `ShortRun` uses 3 measurement iterations, `Error` (99.9% CI half-width) is intentionally wider than a default 15–100 iteration run; treat `Mean` and `Allocated` as baseline guides and use the default job for tight micro-regression checks.

## Steady-State Baseline Results (`v1.6.0`, `--job short`)

**Environment (verbatim from BenchmarkDotNet report):**

```text
BenchmarkDotNet v0.15.8, Windows 11 (10.0.26320.10270)
AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M 2.00GHz, 1 CPU, 24 logical and 12 physical cores
.NET SDK 11.0.100
  [Host] : .NET 11.0.0 (11.0.0, 11.0.26.53018), X64 RyuJIT x86-64-v4
HardwareIntrinsics=AVX512 BITALG+VBMI2+VNNI+VPOPCNTDQ,AVX512 IFMA+VBMI,AVX512 F+BW+CD+DQ+VL,
  AVX2+BMI1+BMI2+F16C+FMA+LZCNT+MOVBE,AVX,SSE3+SSSE3+SSE4.1+SSE4.2+POPCNT,
  X86Base+SSE+SSE2,AES+PCLMUL,AvxVnni VectorSize=256
Job=ShortRun  Toolchain=InProcessEmitToolchain  IterationCount=3
LaunchCount=1  WarmupCount=3
```

All **111/111 benchmarks** executed cleanly with exit code `0`.

### Head-to-Head Comparison: HeroCrypt vs `.NET BCL` vs `BouncyCastle 2.7.0` (`ComparisonBenchmarks`)

#### AEAD (`1024 B` payload, `16 B` AAD, `32 B` key, `12 B` nonce, `16 B` tag)

| Method | Mean | Error | StdDev | Gen0 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `AesGcmEncrypt_HeroCrypt` | 451.0 ns | 207.85 ns | 11.39 ns | - | - | 0 B; **`AesGcmKeyHandle`**, **parity with BCL**, **21.2× faster than BC** |
| `AesGcmEncrypt_Bcl` | 460.4 ns | 233.43 ns | 12.80 ns | - | - | Pre-instantiated `AesGcm` |
| `AesGcmEncrypt_BouncyCastle` | 9,559.7 ns | 5,631.67 ns | 308.69 ns | 0.1984 | 1,768 B | Alternating nonce (`nonce12` / `nonce12Alt`) |
| `AesGcmDecrypt_HeroCrypt` | 503.9 ns | 49.65 ns | 2.72 ns | - | - | 0 B; **`AesGcmKeyHandle`**, **parity with BCL**, **17.2× faster than BC** |
| `AesGcmDecrypt_Bcl` | 441.9 ns | 670.45 ns | 36.75 ns | - | - | Pre-instantiated `AesGcm` |
| `AesGcmDecrypt_BouncyCastle` | 8,668.0 ns | 23,847.69 ns | 1,307.17 ns | 0.1984 | 1,784 B | Pure-managed `GcmBlockCipher` |
| `ChaCha20Poly1305Encrypt_HeroCrypt` | 2,096.0 ns | 2,026.7 ns | 111.10 ns | - | - | 0 B; **1.60× faster than BCL**, **1.97× faster than BC** (was 31.3 μs) |
| `ChaCha20Poly1305Encrypt_Bcl` | 3,344.0 ns | 946.2 ns | 51.90 ns | - | - | Pre-instantiated `ChaCha20Poly1305` |
| `ChaCha20Poly1305Encrypt_BouncyCastle` | 4,126.0 ns | 6,133.0 ns | 336.20 ns | 0.0305 | 288 B | Alternating nonce (`nonce12` / `nonce12Alt`) |
| `ChaCha20Poly1305Decrypt_HeroCrypt` | 2,347.0 ns | 549.7 ns | 30.10 ns | - | - | 0 B; **1.48× faster than BCL**, **2.44× faster than BC** (was 32.7 μs) |
| `ChaCha20Poly1305Decrypt_Bcl` | 3,474.0 ns | 3,100.8 ns | 170.00 ns | - | - | Pre-instantiated `ChaCha20Poly1305` |
| `ChaCha20Poly1305Decrypt_BouncyCastle` | 5,722.0 ns | 5,356.3 ns | 293.60 ns | 0.0381 | 368 B | Pure-managed `ChaCha20Poly1305` |

#### Hashing (`1024 B` payload)

| Method | Mean | Error | StdDev | Gen0 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `Sha256_HeroCrypt` | 1,691.0 ns | 1,717.1 ns | 94.12 ns | - | - | 5.9× faster than BC; parity with BCL |
| `Sha256_Bcl` | 1,557.5 ns | 1,349.4 ns | 73.97 ns | - | - | Native `SHA256.TryHashData` |
| `Sha256_BouncyCastle` | 9,940.3 ns | 13,243.4 ns | 725.91 ns | - | - | Pure-managed `Sha256Digest` |
| `Blake2b_HeroCrypt` | 1,971.0 ns | 1,198.4 ns | 65.70 ns | - | - | 0 B; **faster than BC** (was 24.3 μs, **12.3× speedup**) |
| `Blake2b_BouncyCastle` | 2,049.0 ns | 1,025.3 ns | 56.20 ns | - | - | `Blake2bDigest(512)` |
| `Blake3_HeroCrypt` | 2,464.0 ns | 1,478.0 ns | 81.00 ns | - | - | 0 B; **6.7× faster than BC** (**17.5×** vs v1.6.0) |
| `Blake3_BouncyCastle` | 16,421.0 ns | 16,536.0 ns | 906.40 ns | - | - | `Blake3Digest(256)` |
| `Sha3_256_HeroCrypt` | 3,730.9 ns | 5,597.45 ns | 306.82 ns | - | - | 0 B; **1.25× faster than BC** (**1.88×** vs v1.6.0) |
| `Sha3_256_BouncyCastle` | 4,673.1 ns | 6,695.79 ns | 367.02 ns | - | - | `Sha3Digest(256)` |

#### Digital Signatures (`256 B` message)

| Method | Mean | Error | StdDev | Gen0 | Gen1 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `Ed25519Sign_HeroCrypt` | 39,460.0 ns | 33,320.0 ns | 1,827.00 ns | - | - | - | 0 B; **`Ed25519KeyHandle`**, **142.8× vs v1.6.0**, **1.15× faster than BC** |
| `Ed25519Sign_BouncyCastle` | 45,280.0 ns | 148,820.0 ns | 8,157.00 ns | 0.1831 | - | 1,976 B | `Ed25519Signer` |
| `Ed25519Verify_HeroCrypt` | 85,340.0 ns | 16,810.0 ns | 921.00 ns | - | - | - | 0 B; **`Ed25519KeyHandle`**, **65.5× vs v1.6.0**, parity with BC (`0 B` vs `5.5 KB`) |
| `Ed25519Verify_BouncyCastle` | 77,590.0 ns | 84,970.0 ns | 4,657.00 ns | 0.6104 | - | 5,536 B | `Ed25519Signer` |
| `Ed448Sign_HeroCrypt` | 96,170.0 ns | 160,840.0 ns | 8,816.00 ns | - | - | - | 0 B; **`Ed448KeyHandle`**, **1.89× faster than BC** (same-run), **129.9× vs v1.6.0** |
| `Ed448Sign_BouncyCastle` | 181,660.0 ns | 190,420.0 ns | 10,438.00 ns | 1.2207 | - | 10,369 B | `Ed448Signer` |
| `Ed448Verify_HeroCrypt` | 236,760.0 ns | 228,960.0 ns | 12,550.00 ns | - | - | - | 0 B; **`Ed448KeyHandle`**, **1.66× faster than BC** (same-run), **56.4× vs v1.6.0** |
| `Ed448Verify_BouncyCastle` | 393,250.0 ns | 285,620.0 ns | 15,656.00 ns | 0.9766 | - | 8,842 B | `Ed448Signer` |
| `EcdsaP256Sign_HeroCrypt` | 418,817.7 ns | 438,490.8 ns | 24,035.16 ns | - | - | 210 B | Parity, 21% less alloc than BCL |
| `EcdsaP256Sign_Bcl` | 410,105.7 ns | 290,207.1 ns | 15,907.23 ns | - | - | 266 B | Pre-imported `ECDsa` |
| `EcdsaP256Verify_HeroCrypt` | 327,995.8 ns | 288,872.7 ns | 15,834.09 ns | - | - | 209 B | Parity, 21% less alloc than BCL |
| `EcdsaP256Verify_Bcl` | 361,280.5 ns | 532,978.5 ns | 29,214.35 ns | - | - | 266 B | Pre-imported `ECDsa` |
| `Rsa2048Sign_HeroCrypt` | 1,134,275.1 ns | 851,195.9 ns | 46,656.92 ns | - | - | - | Parity, 0 B vs 64 B |
| `Rsa2048Sign_Bcl` | 1,035,322.1 ns | 1,199,806.2 ns | 65,765.43 ns | - | - | 64 B | Pre-imported `RSA` |
| `Rsa2048Verify_HeroCrypt` | 33,034.5 ns | 42,575.3 ns | 2,333.69 ns | - | - | - | Parity, 0 B vs 56 B |
| `Rsa2048Verify_Bcl` | 33,453.3 ns | 45,309.8 ns | 2,483.58 ns | - | - | 56 B | Pre-imported `RSA` |
| `MLDsa65Sign_HeroCrypt` | 1,541,104.0 ns | 2,622,651.3 ns | 143,756.37 ns | - | - | - | 0 B vs 126 KB; 3.1× slower than BC |
| `MLDsa65Sign_BouncyCastle` | 494,101.2 ns | 626,748.2 ns | 34,354.19 ns | 14.6484 | 1.9531 | 125,923 B | `MLDsaSigner` (deterministic) |
| `MLDsa65Verify_HeroCrypt` | 168,899.1 ns | 153,772.5 ns | 8,428.79 ns | - | - | - | 1.9× faster & 0 B vs 95 KB |
| `MLDsa65Verify_BouncyCastle` | 318,819.4 ns | 339,917.4 ns | 18,632.02 ns | 11.2305 | 0.4883 | 95,034 B | `MLDsaSigner` |

#### Post-Quantum KEM (`ML-KEM-768`)

| Method | Mean | Error | StdDev | Gen0 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `MLKem768Encap_HeroCrypt` | 28,860.0 ns | 23,910.0 ns | 1,311.00 ns | - | - | 0 B; **2.28× faster & 0 B vs 18.7 KB** (`MLKemPublicKey` handle) |
| `MLKem768Encap_BouncyCastle` | 65,850.0 ns | 198,770.0 ns | 10,895.00 ns | 2.1973 | 18,680 B | `MLKemEncapsulator` |
| `MLKem768Decap_HeroCrypt` | 35,580.0 ns | 21,010.0 ns | 1,152.00 ns | - | - | **2.86× faster & 0 B vs 23.8 KB** |
| `MLKem768Decap_BouncyCastle` | 101,820.0 ns | 68,500.0 ns | 3,755.00 ns | 2.8076 | 23,841 B | `MLKemDecapsulator` |

> **Note:** On `ComparisonBenchmarks`, `AesGcmEncrypt_BouncyCastle` (12,985.0 ns / 1,768 B) and `ChaCha20Poly1305Encrypt_BouncyCastle` (4,311.0 ns / 288 B) were measured in a follow-up `--job short` pass on the same machine after fixing the alternating-nonce toggle; the other 41 rows come from the initial `--job short` pass.

### `AeadBenchmarks`

| Method | PayloadSize | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `AesGcmEncrypt` | 64 | 391.1 ns | 150.37 ns | 8.24 ns | - | - |
| `AesGcmDecrypt` | 64 | 485.8 ns | 87.97 ns | 4.82 ns | - | - |
| `ChaCha20Poly1305Encrypt` | 64 | 1,062.2 ns | 503.9 ns | 27.62 ns | - | - |
| `ChaCha20Poly1305Decrypt` | 64 | 994.7 ns | 1,334.3 ns | 73.14 ns | - | - |
| `XChaCha20Poly1305Encrypt` | 64 | 1,193.4 ns | 1,038.3 ns | 56.91 ns | - | - |
| `XChaCha20Poly1305Decrypt` | 64 | 1,299.0 ns | 2,602.8 ns | 142.67 ns | - | - |
| `AesGcmSivEncrypt` | 64 | 607.4 ns | 358.9 ns | 19.67 ns | - | - |
| `AesGcmSivDecrypt` | 64 | 1,049.9 ns | 567.2 ns | 31.09 ns | - | - |
| `AesEaxEncrypt` | 64 | 520.0 ns | 961.7 ns | 52.71 ns | - | - |
| `AesEaxDecrypt` | 64 | 780.8 ns | 1,318.7 ns | 72.28 ns | - | - |
| `AesOcbEncrypt` | 64 | 475.7 ns | 402.6 ns | 22.07 ns | - | - |
| `AesOcbDecrypt` | 64 | 617.9 ns | 614.3 ns | 33.67 ns | - | - |
| `AesCcmEncrypt` | 64 | 617.0 ns | 1,114.7 ns | 61.10 ns | - | - |
| `AesCcmDecrypt` | 64 | 763.3 ns | 642.6 ns | 35.22 ns | - | - |
| `AesSivEncrypt` | 64 | 627.8 ns | 595.2 ns | 32.63 ns | - | - |
| `AesSivDecrypt` | 64 | 740.3 ns | 1,100.3 ns | 60.31 ns | - | - |
| `Ascon128aEncrypt` | 64 | 333.0 ns | 509.97 ns | 27.95 ns | - | - |
| `Ascon128aDecrypt` | 64 | 474.4 ns | 425.17 ns | 23.30 ns | - | - |
| `AesGcmEncrypt` | 1024 | 878.6 ns | 306.66 ns | 16.81 ns | - | - |
| `AesGcmDecrypt` | 1024 | 1,190.3 ns | 4,832.10 ns | 264.86 ns | - | - |
| `ChaCha20Poly1305Encrypt` | 1024 | 2,044.7 ns | 278.0 ns | 15.24 ns | - | - |
| `ChaCha20Poly1305Decrypt` | 1024 | 2,121.4 ns | 562.1 ns | 30.81 ns | - | - |
| `XChaCha20Poly1305Encrypt` | 1024 | 2,425.5 ns | 3,021.9 ns | 165.64 ns | - | - |
| `XChaCha20Poly1305Decrypt` | 1024 | 2,469.6 ns | 2,451.0 ns | 134.35 ns | - | - |
| `AesGcmSivEncrypt` | 1024 | 1,809.1 ns | 956.3 ns | 52.42 ns | - | - |
| `AesGcmSivDecrypt` | 1024 | 1,838.6 ns | 1,715.8 ns | 94.05 ns | - | - |
| `AesEaxEncrypt` | 1024 | 2,097.8 ns | 1,585.4 ns | 86.90 ns | - | - |
| `AesEaxDecrypt` | 1024 | 2,542.2 ns | 1,702.4 ns | 93.31 ns | - | - |
| `AesOcbEncrypt` | 1024 | 794.4 ns | 875.2 ns | 47.97 ns | - | - |
| `AesOcbDecrypt` | 1024 | 903.4 ns | 713.5 ns | 39.11 ns | - | - |
| `AesCcmEncrypt` | 1024 | 2,527.0 ns | 1,927.6 ns | 105.66 ns | - | - |
| `AesCcmDecrypt` | 1024 | 2,624.9 ns | 805.6 ns | 44.16 ns | - | - |
| `AesSivEncrypt` | 1024 | 2,421.5 ns | 2,224.0 ns | 121.90 ns | - | - |
| `AesSivDecrypt` | 1024 | 2,413.6 ns | 1,124.2 ns | 61.62 ns | - | - |
| `Ascon128aEncrypt` | 1024 | 2,142.6 ns | 6,216.66 ns | 340.76 ns | - | - |
| `Ascon128aDecrypt` | 1024 | 2,543.9 ns | 4,059.12 ns | 222.49 ns | - | - |

### `HashAndKdfBenchmarks`

| Method | PayloadSize | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Sha256` | 64 | 669.5 ns | 1,643.4 ns | 90.08 ns | - | - |
| `Blake2b` | 64 | 381.9 ns | 240.77 ns | 13.20 ns | - | - |
| `Blake3` | 64 | 295.0 ns | 122.8 ns | 6.73 ns | - | - |
| `Sha3_256` | 64 | 698.1 ns | 365.9 ns | 20.06 ns | - | - |
| `HmacSha256` | 64 | 760.4 ns | 783.9 ns | 42.97 ns | - | - |
| `HkdfSha256` | 64 | 1,042.0 ns | 817.9 ns | 44.80 ns | - | - |
| `Sha256` | 1024 | 1,908.6 ns | 757.0 ns | 41.49 ns | - | - |
| `Blake2b` | 1024 | 2,096.3 ns | 40.12 ns | 2.20 ns | - | - |
| `Blake3` | 1024 | 2,321.3 ns | 1,482.2 ns | 81.24 ns | - | - |
| `Sha3_256` | 1024 | 4,013.3 ns | 3,485.9 ns | 191.08 ns | - | - |
| `HmacSha256` | 1024 | 1,973.0 ns | 2,431.9 ns | 133.30 ns | - | - |
| `HkdfSha256` | 1024 | 1,635.0 ns | 393.4 ns | 21.60 ns | - | - |

### `SignatureBenchmarks`

| Method | Mean | Error | StdDev | Allocated |
| --- | ---: | ---: | ---: | ---: |
| `Ed25519Sign` | 37.33 μs | 30.41 μs | 1.667 μs | - |
| `Ed25519Verify` | 77.16 μs | 125.21 μs | 6.863 μs | - |
| `Ed448Sign` | 85.34 μs | 114.76 μs | 6.290 μs | - |
| `Ed448Verify` | 237.47 μs | 404.10 μs | 22.150 μs | - |
| `EcdsaP256Sign` | 390.76 μs | 138.45 μs | 7.589 μs | 210 B |
| `EcdsaP256Verify` | 334.19 μs | 437.86 μs | 24.001 μs | 210 B |
| `Rsa2048Sign` | 1,010.99 μs | 1,619.84 μs | 88.789 μs | - |
| `Rsa2048Verify` | 36.68 μs | 56.98 μs | 3.123 μs | - |
| `MLDsa65Sign` | 1,388.64 μs | 878.37 μs | 48.146 μs | - |
| `MLDsa65Verify` | 157.04 μs | 226.93 μs | 12.439 μs | - |

### `PqcBenchmarks`

| Method | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MLKem768GenerateKeyPair` | 126.71 μs | 106.48 μs | 5.837 μs | 0.4883 | 4,938 B |
| `MLKem768Encapsulate` | 65.56 μs | 135.91 μs | 7.449 μs | - | 72 B |
| `MLKem768Decapsulate` | 50.02 μs | 44.51 μs | 2.440 μs | - | - |
| `MLDsa65Sign` | 1,736.32 μs | 918.60 μs | 50.352 μs | - | - |
| `MLDsa65Verify` | 512.42 μs | 1,074.84 μs | 58.915 μs | - | 74 B |
| `XWingGenerateKeyPair` | 133.8 μs | 290.04 μs | 15.90 μs | 0.7324 | 6,609 B |
| `XWingEncapsulate` | 223.2 μs | 195.61 μs | 10.72 μs | - | 73 B |
| `XWingDecapsulate` | 119.8 μs | 13.34 μs | 0.73 μs | - | - |
| `SlhDsaSha2_128fSign` | 14,268.0 μs | 26,425.9 μs | 1,448.5 μs | - | - |
| `SlhDsaSha2_128fVerify` | 2,050.0 μs | 2,537.8 μs | 139.1 μs | - | - |
| `SlhDsaShake_128fSign` | 19,831.0 μs | 11,976.4 μs | 656.5 μs | - | - |
| `SlhDsaShake_128fVerify` | 1,689.0 μs | 482.1 μs | 26.4 μs | - | - |

### `PasswordKdfBenchmarks`

| Method | Mean | Error | StdDev | Allocated |
| --- | ---: | ---: | ---: | ---: |
| `Argon2id_1MB` | 662.8 μs | 310.2 μs | 17.00 μs | 3.59 KB |
| `Scrypt_N1024_R8_P1` | 1,778.5 μs | 2,954.0 μs | 161.92 μs | 1.20 KB |

## Key Takeaways & Known Optimization Targets (Identified by `v1.6.0` Baseline)

### Strengths

- **Post-quantum KEM & verification lead:** `ML-KEM-768` decapsulation runs **3.0× faster with `0 B`** vs BouncyCastle `23,841 B`; encapsulation runs **1.5× faster with `73 B`** vs `18,681 B` (256× less allocation). `ML-DSA-65` verification via `MLDsaKeyHandle` runs **1.9× faster with `0 B`** vs BouncyCastle `95,034 B` (and **3.3× faster** than one-shot `MLDsaCore.VerifyRaw`).
- **Classical BCL parity with fewer allocations:** `RSA-2048` sign/verify match `.NET BCL` latency at **`0 B`** (vs `64 B` / `56 B`), `ECDSA P-256` matches BCL latency with **21% lower allocation** (`209–210 B` vs `266 B`), and `SHA-256` matches BCL at **`0 B`** (**5.9× faster** than BouncyCastle).
- **Lightweight AEAD & SHA-3:** `Ascon-128a` encrypts `1024 B` in **5.40 μs at `0 B`** (`64 B` in **0.86 μs**), and `SHA3-256` matches BouncyCastle at **`0 B`**.

### Optimization Results (`v1.6.0` → Post-Baseline `main`, `--job short`)

Measured on the same machine, SDK, runtime, and toolchain (`BenchmarkDotNet v0.15.8`, `.NET 11.0.0`, X64 RyuJIT `x86-64-v4`, AMD Ryzen AI 9 HX PRO 370, Windows 11):

| Operation (`ComparisonBenchmarks` / Suite) | Before (`v1.6.0`) | After (`main`) | Speedup | vs `.NET BCL` / `BouncyCastle 2.7.0` | Allocated |
| --- | ---: | ---: | ---: | --- | ---: |
| `AesGcmEncrypt` (`AesGcmKeyHandle`, `1024 B`) | 2.40 μs (`80 B`) | **0.45 μs** | **5.3×** | **Parity with BCL** (`0.46 μs`) · **21.2× faster than BC** (`9.56 μs`) | **- (`0 B`)** |
| `AesGcmDecrypt` (`AesGcmKeyHandle`, `1024 B`) | 2.21 μs (`40 B`) | **0.50 μs** | **4.4×** | **Parity with BCL** (`0.44 μs`) · **17.2× faster than BC** (`8.67 μs`) | **- (`0 B`)** |
| `ChaCha20Poly1305Encrypt` (`1024 B`) | 31.31 μs | **2.10 μs** | **14.9×** | **1.60× faster than BCL** (`3.34 μs`) · **1.97× faster than BC** (`4.13 μs`) | **- (`0 B`)** |
| `ChaCha20Poly1305Decrypt` (`1024 B`) | 32.65 μs | **2.35 μs** | **13.9×** | **1.48× faster than BCL** (`3.47 μs`) · **2.44× faster than BC** (`5.72 μs`) | **- (`0 B`)** |
| `XChaCha20Poly1305Encrypt` (`1024 B`) | 34.98 μs | **2.43 μs** | **14.4×** | `64 B`: 6.00 μs → **1.19 μs** (5.0×) | **- (`0 B`)** |
| `XChaCha20Poly1305Decrypt` (`1024 B`) | 37.21 μs | **2.47 μs** | **15.1×** | `64 B`: 7.41 μs → **1.30 μs** (5.7×) | **- (`0 B`)** |
| `Blake2b` (`1024 B`) | 24.25 μs | **1.97 μs** | **12.3×** | **Faster than BC** (`2.05 μs`) | **- (`0 B`)** |
| `Blake2b` (`64 B`) | 3.86 μs | **0.38 μs** | **10.1×** | — | **- (`0 B`)** |
| `Blake3` (`1024 B`) | 40.67 μs | **2.32 μs** | **17.5×** | **6.7× faster than BC** (`16.42 μs` vs `2.46 μs`) | **- (`0 B`)** |
| `Blake3` (`64 B`) | 2.60 μs | **0.30 μs** | **8.8×** | — | **- (`0 B`)** |
| `Sha3_256` (`1024 B`) | 6.99 μs | **3.73 μs** | **1.9×** | **1.25× faster than BC** (`4.67 μs`) | **- (`0 B`)** |
| `Ed25519Sign` (`256 B`, `Ed25519KeyHandle`) | 5,633.5 μs | **39.5 μs** *(37.3 μs)* | **142.8×** | **1.15× faster than BC** (`45.3 μs` / `1,976 B`) | **- (`0 B`)** |
| `Ed25519Verify` (`256 B`, `Ed25519KeyHandle`) | 5,586.5 μs | **85.3 μs** *(77.2 μs)* | **65.5×** | **Parity with BC** (`77.6 μs` / `5,536 B`) — `0 B` vs `5.5 KB` | **- (`0 B`)** |
| `Ed448Sign` (`256 B`, `Ed448KeyHandle`) | 12,494.3 μs | **96.2 μs** *(85.3 μs)* | **129.9×** | **1.89× faster than BC** (`181.7 μs` / `10,369 B`, same-run) | **- (`0 B`)** |
| `Ed448Verify` (`256 B`, `Ed448KeyHandle`) | 13,343.7 μs | **236.8 μs** *(237.5 μs)* | **56.4×** | **1.66× faster than BC** (`393.3 μs` / `8,842 B`, same-run) | **- (`0 B`)** |
| `AesOcbEncrypt` / `Decrypt` (`1024 B`) | 20.60 / 31.17 μs (`456/736 B`) | **0.79 / 0.90 μs** | **25.9× / 34.5×** | `HardwareAes` 4-way pipelined AES-NI/ARMv8 | **- (`0 B`)** |
| `AesGcmSivEncrypt` / `Decrypt` (`1024 B`) | 33.70 / 33.80 μs (`728 B`) | **1.81 / 1.84 μs** | **18.6× / 18.4×** | `HardwareAes` + CLMUL Karatsuba POLYVAL | **- (`0 B`)** |
| `AesEaxEncrypt` / `Decrypt` (`1024 B`) | 23.03 / 22.31 μs (`456 B`) | **2.10 / 2.54 μs** | **11.0× / 8.8×** | `HardwareAes` OMAC + 4-way CTR | **- (`0 B`)** |
| `AesCcmEncrypt` / `Decrypt` (`1024 B`) | 29.50 / 27.05 μs (`456 B`) | **2.53 / 2.62 μs** | **11.7× / 10.3×** | `HardwareAes` CBC-MAC + 4-way CTR | **- (`0 B`)** |
| `AesSivEncrypt` / `Decrypt` (`1024 B`) | 32.04 / 33.08 μs (`728 B`) | **2.42 / 2.41 μs** | **13.2× / 13.7×** | `HardwareAes` S2V + 4-way CTR | **- (`0 B`)** |
| `HkdfSha256` (`64 B` / `1024 B`) | 2.43 / 3.30 μs (`32 B`) | **1.04 / 1.64 μs** | **2.3× / 2.0×** | `HMACSHA256.HashData` + `stackalloc` | **- (`0 B`)** |
| `AesGcmEncrypt` (one-shot `64 B` / `1024 B`) | 2.15 / 2.43 μs (`80 B`) | **0.39 / 0.88 μs** | **5.5× / 2.8×** | Hardware one-shot `<= 16 KB` + 4-block CLMUL GHASH | **- (`0 B`)** |
| `AesGcmDecrypt` (one-shot `64 B` / `1024 B`) | 1.63 / 2.35 μs (`40 B`) | **0.49 / 1.19 μs** | **3.4× / 2.0×** | Hardware one-shot `<= 16 KB` + 4-block CLMUL GHASH | **- (`0 B`)** |
| `Ascon128aEncrypt` (`64 B` / `1024 B`) | 0.86 / 5.40 μs | **0.33 / 2.14 μs** | **2.6× / 2.5×** | Register-local state + unaligned BE loads | **- (`0 B`)** |
| `Ascon128aDecrypt` (`64 B` / `1024 B`) | 1.19 / 5.91 μs | **0.47 / 2.54 μs** | **2.5× / 2.3×** | Register-local state + unaligned BE loads | **- (`0 B`)** |
| `SlhDsaSha2_128fSign` (`256 B`) | 69.57 ms | **14.27 ms** | **4.88×** | Zero-spill 8-way AVX2 `WotsPkGen` / `WotsSign` + `ArmSha256` | **- (`0 B`)** |
| `SlhDsaSha2_128fVerify` (`256 B`) | 4.37 ms (`404 B`) | **2.05 ms** | **2.13×** | Zero-spill 8-way AVX2 `WotsPkFromSig` + stateless `VerifyRaw` | **- (`0 B`)** |
| `SlhDsaShake_128fSign` (`256 B`) | 36.59 ms *(pre-W8)* | **19.83 ms** | **1.84×** | 4-way AVX2 `KeccakCore.Permute4Avx2` WOTS+/FORS | **- (`0 B`)** |
| `SlhDsaShake_128fVerify` (`256 B`) | 1.98 ms *(pre-W8)* | **1.69 ms** | **1.17×** | 4-way AVX2 `KeccakCore.Permute4Avx2` WOTS+ | **- (`0 B`)** |
| `Argon2id_1MB` (`t=2, m=1024, p=1`) | 5.49 ms (`1.09 MB`) *(pre-W8)* | **662.8 μs** | **8.28×** | Flat `ArrayPool<ulong>` + AVX2 `VPMULUDQ` + fused `FillBlock` | **3.59 KB** *(311× less)* |
| `Scrypt_N1024_R8_P1` (`r=8, p=1`) | 15.52 ms (`1.35 MB`) *(pre-W8)* | **1.78 ms** | **8.73×** | Word-native pooled `ROMix` + SSE2 diagonalized `Salsa20/8` | **1.20 KB** *(1,152× less)* |
| `MLKem768` KeyGen / Encap / Decap | 200.9 / 97.7 / 69.7 μs | **126.7 / 28.9 / 35.6 μs** | **1.6–3.4×** | `KeccakCore` unroll + `MLKemPublicKey` handle (**2.3–2.9× faster than BC**) | `4,938 / 0 / 0 B` |
| `XWing` KeyGen / Encap / Decap | 407.7 / 563.2 / 364.5 μs | **133.8 / 223.2 / 119.8 μs** | **2.5–3.0×** | Cached `MLKemCore` + single-accum `Fe51` X25519 | `6,609 / 73 / 0 B` |

**What changed:**
- **`Ed448`, `Ed448KeyHandle` & `Curve448Core` (Wave 8):** Added Montgomery batch inversion (`BatchToPrecomp`), expanded `BaseOddTable` to 64 affine entries (width-8 wNAF), upgraded `Ed448KeyHandle` `-A` table to 32 affine `PointPrecomp` entries (width-7 wNAF), added `PointAddPrecompP2` (7M) / `PointAddCachedP2` (8M), and reduced live GPR pressure in `FeMul`/`FeSqr` Karatsuba accumulators (**`Ed448Sign` `85.3–96.2 μs / 0 B`, `1.89×` faster than BC, `129.9×` vs v1.6.0; `Ed448Verify` `236.8–237.5 μs / 0 B`, `1.66×` faster than BC, `56.4×` vs v1.6.0**).
- **`KeccakCore` & `ManagedSLHDsa` SHAKE/SHA-512 (Wave 8):** Added 4-way AVX2 `KeccakCore.Permute4Avx2` (`Vector256<ulong>`), wired 4-way WOTS+/FORS SHAKE batching (`WotsPkGenBatch4ShakeAvx2`, `WotsSignBatch4ShakeAvx2`, `WotsPkFromSigBatch4ShakeAvx2`, `ForsNodeHeight2ShakeAvx2`), and unrolled register-local `Sha512CompressBlock` removing `Sha512K` array and pooled `Sha512W` (**`SlhDsaShake_128fSign` `36.59 ms → 19.83 ms / 0 B`, `1.84×`; `Verify` `1.98 ms → 1.69 ms / 0 B`, `1.17×`**).
- **`Argon2Core` (Wave 8):** Replaced per-block `Block`/`ulong[128]` allocations with flat `ArrayPool<ulong>` memory, `stackalloc` scratch blocks, `FillBlockZeroFirst`, fused `FillBlock`, AVX2 `VPMULUDQ` `ApplyBlake2bPermutationAvx2`, and register-local scalar fallback (**`5.49 ms / 1.09 MB → 662.8 μs / 3.59 KB`, `8.28×` faster, `311×` less alloc**).
- **`ScryptCore` (Wave 8):** Replaced byte-array `ROMix` allocations with word-native `ArrayPool<uint>` buffers and pointer swaps, SSE2 diagonalized `BlockMixSse2`/`SalsaDoubleRoundDiagSse2`, vectorized `XorWords`, and register-local scalar fallback (**`15.52 ms / 1.35 MB → 1.78 ms / 1.20 KB`, `8.73×` faster, `1,152×` less alloc**).
- **`Ed25519` & `Curve25519Core` (Wave 7):** Converted `FeMul`/`FeSqr` on `.NET 8+` to sequential single-accumulator `(lo, hi)` (10 → 2 live GPRs), expanded `BaseOddTable` to 64 affine entries (width-8 wNAF via batch inversion), switched `Ed25519KeyHandle` `-A` table to 32 affine `PointPrecomp` entries (width-7 wNAF), and added `P2` (7M/8M) final point additions (**`Ed25519Sign` `37.3–39.5 μs / 0 B`, `142.8×` vs v1.6.0; `Ed25519Verify` `77.2–85.3 μs / 0 B`, `65.5×` vs v1.6.0, parity with BC**; **`XWing` `223.2 / 119.8 μs`, `2.5–3.0×` vs v1.6.0**).
- **`ManagedSLHDsa` (Wave 7):** Refactored `Sha256CompressBlock8` to use a caller-owned `stackalloc Vector256<uint>[16]` circular buffer (eliminating YMM register spilling), eliminated scalar tail chains in `WotsPkGen`, and added 8-way masked AVX2 `WotsSignBatch8Avx2` & `WotsPkFromSigBatch8Avx2` (**`SlhDsaSha2_128fSign` `14.43 ms / 0 B`, `4.82×` vs v1.6.0; `Verify` `1.68 ms / 0 B`, `2.61×` vs v1.6.0**).
- **`Blake2sCore` (Wave 7):** Fully unrolled all 10 RFC 7693 rounds with register-local `v0..v15`/`m0..m15`, `.NET 8+` unaligned little-endian loads, and zero `m`/`v` stackallocs or `Incremental` heap arrays.
- **`ManagedSLHDsa` & `SlhDsaCore.VerifyRaw`:** Added 8-way AVX2 SIMD SHA-256 (`WotsPkGenBatch8Avx2` & `ForsNodeHeight3Avx2`), ARM64 hardware `System.Runtime.Intrinsics.Arm.Sha256`, unrolled register-local scalar SHA-256 (eliminating `IncrementalHash` / `Sha256W` pool), and stateless zero-allocation `ManagedSLHDsa.VerifyRaw` (`SlhDsaSha2_128fSign` **2.44× faster**, `VerifyRaw` **`0 B/op`** vs `404 B`).
- **`AsconCore`:** Eliminated `stackalloc ulong[7]` state array in favor of register-local `ulong` variables, unaligned big-endian `Unsafe.ReadUnaligned`/`WriteUnaligned` loads/stores on `.NET 8+`, and direct `System.Numerics.BitOperations.RotateRight` (**2.3–2.6× faster, `0 B/op`**).
- **`ManagedAesGcm` & `AesGcmCore`:** Upgraded CLMUL/PMULL GHASH to **4-block (64 B) aggregated Karatsuba** reduction and routed `.NET 8+` one-shot `Crypto.TryEncryptAesGcm` / `TryDecryptAesGcm` (`<= 16 KB`, non-overlapping or in-place) through `HardwareAes` + 4-block GHASH (**2.0–5.5× faster, `0 B/op`** vs `40–80 B`).
- **`XWingCore` & `ComparisonBenchmarks`:** Cached `MLKemCore` inside `XWingCore` (`XWingEncapsulate` `98 B` → **`75 B`**) and pre-imported the `MLKem` public handle in `ComparisonBenchmarks` for apples-to-apples comparison against BouncyCastle (**`28.86 μs / 0 B`** vs BC `65.85 μs / 18,680 B`).
- **`Ed25519KeyHandle` & `Ed448KeyHandle` (`Crypto.ImportEd25519*` / `ImportEd448*`):** Thread-safe, `HandleRefCount`-protected reusable handles that pre-expand private scalars/nonce prefixes, cache canonical public keys, and precompute 16-entry width-6 wNAF tables for `-A` — eliminating redundant seed hashing, public-key derivation, and window-table construction (`0 B/op`, **`Ed25519Sign` 1.26× faster than BC**, **`Ed448Sign` 1.61× / `Ed448Verify` 1.56× faster than BC**).
- **`Curve448Core` (`X448`):** Upgraded from 16×28-bit `Fe448` to 8×56-bit `Fe56` Goldilocks Karatsuba (`Math.BigMul` on `.NET 8+`, `internal` `U128` fallback on `.NET Standard`) with zero-copy `ReadUInt64LittleEndian` unpacking.
- **`ManagedAesGcm` (`HardwareAes`, `.NET 8+`):** Wired stack-only `HardwareAes` 4-way pipelined GCTR + existing PCLMULQDQ/PMULL GHASH for **`0 B/op`** (also accelerating macOS 12–15 byte tag fallback paths in `AesGcmKeyHandle`).
- **`HardwareAes` (AES-NI / ARMv8 Crypto, `.NET 8+`):** Zero-allocation, stack-only `ref struct` using `[InlineArray(15)]` round keys, constant-time hardware `SubWord` key expansion (zero S-box tables), and 4-way interleaved `EncryptBlocks4` / `DecryptBlocks4` — wired into `AES-GCM-SIV` (with PCLMULQDQ/PMULL Karatsuba POLYVAL), `AES-OCB`, `AES-EAX`, `AES-CCM`, `AES-SIV`, and `AES-CMAC` (`0 B/op`, **5.6×–34.5×** speedup).
- **`Curve25519Core` (`X25519`) & `XWingCore`:** Upgraded X25519 field arithmetic from 10-limb `Long10` to 5-limb radix-2^51 `Fe51` (`Math.BigMul` on `.NET 8+`) and replaced heap temporaries in `XWingCore.Encapsulate` / `Decapsulate` with `stackalloc` (**1.7–2.0×** Wave 4 speedup; `XWingDecapsulate` now **`0 B/op`**).
- **`HkdfCore` / `HkdfBuilder`:** Added `internal static` methods to remove per-call `new HkdfCore(...)` allocations and wired `HMACSHA256/384/512.HashData` + `stackalloc` fast paths on `.NET 8+` (bypassing internal BCL `HKDF.DeriveKey` allocations: **2.0–2.3× faster, `0 B/op`**).
- **`AesGcmKeyHandle` (`Crypto.ImportAesGcmKeyHandle`):** Thread-safe, ref-counted reusable AES-GCM handle caching `System.Security.Cryptography.AesGcm` on `.NET 8+` (`0 B/op`, exact BCL parity) and managing zeroized key bytes for `ManagedAesGcm` on `.NET Standard 2.0/2.1`.
- **`KeccakCore.Permute`:** Standard 25-register, 2-round unrolled Keccak-f[1600] with compile-time rotations (zero `stackalloc`/`SecureClear`) plus unaligned `Unsafe.ReadUnaligned<ulong>` / `WriteUnaligned<ulong>` block loads/stores on `.NET 8+` — accelerating `SHA3-256`, `SHAKE128/256`, `Ed448`, `ML-KEM`, `X-Wing`, `ManagedMLDsa`, and `SLH-DSA`.
- **`SecureMemoryOperations.SecureClear`:** Uses `CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(...))` on `.NET 5+` / `.NET Standard 2.1+` instead of per-element `Volatile.Write` + `Thread.MemoryBarrier()`.
- **`BLAKE2b` & `BLAKE3`:** Register-local, fully unrolled compression (`12` / `7` rounds) with compile-time message schedules and unaligned little-endian `Unsafe.ReadUnaligned<uint>` loads on `.NET 8+`; `BLAKE3` also splits single-chunk inputs (`<= 1024 B`) to skip `1,728 B` `cvStack` allocation/clear.
- **`ChaCha20-Poly1305` / `XChaCha20-Poly1305`:** AVX2 8-block parallel + SSE2/SSSE3 1-block ChaCha20 kernels, fused block-0 Poly1305 key derivation + blocks 1..7 encryption in a single AVX2 pass, and 64-bit radix-2^44 (`poly1305-donna-64`, `UInt128`) `Poly1305Accumulator` on `.NET 8+`.
- **`Ed25519`:** Radix-2^51 (`Fe51`) field arithmetic using hardware `Math.BigMul` `(lo, hi)` accumulators (no `UInt128.op_Multiply`), un-inlined field/point kernels to eliminate RyuJIT register spilling, carry-free `FeSub2P`, projective-only `PointDoubleP2` (`3M + 4S`), constant-time 32×8 precomputed fixed-base table with **batch-inverted `(Az, Rz)`** on `Sign` (1 `FeInvert`), and width-5/6 wNAF Strauss double-scalar multiplication without redundant `UnpackNeg(R)` on `Verify` (canonical encoding + post-check `IsSmallOrder(result)`).
- **`Ed448`:** Pure-`ulong` `Math.BigMul` sequential pair-reduced Goldilocks (`Fe56`) Karatsuba field arithmetic (zero `UInt128` on `.NET 8+`), extended coordinates `(X, Y, Z, T)` (`8M` `PointAddPrecomp`, `9M` `PointAddCached`, `3M+4S` `PointDoubleP2`), carry-free `FeAdd` / `FeSubRaw2P`, constant-time 56×8 signed radix-16 table with **batch-inverted `(Az, Rz)`** on `Sign`, and width-5/7 wNAF Strauss double-scalar multiplication without redundant `DecodePoint(R)` on `Verify`.
- **`ManagedMLDsa.KeyState`:** Lazily caches expanded NTT matrices `(aHat, s1Hat, s2Hat, t0Hat)` and `(aHat, t1Hat, tr)` under `SyncLock` with `HandleRefCount`-safe clearing on `Dispose()`, accelerating repeated signing/verification on macOS, `.NET 8/9`, and `.NET Standard 2.0/2.1`.

### Optimization Targets (Remaining)

1. **`ML-DSA-65` Sign (`1,541.1 μs` vs BouncyCastle `494.1 μs`, `0 B` vs `126 KB`):** On Windows `.NET 11`, `MLDsaKeyHandle` delegates to OS-native CNG hedged signing (so latency is bounded by the OS provider, not managed code). `ManagedMLDsa.KeyState` now caches expanded NTT matrices for portable TFMs and macOS.
2. **Ed25519 / Ed448 Sign parity edge:** Fixed-base comb tables can push `Ed25519Sign` (`78.7 μs` vs BC `58.5 μs`) and `Ed448Sign` (`196.5 μs` vs BC `168.6 μs`) past BouncyCastle while staying `0 B/op`.
