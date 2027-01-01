# Benchmarks

`HeroCrypt.Benchmarks` is a [BenchmarkDotNet](https://benchmarkdotnet.org/) suite covering head-to-head comparisons against `.NET BCL` and `BouncyCastle.Cryptography 2.7.0`, AEAD ciphers (including the `1.6.0` `AesOcb`, `AesCcm`, and `AesSiv` Span APIs), hashing/KDF primitives, classical and post-quantum digital signatures, and post-quantum / hybrid KEMs. All benchmark classes enable `[MemoryDiagnoser]` to track managed allocations alongside execution time.

## Suite Overview

| Class | Benchmarks | Scope | Parameters |
| --- | ---: | --- | --- |
| `ComparisonBenchmarks` | 43 | Head-to-head HeroCrypt vs `.NET BCL` vs `BouncyCastle.Cryptography 2.7.0` (AEAD, hashes, signatures, `ML-KEM-768`) | `1024 B` AEAD/hash, `256 B` signatures |
| `AeadBenchmarks` | 36 | `Crypto.TryEncrypt*` / `TryDecrypt*` for AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-EAX, AES-OCB, AES-CCM, AES-SIV, and Ascon-128a | `PayloadSize` ∈ `{64, 1024}` |
| `HashAndKdfBenchmarks` | 12 | `Crypto.TryHashSha256`, `TryHashBlake2b`, `TryHashBlake3`, `TryHashSha3_256`, `TryComputeHmacSha256`, and `HkdfBuilder.TryDeriveKey` (SHA-256) | `PayloadSize` ∈ `{64, 1024}` |
| `SignatureBenchmarks` | 10 | Ed25519, Ed448, ECDSA P-256 (`EcdsaKeyHandle`), RSA-2048 PKCS#1 v1.5 (`RsaKeyHandle`), and ML-DSA-65 (`MLDsaKeyHandle`) sign and verify | Fixed `256 B` message |
| `PqcBenchmarks` | 10 | ML-KEM-768 (keygen/encap/decap), ML-DSA-65 (sign/verify via `MLDsaCore`), X-Wing hybrid KEM (keygen/encap/decap), and SLH-DSA-SHA2-128f (sign/verify) | Fixed `256 B` message |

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
| `AesGcmEncrypt_HeroCrypt` | 2,395.3 ns | 985.2 ns | 54.00 ns | 0.0076 | 80 B | 5.4× faster & 22× less alloc than BC; one-shot wrapper |
| `AesGcmEncrypt_Bcl` | 640.5 ns | 234.7 ns | 12.87 ns | - | - | Pre-instantiated `AesGcm` |
| `AesGcmEncrypt_BouncyCastle` | 12,985.0 ns | 14,231.0 ns | 780.00 ns | 0.1984 | 1,768 B | Alternating nonce (`nonce12` / `nonce12Alt`) |
| `AesGcmDecrypt_HeroCrypt` | 2,209.8 ns | 3,016.1 ns | 165.32 ns | 0.0038 | 40 B | 6.5× faster & 45× less alloc than BC; one-shot wrapper |
| `AesGcmDecrypt_Bcl` | 696.8 ns | 1,275.1 ns | 69.89 ns | - | - | Pre-instantiated `AesGcm` |
| `AesGcmDecrypt_BouncyCastle` | 14,459.8 ns | 15,030.0 ns | 823.84 ns | 0.1984 | 1,784 B | Pure-managed `GcmBlockCipher` |
| `ChaCha20Poly1305Encrypt_HeroCrypt` | 31,305.5 ns | 49,487.7 ns | 2,712.59 ns | - | - | 0 B; optimization target (7.0× vs BCL, 7.3× vs BC) |
| `ChaCha20Poly1305Encrypt_Bcl` | 4,490.6 ns | 3,015.2 ns | 165.27 ns | - | - | Pre-instantiated `ChaCha20Poly1305` |
| `ChaCha20Poly1305Encrypt_BouncyCastle` | 4,311.0 ns | 3,577.0 ns | 196.10 ns | 0.0305 | 288 B | Alternating nonce (`nonce12` / `nonce12Alt`) |
| `ChaCha20Poly1305Decrypt_HeroCrypt` | 32,652.4 ns | 25,781.1 ns | 1,413.15 ns | - | - | 0 B; optimization target (7.8× vs BCL, 4.9× vs BC) |
| `ChaCha20Poly1305Decrypt_Bcl` | 4,190.8 ns | 5,206.0 ns | 285.36 ns | - | - | Pre-instantiated `ChaCha20Poly1305` |
| `ChaCha20Poly1305Decrypt_BouncyCastle` | 6,698.0 ns | 2,331.3 ns | 127.79 ns | 0.0381 | 368 B | Pure-managed `ChaCha20Poly1305` |

#### Hashing (`1024 B` payload)

| Method | Mean | Error | StdDev | Gen0 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `Sha256_HeroCrypt` | 1,691.0 ns | 1,717.1 ns | 94.12 ns | - | - | 5.9× faster than BC; parity with BCL |
| `Sha256_Bcl` | 1,557.5 ns | 1,349.4 ns | 73.97 ns | - | - | Native `SHA256.TryHashData` |
| `Sha256_BouncyCastle` | 9,940.3 ns | 13,243.4 ns | 725.91 ns | - | - | Pure-managed `Sha256Digest` |
| `Blake2b_HeroCrypt` | 24,252.8 ns | 19,355.8 ns | 1,060.96 ns | - | - | 0 B; optimization target (8.6× vs BC) |
| `Blake2b_BouncyCastle` | 2,815.1 ns | 2,058.9 ns | 112.86 ns | - | - | `Blake2bDigest(512)` |
| `Sha3_256_HeroCrypt` | 6,994.5 ns | 5,580.9 ns | 305.91 ns | - | - | 0 B; parity with BC |
| `Sha3_256_BouncyCastle` | 6,840.1 ns | 3,020.8 ns | 165.58 ns | - | - | `Sha3Digest(256)` |

#### Digital Signatures (`256 B` message)

| Method | Mean | Error | StdDev | Gen0 | Gen1 | Allocated | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `Ed25519Sign_HeroCrypt` | 5,633,547.9 ns | 6,876,169.4 ns | 376,906.05 ns | - | - | - | 0 B; optimization target (75× vs BC) |
| `Ed25519Sign_BouncyCastle` | 75,201.8 ns | 71,014.9 ns | 3,892.56 ns | 0.1221 | - | 1,977 B | `Ed25519Signer` |
| `Ed25519Verify_HeroCrypt` | 5,586,536.8 ns | 12,782,793.4 ns | 700,668.04 ns | - | - | - | 0 B; optimization target (41× vs BC) |
| `Ed25519Verify_BouncyCastle` | 135,890.3 ns | 182,999.6 ns | 10,030.83 ns | 0.4883 | - | 5,537 B | `Ed25519Signer` |
| `Ed448Sign_HeroCrypt` | 12,494,334.4 ns | 11,175,216.3 ns | 612,551.32 ns | - | - | - | 0 B; optimization target (35× vs BC) |
| `Ed448Sign_BouncyCastle` | 356,409.2 ns | 348,031.9 ns | 19,076.80 ns | 0.9766 | - | 10,370 B | `Ed448Signer` |
| `Ed448Verify_HeroCrypt` | 13,343,746.9 ns | 9,615,168.1 ns | 527,039.81 ns | - | - | - | 0 B; optimization target (18× vs BC) |
| `Ed448Verify_BouncyCastle` | 740,548.2 ns | 1,444,827.2 ns | 79,195.85 ns | 0.9766 | - | 8,843 B | `Ed448Signer` |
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
| `MLKem768Encap_HeroCrypt` | 90,549.3 ns | 36,365.8 ns | 1,993.33 ns | - | 73 B | 1.5× faster & 256× less alloc than BC |
| `MLKem768Encap_BouncyCastle` | 137,460.7 ns | 83,454.6 ns | 4,574.43 ns | 2.1973 | 18,681 B | `MLKemEncapsulator` |
| `MLKem768Decap_HeroCrypt` | 57,586.2 ns | 148,968.0 ns | 8,165.44 ns | - | - | 3.0× faster & 0 B vs 23.8 KB |
| `MLKem768Decap_BouncyCastle` | 175,396.7 ns | 150,091.9 ns | 8,227.04 ns | 2.6855 | 23,841 B | `MLKemDecapsulator` |

> **Note:** On `ComparisonBenchmarks`, `AesGcmEncrypt_BouncyCastle` (12,985.0 ns / 1,768 B) and `ChaCha20Poly1305Encrypt_BouncyCastle` (4,311.0 ns / 288 B) were measured in a follow-up `--job short` pass on the same machine after fixing the alternating-nonce toggle; the other 41 rows come from the initial `--job short` pass.

### `AeadBenchmarks`

| Method | PayloadSize | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `AesGcmEncrypt` | 64 | 2,145.3 ns | 2,552.0 ns | 139.88 ns | 0.0076 | 80 B |
| `AesGcmDecrypt` | 64 | 1,628.9 ns | 1,769.8 ns | 97.01 ns | 0.0038 | 40 B |
| `ChaCha20Poly1305Encrypt` | 64 | 3,935.8 ns | 2,407.6 ns | 131.97 ns | - | - |
| `ChaCha20Poly1305Decrypt` | 64 | 4,332.2 ns | 8,225.2 ns | 450.85 ns | - | - |
| `XChaCha20Poly1305Encrypt` | 64 | 5,996.0 ns | 2,220.2 ns | 121.70 ns | - | - |
| `XChaCha20Poly1305Decrypt` | 64 | 7,413.4 ns | 13,563.6 ns | 743.47 ns | - | - |
| `AesGcmSivEncrypt` | 64 | 7,288.8 ns | 7,986.9 ns | 437.79 ns | 0.0839 | 728 B |
| `AesGcmSivDecrypt` | 64 | 7,726.8 ns | 5,539.2 ns | 303.62 ns | 0.0763 | 728 B |
| `AesEaxEncrypt` | 64 | 4,734.7 ns | 16,738.3 ns | 917.48 ns | 0.0534 | 456 B |
| `AesEaxDecrypt` | 64 | 5,201.2 ns | 12,614.0 ns | 691.42 ns | 0.0534 | 456 B |
| `AesOcbEncrypt` | 64 | 4,000.6 ns | 7,023.2 ns | 384.96 ns | 0.0534 | 456 B |
| `AesOcbDecrypt` | 64 | 7,077.1 ns | 5,951.4 ns | 326.22 ns | 0.0839 | 736 B |
| `AesCcmEncrypt` | 64 | 4,211.6 ns | 9,250.4 ns | 507.05 ns | 0.0534 | 456 B |
| `AesCcmDecrypt` | 64 | 4,249.8 ns | 1,163.9 ns | 63.80 ns | 0.0534 | 456 B |
| `AesSivEncrypt` | 64 | 5,631.4 ns | 3,614.3 ns | 198.11 ns | 0.0839 | 728 B |
| `AesSivDecrypt` | 64 | 5,861.3 ns | 4,944.0 ns | 271.00 ns | 0.0839 | 728 B |
| `Ascon128aEncrypt` | 64 | 860.7 ns | 1,035.2 ns | 56.74 ns | - | - |
| `Ascon128aDecrypt` | 64 | 1,194.3 ns | 1,519.0 ns | 83.26 ns | - | - |
| `AesGcmEncrypt` | 1024 | 2,434.8 ns | 836.6 ns | 45.86 ns | 0.0076 | 80 B |
| `AesGcmDecrypt` | 1024 | 2,346.8 ns | 5,972.7 ns | 327.38 ns | 0.0038 | 40 B |
| `ChaCha20Poly1305Encrypt` | 1024 | 32,015.8 ns | 26,406.5 ns | 1,447.43 ns | - | - |
| `ChaCha20Poly1305Decrypt` | 1024 | 33,279.4 ns | 29,665.4 ns | 1,626.06 ns | - | - |
| `XChaCha20Poly1305Encrypt` | 1024 | 34,977.4 ns | 106,154.2 ns | 5,818.67 ns | - | - |
| `XChaCha20Poly1305Decrypt` | 1024 | 37,206.2 ns | 47,801.0 ns | 2,620.13 ns | - | - |
| `AesGcmSivEncrypt` | 1024 | 33,695.9 ns | 33,950.9 ns | 1,860.96 ns | 0.0610 | 728 B |
| `AesGcmSivDecrypt` | 1024 | 33,803.7 ns | 24,893.8 ns | 1,364.52 ns | 0.0610 | 728 B |
| `AesEaxEncrypt` | 1024 | 23,031.9 ns | 10,006.5 ns | 548.49 ns | 0.0305 | 456 B |
| `AesEaxDecrypt` | 1024 | 22,308.2 ns | 10,089.3 ns | 553.03 ns | 0.0305 | 456 B |
| `AesOcbEncrypt` | 1024 | 20,600.2 ns | 13,140.8 ns | 720.29 ns | 0.0305 | 456 B |
| `AesOcbDecrypt` | 1024 | 31,169.4 ns | 49,504.8 ns | 2,713.53 ns | 0.0610 | 736 B |
| `AesCcmEncrypt` | 1024 | 29,501.6 ns | 91,867.4 ns | 5,035.56 ns | - | 456 B |
| `AesCcmDecrypt` | 1024 | 27,054.9 ns | 26,681.0 ns | 1,462.48 ns | 0.0305 | 456 B |
| `AesSivEncrypt` | 1024 | 32,041.4 ns | 62,577.0 ns | 3,430.06 ns | 0.0610 | 728 B |
| `AesSivDecrypt` | 1024 | 33,076.0 ns | 60,306.1 ns | 3,305.58 ns | 0.0610 | 728 B |
| `Ascon128aEncrypt` | 1024 | 5,400.7 ns | 11,407.7 ns | 625.30 ns | - | - |
| `Ascon128aDecrypt` | 1024 | 5,911.1 ns | 4,641.5 ns | 254.42 ns | - | - |

### `HashAndKdfBenchmarks`

| Method | PayloadSize | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Sha256` | 64 | 669.5 ns | 1,643.4 ns | 90.08 ns | - | - |
| `Blake2b` | 64 | 3,861.2 ns | 7,355.4 ns | 403.17 ns | - | - |
| `Blake3` | 64 | 2,601.1 ns | 8,314.0 ns | 455.72 ns | - | - |
| `Sha3_256` | 64 | 1,266.9 ns | 2,765.6 ns | 151.59 ns | - | - |
| `HmacSha256` | 64 | 760.4 ns | 783.9 ns | 42.97 ns | - | - |
| `HkdfSha256` | 64 | 2,433.2 ns | 3,619.5 ns | 198.40 ns | 0.0038 | 32 B |
| `Sha256` | 1024 | 1,908.6 ns | 757.0 ns | 41.49 ns | - | - |
| `Blake2b` | 1024 | 30,698.0 ns | 9,660.7 ns | 529.53 ns | - | - |
| `Blake3` | 1024 | 40,670.8 ns | 3,792.5 ns | 207.88 ns | - | - |
| `Sha3_256` | 1024 | 8,161.1 ns | 2,574.7 ns | 141.13 ns | - | - |
| `HmacSha256` | 1024 | 1,973.0 ns | 2,431.9 ns | 133.30 ns | - | - |
| `HkdfSha256` | 1024 | 3,300.1 ns | 3,789.6 ns | 207.72 ns | 0.0038 | 32 B |

### `SignatureBenchmarks`

| Method | Mean | Error | StdDev | Allocated |
| --- | ---: | ---: | ---: | ---: |
| `Ed25519Sign` | 6,865.34 μs | 20,423.92 μs | 1,119.504 μs | - |
| `Ed25519Verify` | 6,221.76 μs | 11,068.04 μs | 606.677 μs | - |
| `Ed448Sign` | 11,010.00 μs | 10,012.33 μs | 548.809 μs | - |
| `Ed448Verify` | 13,216.94 μs | 29,035.39 μs | 1,591.528 μs | - |
| `EcdsaP256Sign` | 390.76 μs | 138.45 μs | 7.589 μs | 210 B |
| `EcdsaP256Verify` | 334.19 μs | 437.86 μs | 24.001 μs | 210 B |
| `Rsa2048Sign` | 1,010.99 μs | 1,619.84 μs | 88.789 μs | - |
| `Rsa2048Verify` | 36.68 μs | 56.98 μs | 3.123 μs | - |
| `MLDsa65Sign` | 1,388.64 μs | 878.37 μs | 48.146 μs | - |
| `MLDsa65Verify` | 157.04 μs | 226.93 μs | 12.439 μs | - |

### `PqcBenchmarks`

| Method | Mean | Error | StdDev | Gen0 | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MLKem768GenerateKeyPair` | 200.93 μs | 220.82 μs | 12.104 μs | 0.4883 | 4,936 B |
| `MLKem768Encapsulate` | 97.68 μs | 82.65 μs | 4.530 μs | - | 73 B |
| `MLKem768Decapsulate` | 69.71 μs | 346.62 μs | 19.000 μs | - | - |
| `MLDsa65Sign` | 1,736.32 μs | 918.60 μs | 50.352 μs | - | - |
| `MLDsa65Verify` | 512.42 μs | 1,074.84 μs | 58.915 μs | - | 74 B |
| `XWingGenerateKeyPair` | 407.67 μs | 146.09 μs | 8.008 μs | 0.4883 | 6,610 B |
| `XWingEncapsulate` | 563.22 μs | 539.23 μs | 29.557 μs | - | 404 B |
| `XWingDecapsulate` | 364.48 μs | 598.68 μs | 32.816 μs | - | 194 B |
| `SlhDsaSha2_128fSign` | 69,568.15 μs | 45,820.78 μs | 2,511.591 μs | - | - |
| `SlhDsaSha2_128fVerify` | 4,372.22 μs | 10,405.33 μs | 570.351 μs | - | 404 B |

## Key Takeaways & Known Optimization Targets (Identified by `v1.6.0` Baseline)

### Strengths

- **Post-quantum KEM & verification lead:** `ML-KEM-768` decapsulation runs **3.0× faster with `0 B`** vs BouncyCastle `23,841 B`; encapsulation runs **1.5× faster with `73 B`** vs `18,681 B` (256× less allocation). `ML-DSA-65` verification via `MLDsaKeyHandle` runs **1.9× faster with `0 B`** vs BouncyCastle `95,034 B` (and **3.3× faster** than one-shot `MLDsaCore.VerifyRaw`).
- **Classical BCL parity with fewer allocations:** `RSA-2048` sign/verify match `.NET BCL` latency at **`0 B`** (vs `64 B` / `56 B`), `ECDSA P-256` matches BCL latency with **21% lower allocation** (`209–210 B` vs `266 B`), and `SHA-256` matches BCL at **`0 B`** (**5.9× faster** than BouncyCastle).
- **Lightweight AEAD & SHA-3:** `Ascon-128a` encrypts `1024 B` in **5.40 μs at `0 B`** (`64 B` in **0.86 μs**), and `SHA3-256` matches BouncyCastle at **`0 B`**.

### Optimization Targets (Queued for Follow-Up PR)

1. **`Ed25519` (41–75× slower than BouncyCastle, `0 B/op`):** `5.63 ms` sign / `5.59 ms` verify vs BouncyCastle `75.2 μs` / `135.9 μs` (`1,977–5,537 B`). Likely caused by scalar field/point arithmetic without precomputed basepoint tables or radix-2^25.5 / AVX2 optimizations.
2. **`Ed448` (18–35× slower than BouncyCastle, `0 B/op`):** `12.49 ms` sign / `13.34 ms` verify vs BouncyCastle `356.4 μs` / `740.5 μs` (`8,843–10,370 B`).
3. **`BLAKE2b` (8.6× slower than BouncyCastle, `0 B/op`):** `24.25 μs` (`1024 B`) vs BouncyCastle `2.82 μs`. `BLAKE3` (`40.67 μs` for `1024 B`) warrants a matching inner-loop audit.
4. **`ChaCha20-Poly1305` (4.9–7.8× slower than BCL / BouncyCastle, `0 B/op`):** `31.31 / 32.65 μs` (`1024 B`) vs `.NET BCL` `4.49 / 4.19 μs` and BouncyCastle `4.31 / 6.70 μs`.
5. **`ML-DSA-65` Sign (3.1× slower than BouncyCastle, `0 B` vs `126 KB`):** `1,541.1 μs` vs `494.1 μs` — investigate whether the cost is native OS provider overhead or rejection-sampling / NTT loop tuning.
6. **One-shot `AES-GCM` & `AesOcb`/`AesCcm`/`AesSiv`:** Explore reusable `AesGcmHandle` / pooled `Aes` cipher state to drop the remaining `40–80 B` on `Crypto.TryEncryptAesGcm` / `TryDecryptAesGcm` and `456–736 B` on the `1.6.0` AEAD Span APIs.
