using System.Diagnostics;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Text;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.SlhDsa;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
using SystemMLKem = System.Security.Cryptography.MLKem;
using SystemSlhDsa = System.Security.Cryptography.SlhDsa;
#endif

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Parity, correctness, and allocation/performance verification tests for SIMD-accelerated and
/// pooled-buffer <see cref="ManagedAesGcm"/>, <see cref="ManagedMLKem"/>, <see cref="ManagedMLDsa"/>,
/// and <see cref="ManagedSLHDsa"/> engines.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class PqcAndGcmPerfParityTests(ITestOutputHelper output)
{
    // ─────────────────────────────────────────────────────────────────────────
    // 1. ManagedAesGcm: Hardware CLMUL vs Scalar GHASH Parity & All Tag Sizes
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ManagedAesGcm_HardwareGHash_MatchesScalarByteForByte_AcrossLengthsAadsAndEdgeBits()
    {
        byte[][] hashSubkeys =
        [
            new byte[16],
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // x^0
            [0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0], // x^63
            [0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0], // x^64
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01], // x^127
            Convert.FromHexString("66e94bd4ef8a2c3b884cfa59ca342b2e"), // NIST TC1/TC2 H
            Convert.FromHexString("b83b533708bf535d0aa6e52980d53b78"), // NIST TC3/TC4 H
            DeterministicBytes(16, 0xA5)
        ];

        int[] dataLengths = [0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 513, 1024, 4097];
        int[] aadLengths = [0, 1, 15, 16, 17, 31, 32, 65, 131];

        var hwTag = new byte[16];
        var scalarTag = new byte[16];

        foreach (var h in hashSubkeys)
        {
            for (var idx = 0; idx < dataLengths.Length; idx++)
            {
                var ctLen = dataLengths[idx];
                var aadLen = aadLengths[idx % aadLengths.Length];

                // Test unaligned slices by slicing from offset +1 and +3
                var ctBacking = DeterministicBytes(ctLen + 3, (byte)(idx + 19));
                var aadBacking = DeterministicBytes(aadLen + 5, (byte)(idx + 73));
                var ct = ctBacking.AsSpan(idx % 3, ctLen);
                var aad = aadBacking.AsSpan(idx % 5, aadLen);

                ManagedAesGcm.ComputeGHash(h, aad, ct, hwTag);
                ManagedAesGcm.ComputeGHashScalar(h, aad, ct, scalarTag);

                Assert.Equal(scalarTag, hwTag);
            }
        }
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void ManagedAesGcm_AllTagSizes12To16_AndUnalignedInputs_MatchBclAesGcm(int keySize)
    {
        var key = DeterministicBytes(keySize, (byte)(keySize + 3));
        var nonce = DeterministicBytes(12, (byte)(keySize + 9));
        int[] lengths = [0, 1, 15, 16, 17, 63, 64, 65, 257, 1025];
        int[] aadLengths = [0, 1, 16, 29, 64];
        var supportedSizes = System.Security.Cryptography.AesGcm.TagByteSizes;

        for (var tagSize = 12; tagSize <= 16; tagSize++)
        {
            var bclSupportsTag = tagSize >= supportedSizes.MinSize
                && tagSize <= supportedSizes.MaxSize
                && (supportedSizes.SkipSize == 0 || (tagSize - supportedSizes.MinSize) % supportedSizes.SkipSize == 0);

            using var bcl = new System.Security.Cryptography.AesGcm(key, bclSupportsTag ? tagSize : 16);

            for (var i = 0; i < lengths.Length; i++)
            {
                var ptLen = lengths[i];
                var aadLen = aadLengths[i % aadLengths.Length];
                var ptBacking = DeterministicBytes(ptLen + 3, (byte)(i + tagSize));
                var aadBacking = DeterministicBytes(aadLen + 3, (byte)(i * 7 + tagSize));
                var pt = ptBacking.AsSpan(1, ptLen);
                var aad = aadBacking.AsSpan(2, aadLen);

                var managedCt = new byte[ptLen];
                var managedTag = new byte[tagSize];
                ManagedAesGcm.Encrypt(key, nonce, pt, managedCt, managedTag, aad);

                var bclCt = new byte[ptLen];
                var bclTag = new byte[bclSupportsTag ? tagSize : 16];
                bcl.Encrypt(nonce, pt, bclCt, bclTag, aad);

                Assert.Equal(bclCt, managedCt);
                Assert.Equal(bclTag[..tagSize], managedTag);

                var decrypted = new byte[ptLen];
                Assert.True(ManagedAesGcm.TryDecrypt(key, nonce, managedCt, managedTag, decrypted, aad));
                Assert.Equal(pt.ToArray(), decrypted);
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. ManagedMLKem: SIMD Polynomial Ops + BouncyCastle & Native Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ManagedMLKem_SimdPolyArithmeticAndNtt_MatchReferenceSemantics()
    {
        const int n = 256;
        const int q = 3329;

        var a = new short[n];
        var b = new short[n];
        for (var i = 0; i < n; i++)
        {
            a[i] = (short)((i * 137 + 29) % q);
            b[i] = (short)((i * 251 + 193) % q);
        }

        var addActual = (short[])a.Clone();
        ManagedMLKem.PolyAdd(addActual, b);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal((short)((a[i] + b[i]) % q), addActual[i]);
        }

        var subActual = (short[])a.Clone();
        ManagedMLKem.PolySub(subActual, b);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal((short)((a[i] - b[i] + q) % q), subActual[i]);
        }

        var barrett = new short[n];
        for (var i = 0; i < n; i++)
        {
            barrett[i] = (short)(-16000 + (i * 125));
        }

        ManagedMLKem.PolyBarrettReduce(barrett);
        for (var i = 0; i < n; i++)
        {
            var expected = ((-16000 + (i * 125)) % q + q) % q;
            Assert.Equal((short)expected, barrett[i]);
        }

        var nttRoundTrip = (short[])a.Clone();
        ManagedMLKem.Ntt(nttRoundTrip);
        ManagedMLKem.NttInv(nttRoundTrip);
        Assert.Equal(a, nttRoundTrip);
    }

    [Theory]
    [InlineData(MLKemCore.SecurityLevel.MLKem512, 768)]
    [InlineData(MLKemCore.SecurityLevel.MLKem768, 1088)]
    [InlineData(MLKemCore.SecurityLevel.MLKem1024, 1568)]
    public void ManagedMLKem_RoundTripAndBouncyCastleNativeParity_MatchesByteForByte(
        MLKemCore.SecurityLevel level,
        int ciphertextLen)
    {
        var seed = DeterministicBytes(64, (byte)((int)level + 55));
        using var managed = ManagedMLKem.ImportPrivateSeed(level, seed);

        var bcParams = level switch
        {
            MLKemCore.SecurityLevel.MLKem512 => MLKemParameters.ml_kem_512,
            MLKemCore.SecurityLevel.MLKem768 => MLKemParameters.ml_kem_768,
            MLKemCore.SecurityLevel.MLKem1024 => MLKemParameters.ml_kem_1024,
            _ => throw new ArgumentOutOfRangeException(nameof(level))
        };

        var bcPriv = MLKemPrivateKeyParameters.FromSeed(bcParams, seed);
        Assert.Equal(bcPriv.GetPublicKey().GetEncoded(), managed.ExportEncapsulationKey());
        Assert.Equal(bcPriv.GetEncoded(), managed.ExportDecapsulationKey());

        var ct = new byte[ciphertextLen];
        var ssEnc = new byte[32];
        var ssDec = new byte[32];
        managed.Encapsulate(ct, ssEnc);
        managed.Decapsulate(ct, ssDec);
        Assert.Equal(ssEnc, ssDec);

        var bcDecap = new MLKemDecapsulator(bcParams);
        bcDecap.Init(bcPriv);
        var bcSs = new byte[32];
        bcDecap.Decapsulate(ct, 0, ct.Length, bcSs, 0, bcSs.Length);
        Assert.Equal(ssEnc, bcSs);

#if NET10_0_OR_GREATER
        if (SystemMLKem.IsSupported)
        {
            var nativeAlg = level switch
            {
                MLKemCore.SecurityLevel.MLKem512 => System.Security.Cryptography.MLKemAlgorithm.MLKem512,
                MLKemCore.SecurityLevel.MLKem768 => System.Security.Cryptography.MLKemAlgorithm.MLKem768,
                MLKemCore.SecurityLevel.MLKem1024 => System.Security.Cryptography.MLKemAlgorithm.MLKem1024,
                _ => throw new ArgumentOutOfRangeException(nameof(level))
            };
            using var native = SystemMLKem.ImportPrivateSeed(nativeAlg, seed);
            Assert.Equal(native.ExportEncapsulationKey(), managed.ExportEncapsulationKey());
            var nativeSs = new byte[32];
            native.Decapsulate(ct, nativeSs);
            Assert.Equal(ssEnc, nativeSs);
        }
#endif
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. ManagedMLDsa: SIMD Polynomial Ops + BouncyCastle & Native Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ManagedMLDsa_SimdPolyArithmeticAndNtt_MatchReferenceSemantics()
    {
        const int n = 256;
        const int q = 8380417;

        var a = new int[n];
        var b = new int[n];
        for (var i = 0; i < n; i++)
        {
            a[i] = (int)(((long)i * 65537 + 1234567) % q);
            b[i] = (int)(((long)i * 98765 + 7654321) % q);
        }

        var addActual = (int[])a.Clone();
        ManagedMLDsa.PolyAdd(addActual, b);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal((a[i] + b[i]) % q, addActual[i]);
        }

        var subActual = (int[])a.Clone();
        ManagedMLDsa.PolySub(subActual, b);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal((a[i] - b[i] + q) % q, subActual[i]);
        }

        var pwActual = new int[n];
        ManagedMLDsa.PointwiseMultiply(a, b, pwActual);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal((int)((long)a[i] * b[i] % q), pwActual[i]);
        }

        var reduce = new int[n];
        for (var i = 0; i < n; i++)
        {
            reduce[i] = (i - 128) * 1_000_000;
        }

        ManagedMLDsa.PolyReduce(reduce);
        for (var i = 0; i < n; i++)
        {
            var expected = (((i - 128) * 1_000_000 % q) + q) % q;
            Assert.Equal(expected, reduce[i]);
        }

        var nttRoundTrip = (int[])a.Clone();
        ManagedMLDsa.Ntt(nttRoundTrip);
        ManagedMLDsa.NttInv(nttRoundTrip);
        Assert.Equal(a, nttRoundTrip);
    }

    [Theory]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa44, 2420)]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa65, 3309)]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa87, 4627)]
    public void ManagedMLDsa_RoundTripAndBouncyCastleNativeParity_MatchesByteForByte(
        MLDsaCore.SecurityLevel level,
        int signatureLen)
    {
        var seed = DeterministicBytes(32, (byte)((int)level + 83));
        var msg = Encoding.UTF8.GetBytes("HeroCrypt SIMD ML-DSA parity verification payload");
        var ctx = Encoding.UTF8.GetBytes("perf-parity");

        using var managed = ManagedMLDsa.ImportPrivateSeed(level, seed);
        var managedSig = new byte[signatureLen];
        managed.SignData(msg, managedSig, ctx, deterministic: true);
        Assert.True(managed.VerifyData(msg, managedSig, ctx));

        var bcParams = level switch
        {
            MLDsaCore.SecurityLevel.MLDsa44 => MLDsaParameters.ml_dsa_44,
            MLDsaCore.SecurityLevel.MLDsa65 => MLDsaParameters.ml_dsa_65,
            MLDsaCore.SecurityLevel.MLDsa87 => MLDsaParameters.ml_dsa_87,
            _ => throw new ArgumentOutOfRangeException(nameof(level))
        };

        var bcPriv = MLDsaPrivateKeyParameters.FromSeed(bcParams, seed);
        Assert.Equal(bcPriv.GetPublicKey().GetEncoded(), managed.ExportPublicKey());

        var bcSigner = new MLDsaSigner(bcParams, deterministic: true);
        bcSigner.Init(forSigning: true, new ParametersWithContext(bcPriv, ctx));
        bcSigner.BlockUpdate(msg, 0, msg.Length);
        var bcSig = bcSigner.GenerateSignature();
        Assert.Equal(bcSig, managedSig);

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var nativeAlg = level switch
            {
                MLDsaCore.SecurityLevel.MLDsa44 => System.Security.Cryptography.MLDsaAlgorithm.MLDsa44,
                MLDsaCore.SecurityLevel.MLDsa65 => System.Security.Cryptography.MLDsaAlgorithm.MLDsa65,
                MLDsaCore.SecurityLevel.MLDsa87 => System.Security.Cryptography.MLDsaAlgorithm.MLDsa87,
                _ => throw new ArgumentOutOfRangeException(nameof(level))
            };
            using var native = SystemMLDsa.ImportMLDsaPrivateSeed(nativeAlg, seed);
            Assert.Equal(native.ExportMLDsaPublicKey(), managed.ExportPublicKey());
            Assert.True(native.VerifyData(msg, managedSig, ctx));
        }
#endif
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. ManagedSLHDsa: Pooled Scratch & IncrementalHash + BouncyCastle Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(SlhDsaCore.SecurityLevel.SlhDsa128f, 16, 17088)]
    [InlineData(SlhDsaCore.SecurityLevel.SlhDsa192f, 24, 35664)]
    [InlineData(SlhDsaCore.SecurityLevel.SlhDsaShake128f, 16, 17088)]
    public void ManagedSLHDsa_RoundTripAndBouncyCastleNativeParity_MatchesByteForByte(
        SlhDsaCore.SecurityLevel level,
        int n,
        int signatureLen)
    {
        var seeds = DeterministicBytes(3 * n, (byte)((int)level + 13));
        var msg = Encoding.UTF8.GetBytes("HeroCrypt pooled SLH-DSA parity verification payload");
        var ctx = Encoding.UTF8.GetBytes("slh-parity");

        using var managed = ManagedSLHDsa.GenerateKeyFromSeeds(
            level,
            seeds.AsSpan(0, n),
            seeds.AsSpan(n, n),
            seeds.AsSpan(2 * n, n));

        var sig = new byte[signatureLen];
        managed.SignData(msg, sig, ctx, deterministic: true);
        Assert.True(managed.VerifyData(msg, sig, ctx));

        var bcParams = level switch
        {
            SlhDsaCore.SecurityLevel.SlhDsa128f => SlhDsaParameters.slh_dsa_sha2_128f,
            SlhDsaCore.SecurityLevel.SlhDsa192f => SlhDsaParameters.slh_dsa_sha2_192f,
            SlhDsaCore.SecurityLevel.SlhDsaShake128f => SlhDsaParameters.slh_dsa_shake_128f,
            _ => throw new ArgumentOutOfRangeException(nameof(level))
        };

        var bcPriv = SlhDsaPrivateKeyParameters.FromEncoding(bcParams, managed.ExportPrivateKey());
        var bcSigner = new SlhDsaSigner(bcParams, deterministic: true);
        bcSigner.Init(forSigning: true, new ParametersWithContext(bcPriv, ctx));
        bcSigner.BlockUpdate(msg, 0, msg.Length);
        var bcSig = bcSigner.GenerateSignature();
        Assert.Equal(bcSig, sig);

#if NET10_0_OR_GREATER
        if (SystemSlhDsa.IsSupported)
        {
            var nativeAlg = level switch
            {
                SlhDsaCore.SecurityLevel.SlhDsa128f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_128f,
                SlhDsaCore.SecurityLevel.SlhDsa192f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_192f,
                SlhDsaCore.SecurityLevel.SlhDsaShake128f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaShake128f,
                _ => throw new ArgumentOutOfRangeException(nameof(level))
            };
            using var native = SystemSlhDsa.ImportSlhDsaPublicKey(nativeAlg, managed.ExportPublicKey());
            Assert.True(native.VerifyData(msg, sig, ctx));
        }
#endif
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. Fast Allocation & Timing Measurement (< 3s)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void PerfAndAllocationBudgets_VerifyReducedAllocationsAndLogTimings()
    {
        output.WriteLine(
            $"ISA: HardwareGHash={ManagedAesGcm.IsHardwareGHashSupported}, Pclmulqdq={Pclmulqdq.IsSupported}, " +
            $"Avx2={Avx2.IsSupported}, Sse41={Sse41.IsSupported}, Vec256={Vector256.IsHardwareAccelerated}");

        // 1. ManagedAesGcm (16 KB payload, 64B AAD)
        var gcmKey = DeterministicBytes(32, 1);
        var gcmNonce = DeterministicBytes(12, 2);
        var gcmPt = DeterministicBytes(16384, 3);
        var gcmCt = new byte[16384];
        var gcmDec = new byte[16384];
        var gcmAad = DeterministicBytes(64, 4);
        var gcmTag = new byte[16];

        ManagedAesGcm.Encrypt(gcmKey, gcmNonce, gcmPt, gcmCt, gcmTag, gcmAad);
        Assert.True(ManagedAesGcm.TryDecrypt(gcmKey, gcmNonce, gcmCt, gcmTag, gcmDec, gcmAad));

        const int sampleCount = 15;
        Span<long> allocSamples = stackalloc long[sampleCount];

        var sw = Stopwatch.StartNew();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            ManagedAesGcm.Encrypt(gcmKey, gcmNonce, gcmPt, gcmCt, gcmTag, gcmAad);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var gcmEncAlloc = Median(allocSamples);
        var gcmEncUs = sw.Elapsed.TotalMicroseconds / sampleCount;

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(ManagedAesGcm.TryDecrypt(gcmKey, gcmNonce, gcmCt, gcmTag, gcmDec, gcmAad));
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var gcmDecAlloc = Median(allocSamples);
        var gcmDecUs = sw.Elapsed.TotalMicroseconds / sampleCount;
        output.WriteLine($"ManagedAesGcm (16KB): Enc={gcmEncUs:F1}us (median {gcmEncAlloc}B), Dec={gcmDecUs:F1}us (median {gcmDecAlloc}B)");

        // Baseline was ~189,100 B per 16KB call; unified transform + pooled scratch stays well below 4 KB.
        Assert.True(gcmEncAlloc < 4096, $"Expected ManagedAesGcm Encrypt median alloc < 4096B, got {gcmEncAlloc}B");
        Assert.True(gcmDecAlloc < 4096, $"Expected ManagedAesGcm TryDecrypt median alloc < 4096B, got {gcmDecAlloc}B");

        // 2. ManagedMLKem-768
        var kemSeed = DeterministicBytes(64, 5);
        using var kemKey = ManagedMLKem.ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, kemSeed);
        var kemParams = ManagedMLKem.Parameters.MLKem768;
        var kemEk = new byte[1184];
        var kemDk = new byte[2400];
        var kemCt = new byte[1088];
        var kemSs1 = new byte[32];
        var kemSs2 = new byte[32];

        ManagedMLKem.KeyGenInternal(kemParams, kemSeed.AsSpan(0, 32), kemSeed.AsSpan(32, 32), kemEk, kemDk);
        kemKey.Encapsulate(kemCt, kemSs1);
        kemKey.Decapsulate(kemCt, kemSs2);
        Assert.Equal(kemSs1, kemSs2);

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            ManagedMLKem.KeyGenInternal(kemParams, kemSeed.AsSpan(0, 32), kemSeed.AsSpan(32, 32), kemEk, kemDk);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var kemKgAlloc = Median(allocSamples);
        var kemKgUs = sw.Elapsed.TotalMicroseconds / sampleCount;

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            kemKey.Encapsulate(kemCt, kemSs1);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var kemEncAlloc = Median(allocSamples);
        var kemEncUs = sw.Elapsed.TotalMicroseconds / sampleCount;

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            kemKey.Decapsulate(kemCt, kemSs2);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var kemDecAlloc = Median(allocSamples);
        var kemDecUs = sw.Elapsed.TotalMicroseconds / sampleCount;
        output.WriteLine($"ManagedMLKem-768: KeyGen={kemKgUs:F1}us (median {kemKgAlloc}B), Encaps={kemEncUs:F1}us (median {kemEncAlloc}B), Decaps={kemDecUs:F1}us (median {kemDecAlloc}B)");

        // Baseline was 13,912B / 19,152B / 25,600B; steady-state median with pooled/stack buffers is 0B.
        Assert.Equal(0, kemKgAlloc);
        Assert.Equal(0, kemEncAlloc);
        Assert.Equal(0, kemDecAlloc);

        // 3. ManagedMLDsa-65
        var dsaSeed = DeterministicBytes(32, 11);
        using var dsaKey = ManagedMLDsa.ImportPrivateSeed(MLDsaCore.SecurityLevel.MLDsa65, dsaSeed);
        var dsaParams = ManagedMLDsa.Parameters.MLDsa65;
        var dsaPk = new byte[1952];
        var dsaSk = new byte[4032];
        var dsaMsg = DeterministicBytes(256, 17);
        var dsaSig = new byte[3309];

        ManagedMLDsa.KeyGenInternal(dsaParams, dsaSeed, dsaPk, dsaSk);
        dsaKey.SignData(dsaMsg, dsaSig, [], deterministic: true);
        Assert.True(dsaKey.VerifyData(dsaMsg, dsaSig, []));

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            ManagedMLDsa.KeyGenInternal(dsaParams, dsaSeed, dsaPk, dsaSk);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var dsaKgAlloc = Median(allocSamples);
        var dsaKgUs = sw.Elapsed.TotalMicroseconds / sampleCount;

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            dsaKey.SignData(dsaMsg, dsaSig, [], deterministic: true);
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var dsaSignAlloc = Median(allocSamples);
        var dsaSignUs = sw.Elapsed.TotalMicroseconds / sampleCount;

        sw.Restart();
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(dsaKey.VerifyData(dsaMsg, dsaSig, []));
            allocSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var dsaVerAlloc = Median(allocSamples);
        var dsaVerUs = sw.Elapsed.TotalMicroseconds / sampleCount;
        output.WriteLine($"ManagedMLDsa-65: KeyGen={dsaKgUs:F1}us (median {dsaKgAlloc}B), Sign={dsaSignUs:F1}us (median {dsaSignAlloc}B), Verify={dsaVerUs:F1}us (median {dsaVerAlloc}B)");

        // Baseline was 42,760B / 118,464B / 28,152B; steady-state median with pooled buffers + stack sponges is 0B.
        Assert.Equal(0, dsaKgAlloc);
        Assert.Equal(0, dsaSignAlloc);
        Assert.Equal(0, dsaVerAlloc);

        // 4. ManagedSLHDsa-SHA2-128f
        var slhSeed = DeterministicBytes(48, 23);
        using var slhKey = ManagedSLHDsa.GenerateKeyFromSeeds(
            SlhDsaCore.SecurityLevel.SlhDsa128f,
            slhSeed.AsSpan(0, 16),
            slhSeed.AsSpan(16, 16),
            slhSeed.AsSpan(32, 16));
        var slhSig = new byte[17088];
        slhKey.SignData(dsaMsg, slhSig, [], deterministic: true);
        Assert.True(slhKey.VerifyData(dsaMsg, slhSig, []));

        const int slhSamplesCount = 5;
        Span<long> slhSamples = stackalloc long[slhSamplesCount];

        sw.Restart();
        for (var i = 0; i < slhSamplesCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            slhKey.SignData(dsaMsg, slhSig, [], deterministic: true);
            slhSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var slhSignAlloc = Median(slhSamples);
        var slhSignMs = sw.Elapsed.TotalMilliseconds / slhSamplesCount;

        sw.Restart();
        for (var i = 0; i < slhSamplesCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(slhKey.VerifyData(dsaMsg, slhSig, []));
            slhSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        sw.Stop();
        var slhVerAlloc = Median(slhSamples);
        var slhVerMs = sw.Elapsed.TotalMilliseconds / slhSamplesCount;
        output.WriteLine($"ManagedSLHDsa-SHA2-128f: Sign={slhSignMs:F2}ms (median {slhSignAlloc}B), Verify={slhVerMs:F2}ms (median {slhVerAlloc}B)");

        Assert.True(slhSignAlloc < 1024, $"Expected ManagedSLHDsa Sign median alloc < 1024B, got {slhSignAlloc}B");
        Assert.True(slhVerAlloc < 1024, $"Expected ManagedSLHDsa Verify median alloc < 1024B, got {slhVerAlloc}B");
    }

    private static long Median(Span<long> samples)
    {
        samples.Sort();
        return samples[samples.Length / 2];
    }

    private static byte[] DeterministicBytes(int length, byte seed)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)(((i * 37) + (seed * 17) + 11) & 0xFF);
        }

        return data;
    }
}
