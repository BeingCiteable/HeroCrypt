using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.Armor;
using HeroCrypt.Primitives.Ripemd160;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Hard zero-allocation (0 B/op) and correctness regression tests for
/// <see cref="SyncLock"/>, <see cref="SecureMemoryOwner"/>, <see cref="SecureSpanScope"/>,
/// <see cref="CryptoHashing"/>, <see cref="KeccakCore"/>, <see cref="Ripemd160Core"/>,
/// <see cref="Secp256k1Core"/>, <see cref="JwkJsonCodec"/>, and <see cref="ArmorCore"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class ZeroAllocLockMemoryHashingTests
{
    private const int ZeroAllocWarmupIterations = 64;
    private const int ZeroAllocSampleCount = 25;

    private static readonly byte[] Payload64 = CreateDeterministicPayload(64);
    private static readonly byte[] Payload16K = CreateDeterministicPayload(16 * 1024);

    private static void AssertZeroAllocSamples(Span<long> samples)
    {
        samples.Sort();
        var zeroCount = 0;
        for (var i = 0; i < samples.Length; i++)
        {
            if (samples[i] == 0L)
            {
                zeroCount++;
            }
        }

        Assert.Equal(0L, samples[0]);
        Assert.Equal(0L, samples[samples.Length / 2]);
        Assert.True(
            zeroCount >= samples.Length - 2,
            $"Expected steady-state 0 B/op across samples, but only {zeroCount}/{samples.Length} samples allocated 0 bytes (median={samples[samples.Length / 2]}, max={samples[^1]}).");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 1. SyncLock Zero-Wrapper & 0 B/op Enter/Dispose
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void SyncLock_IsReadOnlyValueType_AndEnterScopeAllocatesZeroBytes()
    {
        Assert.True(typeof(SyncLock).IsValueType);

        var syncLock = SyncLock.Create();

        // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            using var scope = syncLock.EnterScope();
        }

        Span<long> samples = stackalloc long[ZeroAllocSampleCount];
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            using var scope = syncLock.EnterScope();
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public async Task SyncLock_ProvidesMutualExclusionAcrossThreadsAsync()
    {
        var syncLock = SyncLock.Create();
        var counter = 0;
        const int workers = 4;
        const int iterations = 1_000;

        var tasks = Enumerable.Range(0, workers)
            .Select(_ => Task.Run(() =>
            {
                for (var i = 0; i < iterations; i++)
                {
                    using var scope = syncLock.EnterScope();
                    counter++;
                }
            }, TestContext.Current.CancellationToken))
            .ToArray();

        await Task.WhenAll(tasks);
        Assert.Equal(workers * iterations, counter);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. SecureMemoryOwner & SecureSpanScope
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(37)]
    [InlineData(256)]
    [InlineData(4096)]
    public void SecureMemoryOperations_Rent_ExactSlice_WipeOnDispose_AndPostDisposeThrows(int length)
    {
        using IMemoryOwner<byte> asInterface = SecureMemoryOperations.Rent(length);
        Assert.Equal(length, asInterface.Memory.Length);

        var owner = SecureMemoryOperations.Rent(length);
        Assert.Equal(length, owner.Length);
        Assert.Equal(length, owner.Memory.Length);
        Assert.Equal(length, owner.Span.Length);

        // Freshly rented slice is zero-initialized
        foreach (var b in owner.Span)
        {
            Assert.Equal((byte)0, b);
        }

        // Write sensitive data and capture underlying array reference before dispose
        owner.Span.Fill(0xA5);
        byte[]? backingArray = null;
        if (length > 0)
        {
            Assert.True(MemoryMarshal.TryGetArray<byte>(owner.Memory, out var segment));
            backingArray = segment.Array;
            Assert.NotNull(backingArray);
            // Also dirty beyond logical length if pooled array is larger to confirm full-array wipe
            if (backingArray!.Length > length)
            {
                backingArray[length] = 0x5A;
                backingArray[^1] = 0x5A;
            }
        }

        owner.Dispose();
        // Idempotent second dispose must not throw
        owner.Dispose();

        if (backingArray is not null)
        {
            Assert.All(backingArray, b => Assert.Equal((byte)0, b));
        }

        Assert.Throws<ObjectDisposedException>(() => _ = owner.Memory);
        Assert.Throws<ObjectDisposedException>(() => _ = owner.Span);
        Assert.Throws<ObjectDisposedException>(() => _ = owner.Length);
    }

    [Fact]
    public async Task SecureMemoryOperations_Rent_WorksAcrossAsyncAwaitAsync()
    {
        using var owner = SecureMemoryOperations.Rent(128);
        owner.Span.Fill(0x7F);

        await Task.Yield();

        Assert.Equal(128, owner.Memory.Length);
        Assert.Equal((byte)0x7F, owner.Memory.Span[0]);
        Assert.Equal((byte)0x7F, owner.Memory.Span[127]);
    }

    [Fact]
    public void SecureMemoryOperations_Rent_NegativeLength_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => SecureMemoryOperations.Rent(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => SecureMemoryOperations.RentSpan(-1));
    }

    [Theory]
    [InlineData(64)]
    [InlineData(4096)]
    public void SecureSpanScope_RentWipeReturn_AllocatesZeroBytesAfterWarmup(int length)
    {
        // Warm up ArrayPool bucket and Tier-1 JIT
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            using var warm = SecureMemoryOperations.RentSpan(length);
            warm.Span.Fill(0x42);
        }

        Span<long> samples = stackalloc long[ZeroAllocSampleCount];
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            using var scope = SecureMemoryOperations.RentSpan(length);
            scope.Span[0] = (byte)i;
            scope.Span[^1] = (byte)(i ^ 0xFF);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void SecureSpanScope_PostDispose_ThrowsAndIsIdempotent()
    {
        var scope = SecureMemoryOperations.RentSpan(32);
        Assert.Equal(32, scope.Length);
        scope.Span.Fill(0xCC);
        scope.Dispose();
        scope.Dispose(); // Idempotent

        var threwSpan = false;
        try
        {
            _ = scope.Span;
        }
        catch (ObjectDisposedException)
        {
            threwSpan = true;
        }
        Assert.True(threwSpan);

        var threwLength = false;
        try
        {
            _ = scope.Length;
        }
        catch (ObjectDisposedException)
        {
            threwLength = true;
        }
        Assert.True(threwLength);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. CryptoHashing Zero-Allocation & Correctness (SHA-2, SHA-3, SHAKE, RIPEMD-160)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(64)]
    [InlineData(16384)]
    public void CryptoHashing_Sha2_MatchesNativeAndAllocatesZeroBytes(int size)
    {
        var data = size == 64 ? Payload64 : Payload16K;
        Span<byte> sha256 = stackalloc byte[CryptoHashing.Sha256DigestSize];
        Span<byte> sha384 = stackalloc byte[CryptoHashing.Sha384DigestSize];
        Span<byte> sha512 = stackalloc byte[CryptoHashing.Sha512DigestSize];

        // Warmup + correctness check
        Assert.True(CryptoHashing.TryComputeSha256(data, sha256, out var w256));
        Assert.Equal(32, w256);
        Assert.Equal(SHA256.HashData(data), sha256.ToArray());

        Assert.True(CryptoHashing.TryComputeSha384(data, sha384, out var w384));
        Assert.Equal(48, w384);
        Assert.Equal(SHA384.HashData(data), sha384.ToArray());

        Assert.True(CryptoHashing.TryComputeSha512(data, sha512, out var w512));
        Assert.Equal(64, w512);
        Assert.Equal(SHA512.HashData(data), sha512.ToArray());

        // Warm up past Tier-1 JIT threshold
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            Assert.True(CryptoHashing.TryComputeSha256(data, sha256, out _));
            Assert.True(CryptoHashing.TryComputeSha384(data, sha384, out _));
            Assert.True(CryptoHashing.TryComputeSha512(data, sha512, out _));
        }

        // Zero-allocation check
        Span<long> s256 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s384 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s512 = stackalloc long[ZeroAllocSampleCount];
        var ok = true;
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var before256 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha256(data, sha256, out _);
            s256[i] = GC.GetAllocatedBytesForCurrentThread() - before256;

            var before384 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha384(data, sha384, out _);
            s384[i] = GC.GetAllocatedBytesForCurrentThread() - before384;

            var before512 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha512(data, sha512, out _);
            s512[i] = GC.GetAllocatedBytesForCurrentThread() - before512;
        }
        Assert.True(ok);
        AssertZeroAllocSamples(s256);
        AssertZeroAllocSamples(s384);
        AssertZeroAllocSamples(s512);
    }

    [Theory]
    [InlineData(64)]
    [InlineData(16384)]
    public void CryptoHashing_Sha3AndShake_MatchesKeccakCoreAndAllocatesZeroBytes(int size)
    {
        var data = size == 64 ? Payload64 : Payload16K;
        Span<byte> sha3_256 = stackalloc byte[CryptoHashing.Sha3_256DigestSize];
        Span<byte> sha3_384 = stackalloc byte[CryptoHashing.Sha3_384DigestSize];
        Span<byte> sha3_512 = stackalloc byte[CryptoHashing.Sha3_512DigestSize];
        Span<byte> shake128 = stackalloc byte[64];
        Span<byte> shake256 = stackalloc byte[64];

        // Warmup + correctness check
        Assert.True(CryptoHashing.TryComputeSha3_256(data, sha3_256, out var w256));
        Assert.Equal(32, w256);
        Assert.Equal(KeccakCore.Sha3_256(data), sha3_256.ToArray());

        Assert.True(CryptoHashing.TryComputeSha3_384(data, sha3_384, out var w384));
        Assert.Equal(48, w384);
        Assert.Equal(KeccakCore.Sha3_384(data), sha3_384.ToArray());

        Assert.True(CryptoHashing.TryComputeSha3_512(data, sha3_512, out var w512));
        Assert.Equal(64, w512);
        Assert.Equal(KeccakCore.Sha3_512(data), sha3_512.ToArray());

        Assert.True(CryptoHashing.TryComputeShake128(data, shake128, out var ws128));
        Assert.Equal(64, ws128);
        Assert.Equal(KeccakCore.Shake128(data, 64), shake128.ToArray());

        Assert.True(CryptoHashing.TryComputeShake256(data, shake256, out var ws256));
        Assert.Equal(64, ws256);
        Assert.Equal(KeccakCore.Shake256(data, 64), shake256.ToArray());

        // Warm up past Tier-1 JIT threshold
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            Assert.True(CryptoHashing.TryComputeSha3_256(data, sha3_256, out _));
            Assert.True(CryptoHashing.TryComputeSha3_384(data, sha3_384, out _));
            Assert.True(CryptoHashing.TryComputeSha3_512(data, sha3_512, out _));
            Assert.True(CryptoHashing.TryComputeShake128(data, shake128, out _));
            Assert.True(CryptoHashing.TryComputeShake256(data, shake256, out _));
        }

        // Zero-allocation check
        Span<long> s1 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s2 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s3 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s4 = stackalloc long[ZeroAllocSampleCount];
        Span<long> s5 = stackalloc long[ZeroAllocSampleCount];
        var ok = true;
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var b1 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha3_256(data, sha3_256, out _);
            s1[i] = GC.GetAllocatedBytesForCurrentThread() - b1;

            var b2 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha3_384(data, sha3_384, out _);
            s2[i] = GC.GetAllocatedBytesForCurrentThread() - b2;

            var b3 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeSha3_512(data, sha3_512, out _);
            s3[i] = GC.GetAllocatedBytesForCurrentThread() - b3;

            var b4 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeShake128(data, shake128, out _);
            s4[i] = GC.GetAllocatedBytesForCurrentThread() - b4;

            var b5 = GC.GetAllocatedBytesForCurrentThread();
            ok &= CryptoHashing.TryComputeShake256(data, shake256, out _);
            s5[i] = GC.GetAllocatedBytesForCurrentThread() - b5;
        }
        Assert.True(ok);
        AssertZeroAllocSamples(s1);
        AssertZeroAllocSamples(s2);
        AssertZeroAllocSamples(s3);
        AssertZeroAllocSamples(s4);
        AssertZeroAllocSamples(s5);
    }

    [Fact]
    public void KeccakCore_OneShotAndStackSponge_AllocateZeroBytes()
    {
        Span<byte> d256 = stackalloc byte[32];
        Span<byte> d384 = stackalloc byte[48];
        Span<byte> d512 = stackalloc byte[64];
        Span<byte> xof = stackalloc byte[80];
        Span<ulong> state = stackalloc ulong[KeccakCore.StateLanes];

        // Warm up past Tier-1 JIT threshold
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            KeccakCore.ComputeSha3_256(Payload64, d256);
            KeccakCore.ComputeSha3_384(Payload64, d384);
            KeccakCore.ComputeSha3_512(Payload64, d512);
            KeccakCore.ComputeShake128(Payload64, xof);
            KeccakCore.ComputeShake256(Payload64, xof);

            using var sponge = KeccakCore.KeccakStackSponge.CreateShake256(state);
            sponge.Absorb(Payload64.AsSpan(0, 20));
            sponge.Absorb(Payload64.AsSpan(20));
            sponge.Squeeze(xof);
        }

        Assert.Equal(KeccakCore.Shake256(Payload64, 80), xof.ToArray());

        Span<long> samples = stackalloc long[ZeroAllocSampleCount];
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            KeccakCore.ComputeSha3_256(Payload64, d256);
            KeccakCore.ComputeSha3_384(Payload64, d384);
            KeccakCore.ComputeSha3_512(Payload64, d512);
            KeccakCore.ComputeShake128(Payload64, xof);
            KeccakCore.ComputeShake256(Payload64, xof);
            using (var sponge = KeccakCore.KeccakStackSponge.CreateShake256(state))
            {
                sponge.Absorb(Payload64.AsSpan(0, 17));
                sponge.Absorb(Payload64.AsSpan(17));
                sponge.Squeeze(xof);
            }
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void CryptoHashing_Ripemd160_UnderTestingScope_MatchesVectorAndAllocatesZeroBytes()
    {
        using (SecurityPolicy.TestingScope())
        {
            Span<byte> digest = stackalloc byte[CryptoHashing.Ripemd160DigestSize];
            var abc = Encoding.ASCII.GetBytes("abc");

            Assert.True(CryptoHashing.TryComputeRipemd160(abc, digest, out var written));
            Assert.Equal(20, written);
            Assert.Equal(Convert.FromHexString("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"), digest.ToArray());

            // Warm up on 16K past Tier-1 JIT threshold
            for (var i = 0; i < ZeroAllocWarmupIterations; i++)
            {
                Assert.True(CryptoHashing.TryComputeRipemd160(Payload16K, digest, out _));
            }

            Span<long> samples = stackalloc long[ZeroAllocSampleCount];
            var ok = true;
            var totalWritten = 0;
            for (var i = 0; i < ZeroAllocSampleCount; i++)
            {
                var before = GC.GetAllocatedBytesForCurrentThread();
                ok &= CryptoHashing.TryComputeRipemd160(Payload16K, digest, out var w);
                samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
                totalWritten += w;
            }

            Assert.True(ok);
            Assert.Equal(ZeroAllocSampleCount * 20, totalWritten);
            AssertZeroAllocSamples(samples);
        }
    }

    [Fact]
    public void CryptoHashing_DestinationTooSmall_AndPolicyEnforcement()
    {
        Span<byte> tiny = stackalloc byte[8];

        Assert.False(CryptoHashing.TryComputeSha256(Payload64, tiny, out var w1));
        Assert.Equal(0, w1);
        Assert.False(CryptoHashing.TryComputeSha384(Payload64, tiny, out var w2));
        Assert.Equal(0, w2);
        Assert.False(CryptoHashing.TryComputeSha512(Payload64, tiny, out var w3));
        Assert.Equal(0, w3);
        Assert.False(CryptoHashing.TryComputeSha3_256(Payload64, tiny, out var w4));
        Assert.Equal(0, w4);
        Assert.False(CryptoHashing.TryComputeSha3_384(Payload64, tiny, out var w5));
        Assert.Equal(0, w5);
        Assert.False(CryptoHashing.TryComputeSha3_512(Payload64, tiny, out var w6));
        Assert.Equal(0, w6);
        Assert.False(CryptoHashing.TryComputeShake128(Payload64, [], out var w7));
        Assert.Equal(0, w7);
        Assert.False(CryptoHashing.TryComputeShake128(Payload64, tiny, 32, out var w8));
        Assert.Equal(0, w8);
        Assert.False(CryptoHashing.TryComputeShake256(Payload64, tiny, 64, out var w9));
        Assert.Equal(0, w9);
        Assert.False(CryptoHashing.TryComputeRipemd160(Payload64, tiny, out var w10, SecurityPolicyOptions.Testing));
        Assert.Equal(0, w10);

        Assert.Throws<SecurityPolicyException>(() =>
        {
            Span<byte> buf = stackalloc byte[20];
            CryptoHashing.TryComputeRipemd160(Payload64, buf, out _, SecurityPolicyOptions.Strict);
        });
        Assert.Throws<SecurityPolicyException>(() =>
        {
            Span<byte> buf = stackalloc byte[20];
            CryptoHashing.TryComputeRipemd160(Payload64, buf, out _, SecurityPolicyOptions.Compliance);
        });
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. Secp256k1Core TryDerivePublicKey & TrySign (RFC 6979) 0 B/op & Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Secp256k1Core_TryDerivePublicKey_AndTrySign_AllocateZeroBytesAndMatchReference()
    {
        var core = new Secp256k1Core();
        var privateKey = Convert.FromHexString("1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD");
        var messageHash = SHA256.HashData(Encoding.UTF8.GetBytes("HeroCrypt zero-alloc secp256k1 RFC 6979"));

        var expectedCompressed = core.DerivePublicKey(privateKey, compressed: true);
        var expectedUncompressed = core.DerivePublicKey(privateKey, compressed: false);
        var expectedSig = core.Sign(messageHash, privateKey);

        Span<byte> pubCompressed = stackalloc byte[Secp256k1Core.COMPRESSED_PUBLIC_KEY_SIZE];
        Span<byte> pubUncompressed = stackalloc byte[Secp256k1Core.UNCOMPRESSED_PUBLIC_KEY_SIZE];
        Span<byte> sig = stackalloc byte[Secp256k1Core.SIGNATURE_SIZE];

        // Warmup & correctness
        Assert.True(core.TryDerivePublicKey(privateKey, pubCompressed, out var wComp, compressed: true));
        Assert.Equal(Secp256k1Core.COMPRESSED_PUBLIC_KEY_SIZE, wComp);
        Assert.Equal(expectedCompressed, pubCompressed.ToArray());

        Assert.True(core.TryDerivePublicKey(privateKey, pubUncompressed, out var wUncomp, compressed: false));
        Assert.Equal(Secp256k1Core.UNCOMPRESSED_PUBLIC_KEY_SIZE, wUncomp);
        Assert.Equal(expectedUncompressed, pubUncompressed.ToArray());

        Assert.True(core.TrySign(messageHash, privateKey, sig, out var wSig));
        Assert.Equal(Secp256k1Core.SIGNATURE_SIZE, wSig);
        Assert.Equal(expectedSig, sig.ToArray());
        Assert.True(core.Verify(messageHash, sig.ToArray(), pubCompressed.ToArray()));
        Assert.True(core.Verify(messageHash, sig.ToArray(), pubUncompressed.ToArray()));

        // Warm up past Tier-1 JIT threshold
        for (var i = 0; i < ZeroAllocWarmupIterations; i++)
        {
            Assert.True(core.TryDerivePublicKey(privateKey, pubCompressed, out _, compressed: true));
            Assert.True(core.TryDerivePublicKey(privateKey, pubUncompressed, out _, compressed: false));
            Assert.True(core.TrySign(messageHash, privateKey, sig, out _));
        }

        Span<long> compSamples = stackalloc long[ZeroAllocSampleCount];
        Span<long> uncompSamples = stackalloc long[ZeroAllocSampleCount];
        Span<long> signSamples = stackalloc long[ZeroAllocSampleCount];
        var okComp = true;
        var okUncomp = true;
        var okSign = true;
        for (var i = 0; i < ZeroAllocSampleCount; i++)
        {
            var beforeDeriveComp = GC.GetAllocatedBytesForCurrentThread();
            okComp &= core.TryDerivePublicKey(privateKey, pubCompressed, out _, compressed: true);
            compSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDeriveComp;

            var beforeDeriveUncomp = GC.GetAllocatedBytesForCurrentThread();
            okUncomp &= core.TryDerivePublicKey(privateKey, pubUncompressed, out _, compressed: false);
            uncompSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDeriveUncomp;

            var beforeSign = GC.GetAllocatedBytesForCurrentThread();
            okSign &= core.TrySign(messageHash, privateKey, sig, out _);
            signSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeSign;
        }

        Assert.True(okComp);
        Assert.True(okUncomp);
        Assert.True(okSign);
        AssertZeroAllocSamples(compSamples);
        AssertZeroAllocSamples(uncompSamples);
        AssertZeroAllocSamples(signSamples);

        // Destination too small returns false
        Span<byte> shortBuf = stackalloc byte[16];
        Assert.False(core.TryDerivePublicKey(privateKey, shortBuf, out var w0, compressed: true));
        Assert.Equal(0, w0);
        Assert.False(core.TrySign(messageHash, privateKey, shortBuf, out var ws0));
        Assert.Equal(0, ws0);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. SIMD SearchValues Edge Cases (JwkJsonCodec & ArmorCore)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void JwkJsonCodec_Base64UrlValidation_HandlesValidAndInvalidCharacters()
    {
        var encoded = JwkJsonCodec.EncodeBase64Url(Payload64);
        Assert.Equal(Payload64, JwkJsonCodec.DecodeBase64UrlStrict(encoded, "x"));
        Assert.Equal(Payload64, JwkJsonCodec.DecodeBase64UrlStrict(Encoding.ASCII.GetBytes(encoded), "x"));

        // Invalid Base64Url characters ('+', '/', '=', whitespace, non-ASCII)
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("abc+defg", "x"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("abc/defg", "x"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("abcdef==", "x"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("abcd efgh", "x"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("abcdéfg", "x"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("a", "x"));
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    [InlineData("\r")]
    public void ArmorCore_RoundTripAcrossLineEndings_AndRejectsInvalidBodyChars(string lineEnding)
    {
        var armor = new ArmorCore();
        var encoded = armor.Encode(Payload64, ArmorType.Message)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace("\n", lineEnding, StringComparison.Ordinal);

        var decoded = armor.Decode(encoded);
        Assert.Equal(Payload64, decoded.Data);
        Assert.Equal(ArmorType.Message, decoded.Type);
        Assert.True(armor.VerifyChecksum(encoded));

        var badArmor = $"-----BEGIN PGP MESSAGE-----{lineEnding}{lineEnding}@@@@invalid@@@@{lineEnding}=AAAA{lineEnding}-----END PGP MESSAGE-----";
        Assert.Throws<FormatException>(() => armor.Decode(badArmor));
    }

    private static byte[] CreateDeterministicPayload(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 131 + 17) & 0xFF);
        }

        return data;
    }
}
