using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Ed25519;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Hard zero-allocation regression tests and functional parity checks for Ed25519,
/// Curve25519/X25519, HMAC-SHA2, and <see cref="CryptoSignatures"/> <c>Try*</c> APIs.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class ZeroAllocCurvesSignaturesTests(ITestOutputHelper output)
{
    private static readonly byte[] SampleHmacKey =
        [0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b];

    [Fact]
    public void Ed25519_TrySignAndVerify_ZeroAllocations_SmallAndLargeMessages()
    {
        var (seed, pub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        var smallMessage = new byte[32];
        var largeMessage = new byte[16 * 1024];
        RandomNumberGenerator.Fill(smallMessage);
        RandomNumberGenerator.Fill(largeMessage);

        var expectedSmallSig = CryptoSignatures.SignEd25519(seed, smallMessage);
        var expectedLargeSig = CryptoSignatures.SignEd25519(seed, largeMessage);

        var sigBuffer = new byte[64];
        Assert.True(CryptoSignatures.TrySignEd25519(seed, smallMessage, sigBuffer, out var writtenSmall));
        Assert.Equal(64, writtenSmall);
        Assert.Equal(expectedSmallSig, sigBuffer);
        Assert.True(CryptoSignatures.VerifyEd25519(pub, smallMessage, sigBuffer));

        Assert.True(CryptoSignatures.TrySignEd25519(seed, largeMessage, sigBuffer, out var writtenLarge));
        Assert.Equal(64, writtenLarge);
        Assert.Equal(expectedLargeSig, sigBuffer);
        Assert.True(CryptoSignatures.VerifyEd25519(pub, largeMessage, sigBuffer));

        // Destination too small returns false and sets bytesWritten = 0
        Assert.False(CryptoSignatures.TrySignEd25519(seed, smallMessage, sigBuffer.AsSpan(0, 63), out var tooSmall));
        Assert.Equal(0, tooSmall);

        // Warm up JIT and ArrayPool buckets
        for (var i = 0; i < 10; i++)
        {
            _ = CryptoSignatures.TrySignEd25519(seed, smallMessage, sigBuffer, out _);
            _ = CryptoSignatures.TrySignEd25519(seed, largeMessage, sigBuffer, out _);
            _ = CryptoSignatures.VerifyEd25519(pub, smallMessage, expectedSmallSig);
            _ = CryptoSignatures.VerifyEd25519(pub, largeMessage, expectedLargeSig);
        }

        var signSmallBytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.TrySignEd25519(seed, smallMessage, sigBuffer, out _));
        var signLargeBytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.TrySignEd25519(seed, largeMessage, sigBuffer, out _));
        var verifySmallBytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.VerifyEd25519(pub, smallMessage, expectedSmallSig));
        var verifyLargeBytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.VerifyEd25519(pub, largeMessage, expectedLargeSig));

        output.WriteLine($"Ed25519 TrySign: 32B={signSmallBytes} B/op, 16KiB={signLargeBytes} B/op");
        output.WriteLine($"Ed25519 Verify:  32B={verifySmallBytes} B/op, 16KiB={verifyLargeBytes} B/op");

        Assert.Equal(0, signSmallBytes);
        Assert.Equal(0, signLargeBytes);
        Assert.Equal(0, verifySmallBytes);
        Assert.Equal(0, verifyLargeBytes);
    }

    [Fact]
    public void Ed25519_TrySignAndVerify_Pkcs8AndSpkiAndExpanded_ZeroAllocations()
    {
        var (seed, rawPub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        var pkcs8 = Ed25519Core.ExportPkcs8PrivateKey(seed);
        var expanded = Ed25519Core.ExportExpandedPrivateKey(seed);
        var spki = Ed25519Core.ExportSubjectPublicKeyInfo(rawPub);
        var message = new byte[64];
        RandomNumberGenerator.Fill(message);

        var sigFromSeed = new byte[64];
        var sigFromPkcs8 = new byte[64];
        var sigFromExpanded = new byte[64];

        Assert.True(CryptoSignatures.TrySignEd25519(seed, message, sigFromSeed, out _));
        Assert.True(CryptoSignatures.TrySignEd25519(pkcs8, message, sigFromPkcs8, out _));
        Assert.True(CryptoSignatures.TrySignEd25519(expanded, message, sigFromExpanded, out _));
        Assert.Equal(sigFromSeed, sigFromPkcs8);
        Assert.Equal(sigFromSeed, sigFromExpanded);
        Assert.True(CryptoSignatures.VerifyEd25519(spki, message, sigFromPkcs8));

        for (var i = 0; i < 10; i++)
        {
            _ = CryptoSignatures.TrySignEd25519(pkcs8, message, sigFromPkcs8, out _);
            _ = CryptoSignatures.VerifyEd25519(spki, message, sigFromPkcs8);
        }

        var signPkcs8Bytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.TrySignEd25519(pkcs8, message, sigFromPkcs8, out _));
        var verifySpkiBytes = MeasureMedianBytes(() =>
            _ = CryptoSignatures.VerifyEd25519(spki, message, sigFromPkcs8));

        output.WriteLine($"Ed25519 PKCS#8 TrySign={signPkcs8Bytes} B/op, SPKI Verify={verifySpkiBytes} B/op");

        Assert.Equal(0, signPkcs8Bytes);
        Assert.Equal(0, verifySpkiBytes);
    }

    [Fact]
    public void HmacSha2_TryComputeAndVerify_ZeroAllocations()
    {
        var data = new byte[256];
        RandomNumberGenerator.Fill(data);

        var expected256 = CryptoSignatures.ComputeHmacSha256(SampleHmacKey, data);
        var expected384 = CryptoSignatures.ComputeHmacSha384(SampleHmacKey, data);
        var expected512 = CryptoSignatures.ComputeHmacSha512(SampleHmacKey, data);

        var mac256 = new byte[32];
        var mac384 = new byte[48];
        var mac512 = new byte[64];

        Assert.True(CryptoSignatures.TryComputeHmacSha256(SampleHmacKey, data, mac256, out var w256));
        Assert.Equal(32, w256);
        Assert.Equal(expected256, mac256);
        Assert.True(CryptoSignatures.VerifyHmacSha256(SampleHmacKey, data, mac256));

        Assert.True(CryptoSignatures.TryComputeHmacSha384(SampleHmacKey, data, mac384, out var w384));
        Assert.Equal(48, w384);
        Assert.Equal(expected384, mac384);
        Assert.True(CryptoSignatures.VerifyHmacSha384(SampleHmacKey, data, mac384));

        Assert.True(CryptoSignatures.TryComputeHmacSha512(SampleHmacKey, data, mac512, out var w512));
        Assert.Equal(64, w512);
        Assert.Equal(expected512, mac512);
        Assert.True(CryptoSignatures.VerifyHmacSha512(SampleHmacKey, data, mac512));

        // Destination too small returns false
        Assert.False(CryptoSignatures.TryComputeHmacSha256(SampleHmacKey, data, mac256.AsSpan(0, 31), out var small256));
        Assert.Equal(0, small256);
        Assert.False(CryptoSignatures.TryComputeHmacSha384(SampleHmacKey, data, mac384.AsSpan(0, 47), out var small384));
        Assert.Equal(0, small384);
        Assert.False(CryptoSignatures.TryComputeHmacSha512(SampleHmacKey, data, mac512.AsSpan(0, 63), out var small512));
        Assert.Equal(0, small512);

        // Warm up JIT
        for (var i = 0; i < 10; i++)
        {
            _ = CryptoSignatures.TryComputeHmacSha256(SampleHmacKey, data, mac256, out _);
            _ = CryptoSignatures.TryComputeHmacSha384(SampleHmacKey, data, mac384, out _);
            _ = CryptoSignatures.TryComputeHmacSha512(SampleHmacKey, data, mac512, out _);
            _ = CryptoSignatures.VerifyHmacSha256(SampleHmacKey, data, mac256);
            _ = CryptoSignatures.VerifyHmacSha384(SampleHmacKey, data, mac384);
            _ = CryptoSignatures.VerifyHmacSha512(SampleHmacKey, data, mac512);
        }

        var compute256Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.TryComputeHmacSha256(SampleHmacKey, data, mac256, out _));
        var compute384Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.TryComputeHmacSha384(SampleHmacKey, data, mac384, out _));
        var compute512Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.TryComputeHmacSha512(SampleHmacKey, data, mac512, out _));
        var verify256Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.VerifyHmacSha256(SampleHmacKey, data, mac256));
        var verify384Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.VerifyHmacSha384(SampleHmacKey, data, mac384));
        var verify512Bytes = MeasureMedianBytes(() => _ = CryptoSignatures.VerifyHmacSha512(SampleHmacKey, data, mac512));

        output.WriteLine($"HMAC-SHA256: TryCompute={compute256Bytes} B/op, Verify={verify256Bytes} B/op");
        output.WriteLine($"HMAC-SHA384: TryCompute={compute384Bytes} B/op, Verify={verify384Bytes} B/op");
        output.WriteLine($"HMAC-SHA512: TryCompute={compute512Bytes} B/op, Verify={verify512Bytes} B/op");

        Assert.Equal(0, compute256Bytes);
        Assert.Equal(0, compute384Bytes);
        Assert.Equal(0, compute512Bytes);
        Assert.Equal(0, verify256Bytes);
        Assert.Equal(0, verify384Bytes);
        Assert.Equal(0, verify512Bytes);
    }

    [Fact]
    public void Curve25519_TryDerivePublicKeyAndTryComputeSharedSecret_ZeroAllocations()
    {
        var curve = new Curve25519Core();
        var alicePrivate = curve.GeneratePrivateKey();
        var bobPrivate = curve.GeneratePrivateKey();
        var expectedAlicePublic = curve.DerivePublicKey(alicePrivate);
        var expectedBobPublic = curve.DerivePublicKey(bobPrivate);
        var expectedShared = curve.ComputeSharedSecret(alicePrivate, expectedBobPublic);

        var derivedPublic = new byte[32];
        var sharedSecret = new byte[32];

        Assert.True(Curve25519Core.TryDerivePublicKey(alicePrivate, derivedPublic));
        Assert.Equal(expectedAlicePublic, derivedPublic);

        Assert.True(Curve25519Core.TryComputeSharedSecret(alicePrivate, expectedBobPublic, sharedSecret));
        Assert.Equal(expectedShared, sharedSecret);

        // Destination too small returns false
        Assert.False(Curve25519Core.TryDerivePublicKey(alicePrivate, derivedPublic.AsSpan(0, 31)));
        Assert.False(Curve25519Core.TryComputeSharedSecret(alicePrivate, expectedBobPublic, sharedSecret.AsSpan(0, 31)));

        // All-zero low-order public key throws CryptographicException
        var lowOrderPublic = new byte[32];
        Assert.Throws<CryptographicException>(() =>
            Curve25519Core.TryComputeSharedSecret(alicePrivate, lowOrderPublic, sharedSecret));

        // Warm up JIT
        for (var i = 0; i < 10; i++)
        {
            _ = Curve25519Core.TryDerivePublicKey(alicePrivate, derivedPublic);
            _ = Curve25519Core.TryComputeSharedSecret(alicePrivate, expectedBobPublic, sharedSecret);
        }

        var deriveBytes = MeasureMedianBytes(() =>
            _ = Curve25519Core.TryDerivePublicKey(alicePrivate, derivedPublic));
        var sharedBytes = MeasureMedianBytes(() =>
            _ = Curve25519Core.TryComputeSharedSecret(alicePrivate, expectedBobPublic, sharedSecret));

        output.WriteLine($"Curve25519: TryDerivePublicKey={deriveBytes} B/op, TryComputeSharedSecret={sharedBytes} B/op");

        Assert.Equal(0, deriveBytes);
        Assert.Equal(0, sharedBytes);
    }

    [Theory]
    [InlineData(256, "SHA256", 64)]
    [InlineData(384, "SHA384", 96)]
    [InlineData(521, "SHA512", 132)]
    public void Ecdsa_TrySign_ProducesVerifiableSignature_AndHandlesShortDestination(
        int curveSizeBits,
        string hashName,
        int expectedSignatureSize)
    {
        var hash = new HashAlgorithmName(hashName);
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateEcdsaKeyPair(curveSizeBits);
        var data = new byte[128];
        RandomNumberGenerator.Fill(data);

        var sig = new byte[expectedSignatureSize];
        Assert.True(CryptoSignatures.TrySignEcdsa(pkcs8, data, curveSizeBits, hash, sig, out var bytesWritten));
        Assert.Equal(expectedSignatureSize, bytesWritten);
        Assert.True(CryptoSignatures.VerifyEcdsa(spki, data, sig, curveSizeBits, hash));

        Assert.False(CryptoSignatures.TrySignEcdsa(pkcs8, data, curveSizeBits, hash, sig.AsSpan(0, expectedSignatureSize - 1), out var smallWritten));
        Assert.Equal(0, smallWritten);
    }

    [Fact]
    public void Rsa_TrySign_ProducesVerifiableSignatures_Pkcs1AndPss()
    {
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        var data = new byte[128];
        RandomNumberGenerator.Fill(data);
        var sig = new byte[256];

        Assert.True(CryptoSignatures.TrySignRsa(pkcs8, data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, sig, out var wPkcs1));
        Assert.Equal(256, wPkcs1);
        Assert.True(CryptoSignatures.VerifyRsa(spki, data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        Assert.True(CryptoSignatures.TrySignRsa(pkcs8, data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sig, out var wPss));
        Assert.Equal(256, wPss);
        Assert.True(CryptoSignatures.VerifyRsa(spki, data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

        Assert.False(CryptoSignatures.TrySignRsa(pkcs8, data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sig.AsSpan(0, 255), out var smallWritten));
        Assert.Equal(0, smallWritten);
    }

    private static long MeasureMedianBytes(Action action, int iterations = 25)
    {
        var samples = new long[iterations];
        for (var i = 0; i < iterations; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            action();
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        Array.Sort(samples);
        return samples[iterations / 2];
    }
}
