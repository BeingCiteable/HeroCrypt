using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Regression tests for typed <see cref="KeyFormatException"/> discrimination, zero-allocation
/// <c>AsnDecoder</c> validation paths, ECDSA signing allocation parity with bare BCL, and
/// message-size-independent Ed25519 hot-path allocations.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class KeyFormatAndAllocationTests(ITestOutputHelper output)
{
    private static readonly byte[] SamplePayload =
        Encoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiSGVyb1NELUpXVCJ9");

    [Fact]
    public void KeyFormatException_DerivesFromCryptographicException_AndPreservesFailureReason()
    {
        var inner = new InvalidOperationException("inner");
        var ex1 = new KeyFormatException(KeyValidationFailureReason.WeakKeySize, "weak key");
        var ex2 = new KeyFormatException(KeyValidationFailureReason.TrailingBytes, "trailing", inner);

        Assert.IsAssignableFrom<CryptographicException>(ex1);
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, ex1.FailureReason);
        Assert.Equal("weak key", ex1.Message);

        Assert.IsAssignableFrom<CryptographicException>(ex2);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes, ex2.FailureReason);
        Assert.Same(inner, ex2.InnerException);

        // Verify catch (CryptographicException) catches KeyFormatException seamlessly
        CryptographicException? caught = null;
        try
        {
            CryptoSignatures.VerifyEcdsa([0x01, 0x02], SamplePayload, new byte[64], 256);
        }
        catch (CryptographicException ex)
        {
            caught = ex;
        }

        Assert.NotNull(caught);
        var keyEx = Assert.IsType<KeyFormatException>(caught);
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding, keyEx.FailureReason);
    }

    [Fact]
    public void Asn1KeyCodec_ZeroAllocationValidation_OnValidKeys()
    {
        var (rsaPkcs8, rsaSpki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        var (ec256Pkcs8, ec256Spki) = CryptoKeyGenerator.GenerateEcdsaKeyPair(256);
        using var ec256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ec256Sec1 = ec256.ExportECPrivateKey();

        // Warm up JIT
        Asn1KeyCodec.ValidateRsaPkcs8PrivateKey(rsaPkcs8);
        Asn1KeyCodec.ValidateRsaSubjectPublicKeyInfo(rsaSpki);
        _ = Asn1KeyCodec.InspectEcdsaPrivateKey(ec256Pkcs8, 256);
        _ = Asn1KeyCodec.InspectEcdsaPrivateKey(ec256Sec1, 256);
        Asn1KeyCodec.ValidateEcdsaSubjectPublicKeyInfo(ec256Spki, 256);

        var rsaPkcs8Alloc = MeasureMedianBytes(() => Asn1KeyCodec.ValidateRsaPkcs8PrivateKey(rsaPkcs8));
        var rsaSpkiAlloc = MeasureMedianBytes(() => Asn1KeyCodec.ValidateRsaSubjectPublicKeyInfo(rsaSpki));
        var ecPkcs8Alloc = MeasureMedianBytes(() => _ = Asn1KeyCodec.InspectEcdsaPrivateKey(ec256Pkcs8, 256));
        var ecSec1Alloc = MeasureMedianBytes(() => _ = Asn1KeyCodec.InspectEcdsaPrivateKey(ec256Sec1, 256));
        var ecSpkiAlloc = MeasureMedianBytes(() => Asn1KeyCodec.ValidateEcdsaSubjectPublicKeyInfo(ec256Spki, 256));

        Assert.Equal(0, rsaPkcs8Alloc);
        Assert.Equal(0, rsaSpkiAlloc);
        Assert.Equal(0, ecPkcs8Alloc);
        Assert.Equal(0, ecSec1Alloc);
        Assert.Equal(0, ecSpkiAlloc);
    }

    [Theory]
    [InlineData(256, "SHA256")]
    [InlineData(384, "SHA384")]
    [InlineData(521, "SHA512")]
    public void SignEcdsa_AllocationDeltaVsBareBcl_IsAtMost64BytesPerOp(int curveSizeBits, string hashName)
    {
        var hash = new HashAlgorithmName(hashName);
        var (pkcs8, _) = CryptoKeyGenerator.GenerateEcdsaKeyPair(curveSizeBits);
        var data = SamplePayload;

        // Warm up both paths
        for (var i = 0; i < 10; i++)
        {
            _ = CryptoSignatures.SignEcdsa(pkcs8, data, curveSizeBits, hash);
            _ = SignWithBareBcl(pkcs8, data, hash);
        }

        var heroBytes = MeasureMedianBytes(() => _ = CryptoSignatures.SignEcdsa(pkcs8, data, curveSizeBits, hash));
        var bclBytes = MeasureMedianBytes(() => _ = SignWithBareBcl(pkcs8, data, hash));
        var delta = heroBytes - bclBytes;
        output.WriteLine($"ES{curveSizeBits} ({hashName}): HeroCrypt={heroBytes} B/op, BareBCL={bclBytes} B/op, Delta={delta} B/op");

        Assert.True(
            delta <= 64,
            $"ES{curveSizeBits} allocation delta vs bare BCL exceeded budget: HeroCrypt={heroBytes} B/op, BCL={bclBytes} B/op, delta={delta} B/op (budget <= 64 B/op).");
    }

    [Fact]
    public void Ed25519_SignAndVerify_AllocationsDoNotScaleWithMessageSize()
    {
        var (seed, pub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        var smallMessage = new byte[32];
        var largeMessage = new byte[16 * 1024];
        RandomNumberGenerator.Fill(smallMessage);
        RandomNumberGenerator.Fill(largeMessage);

        var smallSig = CryptoSignatures.SignEd25519(seed, smallMessage);
        var largeSig = CryptoSignatures.SignEd25519(seed, largeMessage);
        Assert.True(CryptoSignatures.VerifyEd25519(pub, smallMessage, smallSig));
        Assert.True(CryptoSignatures.VerifyEd25519(pub, largeMessage, largeSig));

        // Warm up Tier-1 JIT and ArrayPool buckets (including 16 KiB buckets) for both small and large paths
        for (var i = 0; i < 64; i++)
        {
            _ = CryptoSignatures.SignEd25519(seed, smallMessage);
            _ = CryptoSignatures.SignEd25519(seed, largeMessage);
            _ = CryptoSignatures.VerifyEd25519(pub, smallMessage, smallSig);
            _ = CryptoSignatures.VerifyEd25519(pub, largeMessage, largeSig);
        }

        var signSmallBytes = MeasureMedianBytes(() => _ = CryptoSignatures.SignEd25519(seed, smallMessage), iterations: 15);
        var signLargeBytes = MeasureMedianBytes(() => _ = CryptoSignatures.SignEd25519(seed, largeMessage), iterations: 15);
        var verifySmallBytes = MeasureMedianBytes(() => _ = CryptoSignatures.VerifyEd25519(pub, smallMessage, smallSig), iterations: 15);
        var verifyLargeBytes = MeasureMedianBytes(() => _ = CryptoSignatures.VerifyEd25519(pub, largeMessage, largeSig), iterations: 15);
        output.WriteLine($"Ed25519 Sign: 32B={signSmallBytes} B/op, 16KiB={signLargeBytes} B/op, Delta={signLargeBytes - signSmallBytes} B/op");
        output.WriteLine($"Ed25519 Verify: 32B={verifySmallBytes} B/op, 16KiB={verifyLargeBytes} B/op, Delta={verifyLargeBytes - verifySmallBytes} B/op");

        // Proves zero message.ToArray() / new byte[64 + mlen] copy: 16 KiB delta must be tiny (far below 16 KiB).
        Assert.True(
            signLargeBytes - signSmallBytes <= 1024,
            $"Ed25519 Sign allocations scaled with 16 KiB message: 32B={signSmallBytes} B/op, 16KiB={signLargeBytes} B/op.");
        Assert.True(
            verifyLargeBytes - verifySmallBytes <= 1024,
            $"Ed25519 Verify allocations scaled with 16 KiB message: 32B={verifySmallBytes} B/op, 16KiB={verifyLargeBytes} B/op.");
    }

    private static byte[] SignWithBareBcl(byte[] pkcs8, byte[] data, HashAlgorithmName hash)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
        _ = ecdsa.ExportParameters(includePrivateParameters: false);
        return ecdsa.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static long MeasureMedianBytes(Action action, int iterations = 31)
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
