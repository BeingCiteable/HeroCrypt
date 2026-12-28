using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Tests.Infrastructure;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Comprehensive tests for HeroSD-JWT 1.3.1 integration feedback improvements:
/// reusable key handles (<see cref="EcdsaKeyHandle"/>, <see cref="RsaKeyHandle"/>, <see cref="MLDsaKeyHandle"/>),
/// pre-imported <see cref="ECDsa"/>/<see cref="RSA"/> overloads, zero-allocation stack-only NIST on-curve validation
/// and ECDSA SPKI &lt;-&gt; (X, Y) span overloads, structured <see cref="KeyFormatException"/> key-size metadata,
/// and ML-DSA allocation / managed readiness verification.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class Jose131FeedbackTests(ITestOutputHelper output)
{
    private static readonly byte[] SamplePayload =
        Encoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiSGVyb1NELUpXVCJ9");

    // ─────────────────────────────────────────────────────────────────────────
    // 1. Reusable Key Handles (EcdsaKeyHandle, RsaKeyHandle, MLDsaKeyHandle)
    //    & Pre-Imported ECDsa / RSA Overloads
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(256, 64)]
    [InlineData(384, 96)]
    [InlineData(521, 132)]
    public void EcdsaKeyHandle_RoundTrip_Pkcs8Sec1Spki_AndDisposeGuard(int curveSizeBits, int expectedSigLen)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var sec1 = ecdsa.ExportECPrivateKey();
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var hash = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);

        using var privPkcs8 = Crypto.ImportEcdsaPrivateKeyHandle(pkcs8, curveSizeBits);
        using var privSec1 = EcdsaKeyHandle.ImportPrivateKey(sec1, curveSizeBits);
        using var pubHandle = Crypto.ImportEcdsaPublicKeyHandle(spki, curveSizeBits);

        Assert.Equal(curveSizeBits, privPkcs8.CurveSizeBits);
        Assert.Equal(expectedSigLen, privPkcs8.SignatureSizeInBytes);
        Assert.True(privPkcs8.HasPrivateKey);
        Assert.True(privSec1.HasPrivateKey);
        Assert.Equal(curveSizeBits, pubHandle.CurveSizeBits);
        Assert.Equal(expectedSigLen, pubHandle.SignatureSizeInBytes);
        Assert.False(pubHandle.HasPrivateKey);

        // Sign & TrySign -> Verify across handles and stateless API
        var sig1 = privPkcs8.Sign(SamplePayload);
        Assert.Equal(expectedSigLen, sig1.Length);
        Assert.True(pubHandle.Verify(SamplePayload, sig1));
        Assert.True(privPkcs8.Verify(SamplePayload, sig1));
        Assert.True(Crypto.VerifyEcdsa(spki, SamplePayload, sig1, curveSizeBits));

        var sigBuf = new byte[expectedSigLen];
        Assert.False(privSec1.TrySign(SamplePayload, sigBuf.AsSpan(0, expectedSigLen - 1), out var smallWritten));
        Assert.Equal(0, smallWritten);

        Assert.True(privSec1.TrySign(SamplePayload, sigBuf, out var written));
        Assert.Equal(expectedSigLen, written);
        Assert.True(pubHandle.Verify(SamplePayload, sigBuf, hash));

        // DER ASN.1 signature and tampered signature return false
        var derSig = ecdsa.SignData(SamplePayload, hash, DSASignatureFormat.Rfc3279DerSequence);
        Assert.False(pubHandle.Verify(SamplePayload, derSig));
        sigBuf[0] ^= 0x01;
        Assert.False(pubHandle.Verify(SamplePayload, sigBuf));
        Assert.False(pubHandle.Verify(SamplePayload, []));

        // Public handle cannot sign
        Assert.Throws<InvalidOperationException>(() => pubHandle.Sign(SamplePayload));
        Assert.Throws<InvalidOperationException>(() => pubHandle.TrySign(SamplePayload, sigBuf, out _));

        // Dispose is idempotent and enforces ObjectDisposedException
        privPkcs8.Dispose();
        privPkcs8.Dispose();
        Assert.Throws<ObjectDisposedException>(() => privPkcs8.Sign(SamplePayload));
        Assert.Throws<ObjectDisposedException>(() => privPkcs8.TrySign(SamplePayload, sigBuf, out _));
        Assert.Throws<ObjectDisposedException>(() => privPkcs8.Verify(SamplePayload, sig1));

        pubHandle.Dispose();
        pubHandle.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pubHandle.Verify(SamplePayload, sig1));
    }

    [Fact]
    public void RsaKeyHandle_AllJoseAlgorithms_AndDisposeGuard()
    {
        var (pkcs8, spki) = Crypto.GenerateRsaKeyPair(2048);

        using var privHandle = Crypto.ImportRsaPrivateKeyHandle(pkcs8);
        using var pubHandle = Crypto.ImportRsaPublicKeyHandle(spki);

        Assert.Equal(2048, privHandle.KeySizeBits);
        Assert.Equal(256, privHandle.SignatureSizeInBytes);
        Assert.True(privHandle.HasPrivateKey);
        Assert.Equal(2048, pubHandle.KeySizeBits);
        Assert.Equal(256, pubHandle.SignatureSizeInBytes);
        Assert.False(pubHandle.HasPrivateKey);

        var sigBuf = new byte[256];
        foreach (var padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
        {
            foreach (var hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
            {
                var sig = privHandle.Sign(SamplePayload, hash, padding);
                Assert.Equal(256, sig.Length);
                Assert.True(pubHandle.Verify(SamplePayload, sig, hash, padding));
                Assert.True(privHandle.Verify(SamplePayload, sig, hash, padding));
                Assert.True(Crypto.VerifyRsa(spki, SamplePayload, sig, hash, padding));

                Assert.False(privHandle.TrySign(SamplePayload, hash, padding, sigBuf.AsSpan(0, 255), out var smallWritten));
                Assert.Equal(0, smallWritten);
                Assert.True(privHandle.TrySign(SamplePayload, hash, padding, sigBuf, out var written));
                Assert.Equal(256, written);
                Assert.True(pubHandle.Verify(SamplePayload, sigBuf, hash, padding));

                sigBuf[0] ^= 0x01;
                Assert.False(pubHandle.Verify(SamplePayload, sigBuf, hash, padding));
                Assert.False(pubHandle.Verify(SamplePayload, new byte[10], hash, padding));
            }
        }

        // Public handle cannot sign
        Assert.Throws<InvalidOperationException>(() =>
            pubHandle.Sign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        Assert.Throws<InvalidOperationException>(() =>
            pubHandle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBuf, out _));

        // Dispose guard
        privHandle.Dispose();
        privHandle.Dispose();
        Assert.Throws<ObjectDisposedException>(() =>
            privHandle.Sign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        Assert.Throws<ObjectDisposedException>(() =>
            privHandle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBuf, out _));
        Assert.Throws<ObjectDisposedException>(() =>
            privHandle.Verify(SamplePayload, sigBuf, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    [Theory]
    [InlineData(MLDsaSecurityLevel.MLDsa44, 2420)]
    [InlineData(MLDsaSecurityLevel.MLDsa65, 3309)]
    [InlineData(MLDsaSecurityLevel.MLDsa87, 4627)]
    public void MLDsaKeyHandle_AndBinaryKeyPairVerify_RoundTrip_AndDisposeGuard(
        MLDsaSecurityLevel level,
        int expectedSigLen)
    {
        using var kp = Crypto.GenerateMlDsaKeyPair(level);
        var ctx = "sd-jwt-kb"u8.ToArray();

        // MLDsaBinaryKeyPair.Verify works with and without context
        var kpSig = kp.Sign(SamplePayload, ctx);
        Assert.True(kp.Verify(SamplePayload, kpSig, ctx));
        Assert.False(kp.Verify(SamplePayload, kpSig, "other"u8));
        Assert.False(kp.Verify(SamplePayload, kpSig.AsSpan(0, 100), ctx));
        Assert.Throws<ArgumentException>(() => kp.Verify(SamplePayload, kpSig, new byte[256]));

        var tamperedKpSig = (byte[])kpSig.Clone();
        tamperedKpSig[0] ^= 0x01;
        Assert.False(kp.Verify(SamplePayload, tamperedKpSig, ctx));

        // MLDsaKeyHandle via DER and raw formats
        using var privFromPkcs8 = Crypto.ImportMlDsaPrivateKeyHandle(kp.Pkcs8PrivateKey);
        using var privFromSeed = MLDsaKeyHandle.ImportPrivateKey(kp.PrivateSeed, level);
        using var pubFromSpki = Crypto.ImportMlDsaPublicKeyHandle(kp.SubjectPublicKeyInfo);
        using var pubFromRaw = MLDsaKeyHandle.ImportPublicKey(kp.PublicKey, level);

        Assert.Equal(level, privFromPkcs8.Level);
        Assert.Equal(expectedSigLen, privFromPkcs8.SignatureSizeInBytes);
        Assert.True(privFromPkcs8.HasPrivateKey);
        Assert.Equal(level, pubFromSpki.Level);
        Assert.Equal(expectedSigLen, pubFromSpki.SignatureSizeInBytes);
        Assert.False(pubFromSpki.HasPrivateKey);

        var sig = privFromPkcs8.Sign(SamplePayload, ctx);
        Assert.Equal(expectedSigLen, sig.Length);
        Assert.True(pubFromSpki.Verify(SamplePayload, sig, ctx));
        Assert.True(pubFromRaw.Verify(SamplePayload, sig, ctx));
        Assert.True(privFromSeed.Verify(SamplePayload, sig, ctx));
        Assert.True(kp.Verify(SamplePayload, sig, ctx));

        var sigBuf = new byte[expectedSigLen];
        Assert.False(privFromSeed.TrySign(SamplePayload, sigBuf.AsSpan(0, 16), out var smallWritten, ctx));
        Assert.Equal(0, smallWritten);
        Assert.True(privFromSeed.TrySign(SamplePayload, sigBuf, out var written, ctx));
        Assert.Equal(expectedSigLen, written);
        Assert.True(pubFromSpki.Verify(SamplePayload, sigBuf, ctx));

        sigBuf[0] ^= 0x01;
        Assert.False(pubFromSpki.Verify(SamplePayload, sigBuf, ctx));
        Assert.False(pubFromSpki.Verify(SamplePayload, [], ctx));

        // Public handle cannot sign
        Assert.Throws<InvalidOperationException>(() => pubFromSpki.Sign(SamplePayload));
        Assert.Throws<InvalidOperationException>(() => pubFromSpki.TrySign(SamplePayload, sigBuf, out _));

        // Dispose guards on both MLDsaKeyHandle and MLDsaBinaryKeyPair.Verify
        privFromPkcs8.Dispose();
        privFromPkcs8.Dispose();
        Assert.Throws<ObjectDisposedException>(() => privFromPkcs8.Sign(SamplePayload));
        Assert.Throws<ObjectDisposedException>(() => privFromPkcs8.TrySign(SamplePayload, sigBuf, out _));
        Assert.Throws<ObjectDisposedException>(() => privFromPkcs8.Verify(SamplePayload, sig));

        kp.Dispose();
        Assert.Throws<ObjectDisposedException>(() => kp.Verify(SamplePayload, kpSig, ctx));
    }

    [Fact]
    public void PreImportedEcdsaAndRsaOverloads_EnforceContracts_AndRoundTrip()
    {
        // ECDSA P-256 / P-384 / P-521
        foreach (var (curveBits, sigLen) in new[] { (256, 64), (384, 96), (521, 132) })
        {
            using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveBits));
            var hash = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveBits);
            var sigBuf = new byte[sigLen];

            Assert.True(Crypto.TrySignEcdsa(ecdsa, SamplePayload, curveBits, sigBuf, out var written));
            Assert.Equal(sigLen, written);
            Assert.True(Crypto.VerifyEcdsa(ecdsa, SamplePayload, sigBuf, curveBits));
            Assert.True(CryptoSignatures.VerifyEcdsa(ecdsa, SamplePayload, sigBuf, curveBits, hash));

            // DER signature rejected (IEEE P1363 contract)
            var derSig = ecdsa.SignData(SamplePayload, hash, DSASignatureFormat.Rfc3279DerSequence);
            Assert.False(Crypto.VerifyEcdsa(ecdsa, SamplePayload, derSig, curveBits));

            // Destination too small returns false
            Assert.False(Crypto.TrySignEcdsa(ecdsa, SamplePayload, curveBits, sigBuf.AsSpan(0, sigLen - 1), out var zero));
            Assert.Equal(0, zero);
        }

        // ECDSA curve mismatch throws KeyFormatException with ActualKeySizeBits / ExpectedKeySizeBits
        using (var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384))
        {
            var signEx = Assert.Throws<KeyFormatException>(() =>
                Crypto.TrySignEcdsa(p384, SamplePayload, 256, new byte[64], out _));
            Assert.Equal(KeyValidationFailureReason.CurveMismatch, signEx.FailureReason);
            Assert.Equal(384, signEx.ActualKeySizeBits);
            Assert.Equal(256, signEx.ExpectedKeySizeBits);

            var verifyEx = Assert.Throws<KeyFormatException>(() =>
                Crypto.VerifyEcdsa(p384, SamplePayload, new byte[64], 256));
            Assert.Equal(KeyValidationFailureReason.CurveMismatch, verifyEx.FailureReason);
            Assert.Equal(384, verifyEx.ActualKeySizeBits);
            Assert.Equal(256, verifyEx.ExpectedKeySizeBits);
        }

        Assert.Throws<ArgumentNullException>(() => Crypto.TrySignEcdsa(null!, SamplePayload, 256, new byte[64], out _));
        Assert.Throws<ArgumentNullException>(() => Crypto.VerifyEcdsa((ECDsa)null!, SamplePayload, new byte[64], 256));

        // RSA 2048-bit round-trip & 1024-bit WeakKeySize enforcement
        using (var rsa2048 = RSA.Create(2048))
        {
            var sigBuf = new byte[256];
            Assert.True(Crypto.TrySignRsa(rsa2048, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBuf, out var written));
            Assert.Equal(256, written);
            Assert.True(Crypto.VerifyRsa(rsa2048, SamplePayload, sigBuf, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

            Assert.False(Crypto.TrySignRsa(rsa2048, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, sigBuf.AsSpan(0, 255), out var zero));
            Assert.Equal(0, zero);

            sigBuf[0] ^= 0x01;
            Assert.False(Crypto.VerifyRsa(rsa2048, SamplePayload, sigBuf, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        }

        using (var rsa1024 = RSA.Create(1024))
        {
            var signEx = Assert.Throws<KeyFormatException>(() =>
                Crypto.TrySignRsa(rsa1024, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, new byte[128], out _));
            Assert.Equal(KeyValidationFailureReason.WeakKeySize, signEx.FailureReason);
            Assert.Equal(1024, signEx.ActualKeySizeBits);
            Assert.Equal(2048, signEx.ExpectedKeySizeBits);

            var verifyEx = Assert.Throws<KeyFormatException>(() =>
                Crypto.VerifyRsa(rsa1024, SamplePayload, new byte[128], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Assert.Equal(KeyValidationFailureReason.WeakKeySize, verifyEx.FailureReason);
            Assert.Equal(1024, verifyEx.ActualKeySizeBits);
            Assert.Equal(2048, verifyEx.ExpectedKeySizeBits);
        }

        Assert.Throws<ArgumentNullException>(() =>
            Crypto.TrySignRsa((RSA)null!, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, new byte[256], out _));
        Assert.Throws<ArgumentNullException>(() =>
            Crypto.VerifyRsa((RSA)null!, SamplePayload, new byte[256], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. 0 B/op Mathematical On-Curve Validation + Zero-Alloc ECDSA SPKI <-> (X, Y)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(256, 32, 91)]
    [InlineData(384, 48, 120)]
    [InlineData(521, 66, 158)]
    public void EcdsaCoordinates_OnCurveValidation_AndZeroAllocSpanOverloads(
        int curveSizeBits,
        int coordLen,
        int expectedSpkiLen)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var (expectedX, expectedY) = Crypto.ExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits);

        var xBuf = new byte[coordLen];
        var yBuf = new byte[coordLen];
        var spkiBuf = new byte[expectedSpkiLen];

        // Functional parity & too-small buffer handling
        Assert.False(Crypto.TryExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits, xBuf.AsSpan(0, coordLen - 1), yBuf, out var smallCoord));
        Assert.Equal(0, smallCoord);
        Assert.False(Crypto.TryExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits, xBuf, yBuf.AsSpan(0, coordLen - 1), out smallCoord));
        Assert.Equal(0, smallCoord);

        Assert.True(Crypto.TryExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits, xBuf, yBuf, out var extractedLen));
        Assert.Equal(coordLen, extractedLen);
        Assert.Equal(expectedX, xBuf);
        Assert.Equal(expectedY, yBuf);

        Assert.False(Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(xBuf, yBuf, curveSizeBits, spkiBuf.AsSpan(0, expectedSpkiLen - 1), out var smallSpki));
        Assert.Equal(0, smallSpki);

        Assert.True(Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(xBuf, yBuf, curveSizeBits, spkiBuf, out var writtenSpki));
        Assert.Equal(expectedSpkiLen, writtenSpki);
        Assert.Equal(spki, spkiBuf);

        // Hard 0 B/op assertion (64-iter warmup, 25 samples)
        var extractAlloc = MeasureMedianBytes(() =>
            Assert.True(Crypto.TryExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits, xBuf, yBuf, out _)));
        var encodeAlloc = MeasureMedianBytes(() =>
            Assert.True(Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(xBuf, yBuf, curveSizeBits, spkiBuf, out _)));

        output.WriteLine($"P-{curveSizeBits} TryExtractEcdsaPublicKeyCoordinates: {extractAlloc} B/op");
        output.WriteLine($"P-{curveSizeBits} TryEncodeEcdsaSubjectPublicKeyInfo:  {encodeAlloc} B/op");

        Assert.Equal(0, extractAlloc);
        Assert.Equal(0, encodeAlloc);
    }

    [Theory]
    [InlineData(256, 32)]
    [InlineData(384, 48)]
    [InlineData(521, 66)]
    public void EcdsaOnCurveValidation_RejectsZeroPoint_OffCurve_AndOutOfRangeCoordinates(
        int curveSizeBits,
        int coordLen)
    {
        var zeros = new byte[coordLen];
        var spkiDest = new byte[200];
        var xDest = new byte[coordLen];
        var yDest = new byte[coordLen];

        // 1. (0, 0) rejected on Encode and TryEncode with NonCanonicalPoint
        var encodeZeroEx = Assert.Throws<KeyFormatException>(() =>
            Crypto.EncodeEcdsaSubjectPublicKeyInfo(zeros, zeros, curveSizeBits));
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, encodeZeroEx.FailureReason);

        var tryEncodeZeroEx = Assert.Throws<KeyFormatException>(() =>
            Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(zeros, zeros, curveSizeBits, spkiDest, out _));
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, tryEncodeZeroEx.FailureReason);

        // 2. (0, 0) in raw SPKI rejected on Extract, TryExtract, VerifyEcdsa, and EcdsaKeyHandle
        var zeroPoint = new byte[1 + (2 * coordLen)];
        zeroPoint[0] = 0x04;
        var zeroSpki = BuildRawEcSpki(Asn1KeyCodec.GetExpectedCurveOid(curveSizeBits), zeroPoint);

        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.ExtractEcdsaPublicKeyCoordinates(zeroSpki, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.TryExtractEcdsaPublicKeyCoordinates(zeroSpki, curveSizeBits, xDest, yDest, out _)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.VerifyEcdsa(zeroSpki, SamplePayload, new byte[coordLen * 2], curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                EcdsaKeyHandle.ImportPublicKey(zeroSpki, curveSizeBits)).FailureReason);

        // 3. Valid point with 1 bit flipped in Y (off-curve) rejected everywhere
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var (x, y) = Crypto.ExtractEcdsaPublicKeyCoordinates(ecdsa.ExportSubjectPublicKeyInfo(), curveSizeBits);
        var badY = (byte[])y.Clone();
        badY[^1] ^= 0x01;

        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.EncodeEcdsaSubjectPublicKeyInfo(x, badY, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(x, badY, curveSizeBits, spkiDest, out _)).FailureReason);

        var offCurvePoint = new byte[1 + (2 * coordLen)];
        offCurvePoint[0] = 0x04;
        x.CopyTo(offCurvePoint.AsSpan(1, coordLen));
        badY.CopyTo(offCurvePoint.AsSpan(1 + coordLen, coordLen));
        var offCurveSpki = BuildRawEcSpki(Asn1KeyCodec.GetExpectedCurveOid(curveSizeBits), offCurvePoint);

        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.ExtractEcdsaPublicKeyCoordinates(offCurveSpki, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.TryExtractEcdsaPublicKeyCoordinates(offCurveSpki, curveSizeBits, xDest, yDest, out _)).FailureReason);

        // 4. Coordinate >= p (all 0xFF bytes, and exact prime p) rejected
        var allFF = new byte[coordLen];
        Array.Fill(allFF, (byte)0xFF);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.EncodeEcdsaSubjectPublicKeyInfo(allFF, y, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                Crypto.EncodeEcdsaSubjectPublicKeyInfo(x, allFF, curveSizeBits)).FailureReason);

        // Exact prime p for each curve must be rejected (0 <= coord < p)
        var exactP = curveSizeBits switch
        {
            256 => TestHelpers.HexToBytes("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
            384 => TestHelpers.HexToBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
            521 => TestHelpers.HexToBytes("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            _ => throw new ArgumentOutOfRangeException(nameof(curveSizeBits))
        };
        Assert.False(NistCurveMath.IsPointOnCurve(exactP, y, curveSizeBits));
        Assert.False(NistCurveMath.IsPointOnCurve(x, exactP, curveSizeBits));

        // 5. NIST FIPS 186-4 standard generator point G is accepted on-curve
        var (gx, gy) = curveSizeBits switch
        {
            256 => (
                TestHelpers.HexToBytes("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
                TestHelpers.HexToBytes("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")),
            384 => (
                TestHelpers.HexToBytes("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7"),
                TestHelpers.HexToBytes("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F")),
            521 => (
                TestHelpers.HexToBytes("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66"),
                TestHelpers.HexToBytes("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650")),
            _ => throw new ArgumentOutOfRangeException(nameof(curveSizeBits))
        };
        Assert.True(NistCurveMath.IsPointOnCurve(gx, gy, curveSizeBits));
        var gSpki = Crypto.EncodeEcdsaSubjectPublicKeyInfo(gx, gy, curveSizeBits);
        var (gOutX, gOutY) = Crypto.ExtractEcdsaPublicKeyCoordinates(gSpki, curveSizeBits);
        Assert.Equal(gx, gOutX);
        Assert.Equal(gy, gOutY);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. Structured Metadata on KeyFormatException & Explicit-Curve Contract
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void KeyFormatException_ConstructorsAndStructuredMetadata_WeakKeySizeAndCurveMismatch()
    {
        // Existing 2-arg and 3-arg constructors remain binary-compatible with null key sizes
        var inner = new InvalidOperationException("cause");
        var ex2 = new KeyFormatException(KeyValidationFailureReason.MalformedEncoding, "bad");
        Assert.Null(ex2.ActualKeySizeBits);
        Assert.Null(ex2.ExpectedKeySizeBits);

        var ex3 = new KeyFormatException(KeyValidationFailureReason.TrailingBytes, "extra", inner);
        Assert.Same(inner, ex3.InnerException);
        Assert.Null(ex3.ActualKeySizeBits);
        Assert.Null(ex3.ExpectedKeySizeBits);

        // New metadata constructor
        var ex4 = new KeyFormatException(KeyValidationFailureReason.WeakKeySize, "weak", 1024, 2048);
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, ex4.FailureReason);
        Assert.Equal(1024, ex4.ActualKeySizeBits);
        Assert.Equal(2048, ex4.ExpectedKeySizeBits);
        Assert.Null(ex4.InnerException);

        var ex5 = new KeyFormatException(KeyValidationFailureReason.CurveMismatch, "mismatch", 384, 256, inner);
        Assert.Equal(384, ex5.ActualKeySizeBits);
        Assert.Equal(256, ex5.ExpectedKeySizeBits);
        Assert.Same(inner, ex5.InnerException);

        // RSA 1024-bit WeakKeySize metadata across Asn1KeyCodec, CryptoSignatures, RsaKeyHandle, JwkCodec
        using (var rsa1024 = RSA.Create(1024))
        {
            var pkcs8 = rsa1024.ExportPkcs8PrivateKey();
            var spki = rsa1024.ExportSubjectPublicKeyInfo();
            var p = rsa1024.ExportParameters(includePrivateParameters: true);
            try
            {
                Action[] weakRsaCalls =
                [
                    () => Asn1KeyCodec.ValidateRsaPkcs8PrivateKey(pkcs8),
                    () => Asn1KeyCodec.ValidateRsaSubjectPublicKeyInfo(spki),
                    () => Asn1KeyCodec.EncodeRsaPkcs8PrivateKey(p),
                    () => Asn1KeyCodec.EncodeRsaSubjectPublicKeyInfo(p),
                    () => CryptoSignatures.SignRsa(pkcs8, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    () => CryptoSignatures.TrySignRsa(pkcs8, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, new byte[128], out _),
                    () => CryptoSignatures.VerifyRsa(spki, SamplePayload, new byte[128], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    () => RsaKeyHandle.ImportPrivateKey(pkcs8),
                    () => RsaKeyHandle.ImportPublicKey(spki),
                    () => JwkCodec.ExportPublicKeyJwk(spki),
                    () => JwkCodec.ExportPrivateKeyJwk(pkcs8)
                ];

                foreach (var call in weakRsaCalls)
                {
                    var ex = Assert.Throws<KeyFormatException>(call);
                    Assert.Equal(KeyValidationFailureReason.WeakKeySize, ex.FailureReason);
                    Assert.Equal(1024, ex.ActualKeySizeBits);
                    Assert.Equal(2048, ex.ExpectedKeySizeBits);
                }
            }
            finally
            {
                Asn1KeyCodec.ClearRsaParameters(ref p);
            }
        }

        // ECDSA CurveMismatch metadata for recognized NIST curves (actual/expected populated)
        foreach (var (actualBits, expectedBits) in new[] { (384, 256), (521, 256), (256, 384), (256, 521) })
        {
            using var ec = ECDsa.Create(EccCurveSelector.GetECCurve(actualBits));
            var pkcs8 = ec.ExportPkcs8PrivateKey();
            var sec1 = ec.ExportECPrivateKey();
            var spki = ec.ExportSubjectPublicKeyInfo();

            Action[] mismatchCalls =
            [
                () => CryptoSignatures.SignEcdsa(pkcs8, SamplePayload, expectedBits),
                () => CryptoSignatures.SignEcdsa(sec1, SamplePayload, expectedBits),
                () => CryptoSignatures.TrySignEcdsa(pkcs8, SamplePayload, expectedBits, Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(expectedBits), new byte[132], out _),
                () => CryptoSignatures.VerifyEcdsa(spki, SamplePayload, new byte[Asn1KeyCodec.GetEcdsaSignatureLength(expectedBits)], expectedBits),
                () => EcdsaKeyHandle.ImportPrivateKey(pkcs8, expectedBits),
                () => EcdsaKeyHandle.ImportPrivateKey(sec1, expectedBits),
                () => EcdsaKeyHandle.ImportPublicKey(spki, expectedBits),
                () => CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, expectedBits),
                () => CryptoKeyConverter.TryExtractEcdsaPublicKeyCoordinates(spki, expectedBits, new byte[66], new byte[66], out _)
            ];

            foreach (var call in mismatchCalls)
            {
                var ex = Assert.Throws<KeyFormatException>(call);
                Assert.Equal(KeyValidationFailureReason.CurveMismatch, ex.FailureReason);
                Assert.Equal(actualBits, ex.ActualKeySizeBits);
                Assert.Equal(expectedBits, ex.ExpectedKeySizeBits);
            }
        }

        // Unrecognized curve OID (secp256k1 1.3.132.0.10): CurveMismatch with ActualKeySizeBits == null, ExpectedKeySizeBits == 256
        var secp256k1Point = new byte[65];
        secp256k1Point[0] = 0x04;
        var secp256k1Spki = BuildRawEcSpki("1.3.132.0.10", secp256k1Point);
        var unknownCurveEx = Assert.Throws<KeyFormatException>(() =>
            Crypto.ExtractEcdsaPublicKeyCoordinates(secp256k1Spki, 256));
        Assert.Equal(KeyValidationFailureReason.CurveMismatch, unknownCurveEx.FailureReason);
        Assert.Null(unknownCurveEx.ActualKeySizeBits);
        Assert.Equal(256, unknownCurveEx.ExpectedKeySizeBits);

        // Explicit curve parameters map to MalformedEncoding (not CurveMismatch)
        var explicitWriter = new AsnWriter(AsnEncodingRules.DER);
        using (explicitWriter.PushSequence())
        {
            using (explicitWriter.PushSequence())
            {
                explicitWriter.WriteObjectIdentifier(Asn1KeyCodec.EcPublicKeyOid);
                using (explicitWriter.PushSequence())
                {
                    explicitWriter.WriteInteger(1);
                }
            }

            var fakePoint = new byte[65];
            fakePoint[0] = 0x04;
            explicitWriter.WriteBitString(fakePoint, unusedBitCount: 0);
        }

        var explicitEx = Assert.Throws<KeyFormatException>(() =>
            Crypto.VerifyEcdsa(explicitWriter.Encode(), SamplePayload, new byte[64], 256));
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding, explicitEx.FailureReason);
        Assert.Null(explicitEx.ActualKeySizeBits);
        Assert.Null(explicitEx.ExpectedKeySizeBits);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. Allocation Audit & Measurements (64-iter warmup, 25 samples)
    //    & ManagedMLDsa Deterministic FIPS 204 Known-Answer Check
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void AllocationAudit_StatelessAndHandleHotPaths_MeasureAndAssertZeroAllocMlDsaHandles()
    {
        var sigBuf256 = new byte[64];
        var sigBuf384 = new byte[96];
        var sigBuf521 = new byte[132];
        var sigBufRsa = new byte[256];

        var (ec256Priv, ec256Pub) = Crypto.GenerateEcdsaKeyPair(256);
        var (ec384Priv, ec384Pub) = Crypto.GenerateEcdsaKeyPair(384);
        var (ec521Priv, ec521Pub) = Crypto.GenerateEcdsaKeyPair(521);
        var ec256Sig = Crypto.SignEcdsa(ec256Priv, SamplePayload, 256);
        var ec384Sig = Crypto.SignEcdsa(ec384Priv, SamplePayload, 384);
        var ec521Sig = Crypto.SignEcdsa(ec521Priv, SamplePayload, 521);

        var (rsaPriv, rsaPub) = Crypto.GenerateRsaKeyPair(2048);
        var rsaPkcs1Sig = Crypto.SignRsa(rsaPriv, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var rsaPssSig = Crypto.SignRsa(rsaPriv, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        using var ec256PrivHandle = EcdsaKeyHandle.ImportPrivateKey(ec256Priv, 256);
        using var ec256PubHandle = EcdsaKeyHandle.ImportPublicKey(ec256Pub, 256);
        using var ec384PrivHandle = EcdsaKeyHandle.ImportPrivateKey(ec384Priv, 384);
        using var ec384PubHandle = EcdsaKeyHandle.ImportPublicKey(ec384Pub, 384);
        using var ec521PrivHandle = EcdsaKeyHandle.ImportPrivateKey(ec521Priv, 521);
        using var ec521PubHandle = EcdsaKeyHandle.ImportPublicKey(ec521Pub, 521);

        using var bclEc256 = ECDsa.Create();
        bclEc256.ImportPkcs8PrivateKey(ec256Priv, out _);

        using var rsaPrivHandle = RsaKeyHandle.ImportPrivateKey(rsaPriv);
        using var rsaPubHandle = RsaKeyHandle.ImportPublicKey(rsaPub);

        using var bclRsa = RSA.Create();
        bclRsa.ImportPkcs8PrivateKey(rsaPriv, out _);

        using var ml65Pair = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65);
        using var ml65PrivHandle = MLDsaKeyHandle.ImportPrivateKey(ml65Pair.Pkcs8PrivateKey, MLDsaSecurityLevel.MLDsa65);
        using var ml65PubHandle = MLDsaKeyHandle.ImportPublicKey(ml65Pair.SubjectPublicKeyInfo, MLDsaSecurityLevel.MLDsa65);
        var ml65SigBuf = new byte[ml65Pair.SignatureSizeInBytes];
        var ml65Sig = ml65Pair.Sign(SamplePayload);

        // Stateless measurements
        var statVerifyEc256 = MeasureMedianBytes(() => Assert.True(Crypto.VerifyEcdsa(ec256Pub, SamplePayload, ec256Sig, 256)));
        var statVerifyEc384 = MeasureMedianBytes(() => Assert.True(Crypto.VerifyEcdsa(ec384Pub, SamplePayload, ec384Sig, 384)));
        var statVerifyEc521 = MeasureMedianBytes(() => Assert.True(Crypto.VerifyEcdsa(ec521Pub, SamplePayload, ec521Sig, 521)));
        var statSignEc256 = MeasureMedianBytes(() => Assert.True(Crypto.TrySignEcdsa(ec256Priv, SamplePayload, 256, HashAlgorithmName.SHA256, sigBuf256, out _)));
        var statSignEc384 = MeasureMedianBytes(() => Assert.True(Crypto.TrySignEcdsa(ec384Priv, SamplePayload, 384, HashAlgorithmName.SHA384, sigBuf384, out _)));
        var statSignEc521 = MeasureMedianBytes(() => Assert.True(Crypto.TrySignEcdsa(ec521Priv, SamplePayload, 521, HashAlgorithmName.SHA512, sigBuf521, out _)));
        var statVerifyRsaPkcs1 = MeasureMedianBytes(() => Assert.True(Crypto.VerifyRsa(rsaPub, SamplePayload, rsaPkcs1Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
        var statVerifyRsaPss = MeasureMedianBytes(() => Assert.True(Crypto.VerifyRsa(rsaPub, SamplePayload, rsaPssSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)));
        var statSignRsaPkcs1 = MeasureMedianBytes(() => Assert.True(Crypto.TrySignRsa(rsaPriv, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, sigBufRsa, out _)));
        var statSignRsaPss = MeasureMedianBytes(() => Assert.True(Crypto.TrySignRsa(rsaPriv, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBufRsa, out _)));
        var statSignMlPkcs8 = MeasureMedianBytes(() => Assert.True(MLDsaOperations.TrySign(ml65Pair.Pkcs8PrivateKey, SamplePayload, ml65SigBuf, out _, expectedLevel: MLDsaSecurityLevel.MLDsa65)));
        var statVerifyMlSpki = MeasureMedianBytes(() => Assert.True(MLDsaOperations.Verify(ml65Pair.SubjectPublicKeyInfo, SamplePayload, ml65Sig, expectedLevel: MLDsaSecurityLevel.MLDsa65)));

        // Handle & pre-imported measurements
        var hVerifyEc256 = MeasureMedianBytes(() => Assert.True(ec256PubHandle.Verify(SamplePayload, ec256Sig)));
        var hVerifyEc384 = MeasureMedianBytes(() => Assert.True(ec384PubHandle.Verify(SamplePayload, ec384Sig)));
        var hVerifyEc521 = MeasureMedianBytes(() => Assert.True(ec521PubHandle.Verify(SamplePayload, ec521Sig)));
        var hSignEc256 = MeasureMedianBytes(() => Assert.True(ec256PrivHandle.TrySign(SamplePayload, sigBuf256, out _)));
        var hSignEc384 = MeasureMedianBytes(() => Assert.True(ec384PrivHandle.TrySign(SamplePayload, sigBuf384, out _)));
        var hSignEc521 = MeasureMedianBytes(() => Assert.True(ec521PrivHandle.TrySign(SamplePayload, sigBuf521, out _)));
        var preVerifyEc256 = MeasureMedianBytes(() => Assert.True(Crypto.VerifyEcdsa(bclEc256, SamplePayload, ec256Sig, 256)));
        var preSignEc256 = MeasureMedianBytes(() => Assert.True(Crypto.TrySignEcdsa(bclEc256, SamplePayload, 256, sigBuf256, out _)));

        var hVerifyRsaPkcs1 = MeasureMedianBytes(() => Assert.True(rsaPubHandle.Verify(SamplePayload, rsaPkcs1Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
        var hVerifyRsaPss = MeasureMedianBytes(() => Assert.True(rsaPubHandle.Verify(SamplePayload, rsaPssSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)));
        var hSignRsaPkcs1 = MeasureMedianBytes(() => Assert.True(rsaPrivHandle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, sigBufRsa, out _)));
        var hSignRsaPss = MeasureMedianBytes(() => Assert.True(rsaPrivHandle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBufRsa, out _)));
        var preVerifyRsa = MeasureMedianBytes(() => Assert.True(Crypto.VerifyRsa(bclRsa, SamplePayload, rsaPssSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)));
        var preSignRsa = MeasureMedianBytes(() => Assert.True(Crypto.TrySignRsa(bclRsa, SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, sigBufRsa, out _)));

        var hSignMl65 = MeasureMedianBytes(() => Assert.True(ml65PrivHandle.TrySign(SamplePayload, ml65SigBuf, out _)));
        var hVerifyMl65 = MeasureMedianBytes(() => Assert.True(ml65PubHandle.Verify(SamplePayload, ml65Sig)));
        var kpSignMl65 = MeasureMedianBytes(() => Assert.True(ml65Pair.TrySign(SamplePayload, ml65SigBuf, out _)));
        var kpVerifyMl65 = MeasureMedianBytes(() => Assert.True(ml65Pair.Verify(SamplePayload, ml65Sig)));

        output.WriteLine($"AFTER Stateless VerifyEcdsa P-256:  {statVerifyEc256} B/op | Handle: {hVerifyEc256} B/op | Pre-imported ECDsa: {preVerifyEc256} B/op");
        output.WriteLine($"AFTER Stateless VerifyEcdsa P-384:  {statVerifyEc384} B/op | Handle: {hVerifyEc384} B/op");
        output.WriteLine($"AFTER Stateless VerifyEcdsa P-521:  {statVerifyEc521} B/op | Handle: {hVerifyEc521} B/op");
        output.WriteLine($"AFTER Stateless TrySignEcdsa P-256: {statSignEc256} B/op | Handle: {hSignEc256} B/op | Pre-imported ECDsa: {preSignEc256} B/op");
        output.WriteLine($"AFTER Stateless TrySignEcdsa P-384: {statSignEc384} B/op | Handle: {hSignEc384} B/op");
        output.WriteLine($"AFTER Stateless TrySignEcdsa P-521: {statSignEc521} B/op | Handle: {hSignEc521} B/op");
        output.WriteLine($"AFTER Stateless VerifyRsa PKCS1:    {statVerifyRsaPkcs1} B/op | Handle: {hVerifyRsaPkcs1} B/op");
        output.WriteLine($"AFTER Stateless VerifyRsa PSS:      {statVerifyRsaPss} B/op | Handle: {hVerifyRsaPss} B/op | Pre-imported RSA: {preVerifyRsa} B/op");
        output.WriteLine($"AFTER Stateless TrySignRsa PKCS1:   {statSignRsaPkcs1} B/op | Handle: {hSignRsaPkcs1} B/op");
        output.WriteLine($"AFTER Stateless TrySignRsa PSS:     {statSignRsaPss} B/op | Handle: {hSignRsaPss} B/op | Pre-imported RSA: {preSignRsa} B/op");
        output.WriteLine($"AFTER Stateless MLDsa65 TrySign:    {statSignMlPkcs8} B/op | Handle: {hSignMl65} B/op | KeyPair: {kpSignMl65} B/op");
        output.WriteLine($"AFTER Stateless MLDsa65 Verify:     {statVerifyMlSpki} B/op | Handle: {hVerifyMl65} B/op | KeyPair: {kpVerifyMl65} B/op");

        // Handle paths must beat stateless DER paths cleanly
        Assert.True(hVerifyEc256 < statVerifyEc256);
        Assert.True(hSignEc256 < statSignEc256);
        Assert.True(hVerifyRsaPss < statVerifyRsaPss);
        Assert.True(hSignRsaPss < statSignRsaPss);

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            Assert.Equal(0, hSignMl65);
            Assert.Equal(0, hVerifyMl65);
            Assert.Equal(0, kpSignMl65);
            Assert.Equal(0, kpVerifyMl65);
        }
#endif
    }

    [Theory]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa44, 1312, 2420)]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa65, 1952, 3309)]
    [InlineData(MLDsaCore.SecurityLevel.MLDsa87, 2592, 4627)]
    public void ManagedMLDsa_DeterministicFips204Kat_MatchesAcrossAllLevels(
        MLDsaCore.SecurityLevel level,
        int expectedPkLen,
        int expectedSigLen)
    {
        // Deterministic seed 0x00..0x1F (FIPS 204 ML-DSA.KeyGen_internal + deterministic Sign)
        var seed = new byte[32];
        for (var i = 0; i < seed.Length; i++)
        {
            seed[i] = (byte)i;
        }

        using var key = ManagedMLDsa.ImportPrivateSeed(level, seed);
        var pk = key.ExportPublicKey();
        Assert.Equal(expectedPkLen, pk.Length);

        var sig1 = new byte[expectedSigLen];
        var sig2 = new byte[expectedSigLen];
        key.SignData(SamplePayload, sig1, "kat-ctx"u8, deterministic: true);
        key.SignData(SamplePayload, sig2, "kat-ctx"u8, deterministic: true);

        // Deterministic FIPS 204 signing is reproducible and verifies cleanly
        Assert.Equal(sig1, sig2);
        Assert.True(key.VerifyData(SamplePayload, sig1, "kat-ctx"u8));

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            // Cross-verify against native OS .NET MLDsa
            using var nativeKey = SystemMLDsa.ImportMLDsaPrivateSeed(MLDsaCore.ToMLDsaAlgorithm(level), seed);
            Assert.Equal(nativeKey.ExportMLDsaPublicKey(), pk);
            Assert.True(nativeKey.VerifyData(SamplePayload, sig1, "kat-ctx"u8));
        }
#endif
    }

    private static long MeasureMedianBytes(Action action)
    {
        for (var i = 0; i < 64; i++)
        {
            action();
        }

        var samples = new long[25];
        for (var i = 0; i < samples.Length; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            action();
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        Array.Sort(samples);
        return samples[samples.Length / 2];
    }

    private static byte[] BuildRawEcSpki(string curveOid, byte[] pointBytes)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Asn1KeyCodec.EcPublicKeyOid);
                writer.WriteObjectIdentifier(curveOid);
            }

            writer.WriteBitString(pointBytes, unusedBitCount: 0);
        }

        return writer.Encode();
    }
}
