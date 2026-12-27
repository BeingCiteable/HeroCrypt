using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Rsa;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Contract tests for JOSE / ASN.1 DER key handling, strict exception separation (P0.2, P0.3, P1.1, P1.2, P1.3),
/// RSA minimum key size, ECDSA curve OID &amp; IEEE P1363 enforcement, and CryptoKeyGenerator.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class JoseAsn1ContractTests
{
    private static readonly byte[] SampleData = Encoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0");

    [Fact]
    public void Hmac_ComputeAndVerify_AllVariants_RoundTripAndRejectTampering()
    {
        var key256 = CryptoKeyGenerator.GenerateHmacKey(256);
        var key384 = CryptoKeyGenerator.GenerateHmacKey(384);
        var key512 = CryptoKeyGenerator.GenerateHmacKey(512);

        Assert.Equal(32, key256.Length);
        Assert.Equal(48, key384.Length);
        Assert.Equal(64, key512.Length);

        var mac256 = CryptoSignatures.ComputeHmacSha256(key256, SampleData);
        var mac384 = CryptoSignatures.ComputeHmacSha384(key384, SampleData);
        var mac512 = CryptoSignatures.ComputeHmacSha512(key512, SampleData);

        Assert.Equal(32, mac256.Length);
        Assert.Equal(48, mac384.Length);
        Assert.Equal(64, mac512.Length);

        Assert.True(CryptoSignatures.VerifyHmacSha256(key256, SampleData, mac256));
        Assert.True(CryptoSignatures.VerifyHmacSha384(key384, SampleData, mac384));
        Assert.True(CryptoSignatures.VerifyHmacSha512(key512, SampleData, mac512));

        // Empty message is valid in stateless HMAC API
        var emptyMac = CryptoSignatures.ComputeHmacSha256(key256, []);
        Assert.True(CryptoSignatures.VerifyHmacSha256(key256, [], emptyMac));

        // Tampered MAC / wrong length returns false
        mac256[0] ^= 0xFF;
        Assert.False(CryptoSignatures.VerifyHmacSha256(key256, SampleData, mac256));
        Assert.False(CryptoSignatures.VerifyHmacSha256(key256, SampleData, []));
        Assert.False(CryptoSignatures.VerifyHmacSha256(key256, SampleData, new byte[16]));

        // Invalid (empty) key MUST throw
        Assert.Throws<ArgumentException>(() => CryptoSignatures.ComputeHmacSha256([], SampleData));
        Assert.Throws<ArgumentException>(() => CryptoSignatures.VerifyHmacSha256([], SampleData, new byte[32]));
        Assert.Throws<ArgumentException>(() => CryptoSignatures.VerifyHmacSha384([], SampleData, new byte[48]));
        Assert.Throws<ArgumentException>(() => CryptoSignatures.VerifyHmacSha512([], SampleData, new byte[64]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(128)]
    [InlineData(248)]
    [InlineData(255)]
    public void GenerateHmacKey_Below256Bits_Throws(int bits)
    {
        Assert.ThrowsAny<ArgumentException>(() => CryptoKeyGenerator.GenerateHmacKey(bits));
    }

    [Theory]
    [InlineData(257)]
    [InlineData(260)]
    [InlineData(385)]
    public void GenerateHmacKey_NotMultipleOf8_Throws(int bits)
    {
        Assert.Throws<ArgumentException>(() => CryptoKeyGenerator.GenerateHmacKey(bits));
    }

    [Fact]
    public void Rsa_AllSixJoseAlgorithms_RoundTrip()
    {
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);

        var cases = new[]
        {
            (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, SignatureAlgorithm.RsaSha256),
            (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1, SignatureAlgorithm.RsaSha384),
            (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1, SignatureAlgorithm.RsaSha512),
            (HashAlgorithmName.SHA256, RSASignaturePadding.Pss, SignatureAlgorithm.RsaPssSha256),
            (HashAlgorithmName.SHA384, RSASignaturePadding.Pss, SignatureAlgorithm.RsaPssSha384),
            (HashAlgorithmName.SHA512, RSASignaturePadding.Pss, SignatureAlgorithm.RsaPssSha512)
        };

        foreach (var (hash, padding, builderAlg) in cases)
        {
            var sig = CryptoSignatures.SignRsa(pkcs8, SampleData, hash, padding);
            Assert.Equal(256, sig.Length);
            Assert.True(CryptoSignatures.VerifyRsa(spki, SampleData, sig, hash, padding));

            // Cross-check with fluent builder
            using var verifier = HeroCryptBuilder.Verify()
                .WithAlgorithm(builderAlg)
                .WithPublicKey(spki)
                .WithSignature(sig);
            Assert.True(verifier.Verify(SampleData));

            // Tampered signature returns false
            var tampered = (byte[])sig.Clone();
            tampered[0] ^= 0x01;
            Assert.False(CryptoSignatures.VerifyRsa(spki, SampleData, tampered, hash, padding));
            Assert.False(CryptoSignatures.VerifyRsa(spki, SampleData, new byte[10], hash, padding));
        }

        // Empty message works in stateless RSA API
        var emptySig = CryptoSignatures.SignRsa(pkcs8, [], HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.True(CryptoSignatures.VerifyRsa(spki, [], emptySig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    [Fact]
    public void Rsa_Below2048Bits_RejectedOnGenerateSignAndVerify()
    {
        // Generate rejected
        Assert.Throws<ArgumentException>(() => CryptoKeyGenerator.GenerateRsaKeyPair(1024));
        Assert.Throws<ArgumentException>(() => new RsaCore().GenerateKeyPair(1024));

        // Construct a real 1024-bit RSA key via BCL
        using var rsa1024 = RSA.Create(1024);
        var pkcs8_1024 = rsa1024.ExportPkcs8PrivateKey();
        var spki_1024 = rsa1024.ExportSubjectPublicKeyInfo();
        var validSig1024 = rsa1024.SignData(SampleData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // CryptoSignatures rejects on sign & verify with WeakKeySize
        var signEx = Assert.Throws<KeyFormatException>(() =>
            CryptoSignatures.SignRsa(pkcs8_1024, SampleData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, signEx.FailureReason);
        var verifyEx = Assert.Throws<KeyFormatException>(() =>
            CryptoSignatures.VerifyRsa(spki_1024, SampleData, validSig1024, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, verifyEx.FailureReason);

        // Builders reject on sign & verify with WeakKeySize
        var builderSignEx = Assert.Throws<KeyFormatException>(() =>
            HeroCryptBuilder.Sign().WithRsaSha256().WithPrivateKey(pkcs8_1024).Sign(SampleData));
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, builderSignEx.FailureReason);
        var builderVerifyEx = Assert.Throws<KeyFormatException>(() =>
            HeroCryptBuilder.Verify().WithRsaSha256().WithPublicKey(spki_1024).WithSignature(validSig1024).Verify(SampleData));
        Assert.Equal(KeyValidationFailureReason.WeakKeySize, builderVerifyEx.FailureReason);

        // Asn1KeyCodec rejects 1024-bit RSA on encode/decode with WeakKeySize
        var params1024 = rsa1024.ExportParameters(includePrivateParameters: true);
        try
        {
            Assert.Equal(KeyValidationFailureReason.WeakKeySize,
                Assert.Throws<KeyFormatException>(() => Asn1KeyCodec.DecodeRsaPkcs8PrivateKey(pkcs8_1024)).FailureReason);
            Assert.Equal(KeyValidationFailureReason.WeakKeySize,
                Assert.Throws<KeyFormatException>(() => Asn1KeyCodec.DecodeRsaSubjectPublicKeyInfo(spki_1024)).FailureReason);
            Assert.Equal(KeyValidationFailureReason.WeakKeySize,
                Assert.Throws<KeyFormatException>(() => Asn1KeyCodec.EncodeRsaPkcs8PrivateKey(params1024)).FailureReason);
            Assert.Equal(KeyValidationFailureReason.WeakKeySize,
                Assert.Throws<KeyFormatException>(() => Asn1KeyCodec.EncodeRsaSubjectPublicKeyInfo(params1024)).FailureReason);
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref params1024);
        }
    }

    [Fact]
    public void Rsa_TrailingDerBytes_RejectedOnSignAndVerify()
    {
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        var sig = CryptoSignatures.SignRsa(pkcs8, SampleData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var pkcs8WithTrailing = AppendByte(pkcs8, 0x00);
        var spkiWithTrailing = AppendByte(spki, 0x00);

        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.SignRsa(pkcs8WithTrailing, SampleData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.VerifyRsa(spkiWithTrailing, SampleData, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).FailureReason);

        // Builders also reject trailing bytes
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Sign().WithRsaSha256().WithPrivateKey(pkcs8WithTrailing).Sign(SampleData)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Verify().WithRsaSha256().WithPublicKey(spkiWithTrailing).WithSignature(sig).Verify(SampleData)).FailureReason);

        // Even with wrong signature length, invalid public key MUST throw (P1.2)
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.VerifyRsa(spkiWithTrailing, SampleData, new byte[5], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).FailureReason);
    }

    [Theory]
    [InlineData(256, 64, SignatureAlgorithm.EcdsaP256Sha256)]
    [InlineData(384, 96, SignatureAlgorithm.EcdsaP384Sha384)]
    [InlineData(521, 132, SignatureAlgorithm.EcdsaP521Sha512)]
    public void Ecdsa_Pkcs8AndSec1_BothAccepted_AndProduceP1363Signatures(
        int curveSizeBits,
        int expectedSignatureLength,
        SignatureAlgorithm builderAlgorithm)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var sec1 = ecdsa.ExportECPrivateKey();
        var spki = ecdsa.ExportSubjectPublicKeyInfo();

        // PKCS#8 sign -> SPKI verify (CryptoSignatures + Builder)
        var sigFromPkcs8 = CryptoSignatures.SignEcdsa(pkcs8, SampleData, curveSizeBits);
        Assert.Equal(expectedSignatureLength, sigFromPkcs8.Length);
        Assert.True(CryptoSignatures.VerifyEcdsa(spki, SampleData, sigFromPkcs8, curveSizeBits));

        var builderSigFromPkcs8 = HeroCryptBuilder.Sign()
            .WithAlgorithm(builderAlgorithm)
            .WithPrivateKey(pkcs8)
            .Sign(SampleData);
        Assert.Equal(expectedSignatureLength, builderSigFromPkcs8.Length);
        Assert.True(HeroCryptBuilder.Verify()
            .WithAlgorithm(builderAlgorithm)
            .WithPublicKey(spki)
            .WithSignature(builderSigFromPkcs8)
            .Verify(SampleData));

        // SEC1 sign -> SPKI verify (CryptoSignatures + Builder)
        var sigFromSec1 = CryptoSignatures.SignEcdsa(sec1, SampleData, curveSizeBits);
        Assert.Equal(expectedSignatureLength, sigFromSec1.Length);
        Assert.True(CryptoSignatures.VerifyEcdsa(spki, SampleData, sigFromSec1, curveSizeBits));

        var builderSigFromSec1 = HeroCryptBuilder.Sign()
            .WithAlgorithm(builderAlgorithm)
            .WithPrivateKey(sec1)
            .Sign(SampleData);
        Assert.Equal(expectedSignatureLength, builderSigFromSec1.Length);
        Assert.True(HeroCryptBuilder.Verify()
            .WithAlgorithm(builderAlgorithm)
            .WithPublicKey(spki)
            .WithSignature(builderSigFromSec1)
            .Verify(SampleData));

        // Verify PKCS#8 without optional [1] publicKey is also accepted
        var ecParams = ecdsa.ExportParameters(includePrivateParameters: true);
        try
        {
            var pkcs8NoPub = Asn1KeyCodec.EncodeEcdsaPkcs8PrivateKey(
                new ECParameters { Curve = ecParams.Curve, D = ecParams.D },
                curveSizeBits);
            var sigNoPub = CryptoSignatures.SignEcdsa(pkcs8NoPub, SampleData, curveSizeBits);
            Assert.Equal(expectedSignatureLength, sigNoPub.Length);
            Assert.True(CryptoSignatures.VerifyEcdsa(spki, SampleData, sigNoPub, curveSizeBits));
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref ecParams);
        }
    }

    [Theory]
    [InlineData(256, SignatureAlgorithm.EcdsaP256Sha256)]
    [InlineData(384, SignatureAlgorithm.EcdsaP384Sha384)]
    [InlineData(521, SignatureAlgorithm.EcdsaP521Sha512)]
    public void Ecdsa_DerAsn1SignatureRejected_WhileP1363Accepted(int curveSizeBits, SignatureAlgorithm builderAlgorithm)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var hash = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);

        var p1363Sig = ecdsa.SignData(SampleData, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var derSig = ecdsa.SignData(SampleData, hash, DSASignatureFormat.Rfc3279DerSequence);

        // P1363 MUST be accepted
        Assert.True(CryptoSignatures.VerifyEcdsa(spki, SampleData, p1363Sig, curveSizeBits));
        Assert.True(HeroCryptBuilder.Verify()
            .WithAlgorithm(builderAlgorithm)
            .WithPublicKey(spki)
            .WithSignature(p1363Sig)
            .Verify(SampleData));

        // DER ASN.1 signature MUST be rejected (return false, not throw)
        Assert.False(CryptoSignatures.VerifyEcdsa(spki, SampleData, derSig, curveSizeBits));
        Assert.False(HeroCryptBuilder.Verify()
            .WithAlgorithm(builderAlgorithm)
            .WithPublicKey(spki)
            .WithSignature(derSig)
            .Verify(SampleData));
    }

    [Theory]
    [InlineData(384, 256, SignatureAlgorithm.EcdsaP256Sha256)]
    [InlineData(256, 384, SignatureAlgorithm.EcdsaP384Sha384)]
    [InlineData(521, 256, SignatureAlgorithm.EcdsaP256Sha256)]
    [InlineData(256, 521, SignatureAlgorithm.EcdsaP521Sha512)]
    public void Ecdsa_CrossCurveKeyMismatch_ThrowsCryptographicException(
        int actualCurveBits,
        int expectedCurveBits,
        SignatureAlgorithm expectedAlgorithm)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(actualCurveBits));
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var sec1 = ecdsa.ExportECPrivateKey();
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var fakeSig = new byte[Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveBits)];

        // CryptoSignatures rejects cross-curve on PKCS#8 sign, SEC1 sign, and SPKI verify
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.SignEcdsa(pkcs8, SampleData, expectedCurveBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.SignEcdsa(sec1, SampleData, expectedCurveBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.VerifyEcdsa(spki, SampleData, fakeSig, expectedCurveBits)).FailureReason);

        // Builders also reject cross-curve
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Sign().WithAlgorithm(expectedAlgorithm).WithPrivateKey(pkcs8).Sign(SampleData)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Sign().WithAlgorithm(expectedAlgorithm).WithPrivateKey(sec1).Sign(SampleData)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.CurveMismatch,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Verify().WithAlgorithm(expectedAlgorithm).WithPublicKey(spki).WithSignature(fakeSig).Verify(SampleData)).FailureReason);
    }

    [Theory]
    [InlineData(256)]
    [InlineData(384)]
    [InlineData(521)]
    public void Ecdsa_TrailingDerBytes_RejectedOnPkcs8Sec1AndSpki(int curveSizeBits)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var sec1 = ecdsa.ExportECPrivateKey();
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var sig = CryptoSignatures.SignEcdsa(pkcs8, SampleData, curveSizeBits);

        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.SignEcdsa(AppendByte(pkcs8, 0x00), SampleData, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.SignEcdsa(AppendByte(sec1, 0x00), SampleData, curveSizeBits)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() => CryptoSignatures.VerifyEcdsa(AppendByte(spki, 0x00), SampleData, sig, curveSizeBits)).FailureReason);
    }

    [Fact]
    public void Ecdsa_ExplicitCurveParametersAndMissingSec1Oid_Rejected()
    {
        // Construct SPKI with explicit SEQUENCE instead of named curve OID
        var explicitSpkiWriter = new AsnWriter(AsnEncodingRules.DER);
        using (explicitSpkiWriter.PushSequence())
        {
            using (explicitSpkiWriter.PushSequence())
            {
                explicitSpkiWriter.WriteObjectIdentifier(Asn1KeyCodec.EcPublicKeyOid);
                using (explicitSpkiWriter.PushSequence())
                {
                    explicitSpkiWriter.WriteInteger(1);
                }
            }

            var fakePoint = new byte[65];
            fakePoint[0] = 0x04;
            explicitSpkiWriter.WriteBitString(fakePoint, unusedBitCount: 0);
        }

        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.VerifyEcdsa(explicitSpkiWriter.Encode(), SampleData, new byte[64], 256)).FailureReason);

        // Construct standalone SEC1 without [0] parameters OID
        var sec1NoOidWriter = new AsnWriter(AsnEncodingRules.DER);
        using (sec1NoOidWriter.PushSequence())
        {
            sec1NoOidWriter.WriteInteger(1);
            var d = new byte[32];
            d[31] = 1;
            sec1NoOidWriter.WriteOctetString(d);
        }

        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.SignEcdsa(sec1NoOidWriter.Encode(), SampleData, 256)).FailureReason);
    }

    [Fact]
    public void StrictExceptionSeparation_InvalidKeyThrows_TamperedSignatureReturnsFalse()
    {
        var garbageKey = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };

        // RSA: malformed key throws; tampered sig returns false
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.VerifyRsa(garbageKey, SampleData, new byte[256], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Verify().WithRsaSha256().WithPublicKey(garbageKey).WithSignature(new byte[256]).Verify(SampleData)).FailureReason);

        // ECDSA: malformed key throws; tampered sig returns false
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoSignatures.VerifyEcdsa(garbageKey, SampleData, new byte[64], 256)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                HeroCryptBuilder.Verify().WithEcdsaP256().WithPublicKey(garbageKey).WithSignature(new byte[64]).Verify(SampleData)).FailureReason);

        // Ed25519: wrong public key length throws (even when signature length is also wrong); wrong sig length with valid key returns false
        var (edSeed, edPub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        Assert.Equal(32, edSeed.Length);
        Assert.Equal(32, edPub.Length);

        var edSig = CryptoSignatures.SignEd25519(edSeed, SampleData);
        Assert.Equal(64, edSig.Length);
        Assert.True(CryptoSignatures.VerifyEd25519(edPub, SampleData, edSig));

        var tamperedEdSig = (byte[])edSig.Clone();
        tamperedEdSig[0] ^= 0xFF;
        Assert.False(CryptoSignatures.VerifyEd25519(edPub, SampleData, tamperedEdSig));
        Assert.False(CryptoSignatures.VerifyEd25519(edPub, SampleData, new byte[10]));
        Assert.False(CryptoSignatures.VerifyEd25519(edPub, SampleData, []));

        Assert.Throws<ArgumentException>(() => CryptoSignatures.VerifyEd25519(garbageKey, SampleData, edSig));
        Assert.Throws<ArgumentException>(() => CryptoSignatures.VerifyEd25519(garbageKey, SampleData, new byte[10]));
    }

    [Fact]
    public void Asn1KeyCodec_EncodeDecodeRoundTrip_MatchesBcl()
    {
        // RSA round-trip
        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(includePrivateParameters: true);
        try
        {
            var encodedPkcs8 = Asn1KeyCodec.EncodeRsaPkcs8PrivateKey(rsaParams);
            var encodedSpki = Asn1KeyCodec.EncodeRsaSubjectPublicKeyInfo(rsaParams);

            // BCL imports our encoded DER cleanly with exact bytesRead
            using var bclRsa = RSA.Create();
            bclRsa.ImportPkcs8PrivateKey(encodedPkcs8, out var privRead);
            Assert.Equal(encodedPkcs8.Length, privRead);
            bclRsa.ImportSubjectPublicKeyInfo(encodedSpki, out var pubRead);
            Assert.Equal(encodedSpki.Length, pubRead);

            // Our codec decodes BCL-exported DER cleanly
            var decodedPriv = Asn1KeyCodec.DecodeRsaPkcs8PrivateKey(rsa.ExportPkcs8PrivateKey());
            var decodedPub = Asn1KeyCodec.DecodeRsaSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo());
            try
            {
                Assert.Equal(rsaParams.Modulus, decodedPriv.Modulus);
                Assert.Equal(rsaParams.Modulus, decodedPub.Modulus);
                Assert.Equal(rsaParams.Exponent, decodedPub.Exponent);
            }
            finally
            {
                var dRef = decodedPriv.D!;
                Asn1KeyCodec.ClearRsaParameters(ref decodedPriv);
                Assert.True(dRef.All(b => b == 0));
            }
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref rsaParams);
        }

        // ECDSA round-trip across P-256, P-384, P-521
        foreach (var curveBits in new[] { 256, 384, 521 })
        {
            using var ec = ECDsa.Create(EccCurveSelector.GetECCurve(curveBits));
            var ecParams = ec.ExportParameters(includePrivateParameters: true);
            try
            {
                var pkcs8 = Asn1KeyCodec.EncodeEcdsaPkcs8PrivateKey(ecParams, curveBits);
                var sec1 = Asn1KeyCodec.EncodeEcdsaSec1PrivateKey(ecParams, curveBits);
                var spki = Asn1KeyCodec.EncodeEcdsaSubjectPublicKeyInfo(ecParams, curveBits);

                using var bclEc = ECDsa.Create();
                bclEc.ImportPkcs8PrivateKey(pkcs8, out var r1);
                Assert.Equal(pkcs8.Length, r1);
                bclEc.ImportECPrivateKey(sec1, out var r2);
                Assert.Equal(sec1.Length, r2);
                bclEc.ImportSubjectPublicKeyInfo(spki, out var r3);
                Assert.Equal(spki.Length, r3);

                var decodedPkcs8 = Asn1KeyCodec.DecodeEcdsaPrivateKey(ec.ExportPkcs8PrivateKey(), curveBits);
                var decodedSec1 = Asn1KeyCodec.DecodeEcdsaPrivateKey(ec.ExportECPrivateKey(), curveBits);
                var decodedSpki = Asn1KeyCodec.DecodeEcdsaSubjectPublicKeyInfo(ec.ExportSubjectPublicKeyInfo(), curveBits);
                try
                {
                    Assert.Equal(ecParams.D, decodedPkcs8.D);
                    Assert.Equal(ecParams.D, decodedSec1.D);
                    Assert.Equal(ecParams.Q.X, decodedSpki.Q.X);
                    Assert.Equal(ecParams.Q.Y, decodedSpki.Q.Y);
                }
                finally
                {
                    var dRef = decodedPkcs8.D!;
                    Asn1KeyCodec.ClearEcParameters(ref decodedPkcs8);
                    Asn1KeyCodec.ClearEcParameters(ref decodedSec1);
                    Assert.True(dRef.All(b => b == 0));
                }
            }
            finally
            {
                Asn1KeyCodec.ClearEcParameters(ref ecParams);
            }
        }
    }

    private static byte[] AppendByte(byte[] data, byte trailingByte)
    {
        var result = new byte[data.Length + 1];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);
        result[data.Length] = trailingByte;
        return result;
    }
}
