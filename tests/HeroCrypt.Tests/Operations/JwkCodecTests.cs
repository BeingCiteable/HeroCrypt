using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Operations;

#pragma warning disable JSON002 // Test file contains intentional valid and malformed JSON string literals

/// <summary>
/// Comprehensive interoperability and security tests for <see cref="JwkCodec"/> covering
/// EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), AKP (ML-DSA-44/65/87),
/// RFC 7638 SHA-256 JWK Thumbprints, strict RFC 8259 JSON parsing, and strict Base64Url decoding.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class JwkCodecTests
{
    private static readonly byte[] SampleMessage =
        Encoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJoZXJvLXNkLWp3dCJ9");

    [Theory]
    [InlineData(256, "P-256", "ES256", 43)]
    [InlineData(384, "P-384", "ES384", 64)]
    [InlineData(521, "P-521", "ES512", 88)]
    public void Ec_RoundTrip_Jwk_Spki_Pkcs8_SignVerify_AndThumbprint(
        int curveBits,
        string expectedCrv,
        string expectedAlg,
        int expectedBase64UrlCoordLen)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveBits));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();

        var pubJwk = JwkCodec.ExportPublicKeyJwk(spki, kid: $"ec-{curveBits}", alg: expectedAlg, use: "sig");
        var privJwk = JwkCodec.ExportPrivateKeyJwk(pkcs8, kid: $"ec-{curveBits}", alg: expectedAlg, use: "sig");

        Assert.Contains("\"kty\":\"EC\"", pubJwk, StringComparison.Ordinal);
        Assert.Contains($"\"crv\":\"{expectedCrv}\"", pubJwk, StringComparison.Ordinal);
        Assert.Contains($"\"alg\":\"{expectedAlg}\"", pubJwk, StringComparison.Ordinal);
        Assert.Contains("\"use\":\"sig\"", pubJwk, StringComparison.Ordinal);
        Assert.DoesNotContain("\"d\":", pubJwk, StringComparison.Ordinal);

        Assert.Contains("\"d\":", privJwk, StringComparison.Ordinal);

        // Verify exact Base64Url coordinate lengths (leading zero bytes preserved for fixed-width EC coords)
        using (var parsed = JwkJsonCodec.ParseJwk(privJwk))
        {
            Assert.Equal("EC", parsed.Kty);
            Assert.Equal(expectedCrv, parsed.Crv);
            Assert.Equal(expectedBase64UrlCoordLen, parsed.X!.Length);
            Assert.Equal(expectedBase64UrlCoordLen, parsed.Y!.Length);
            Assert.Equal(expectedBase64UrlCoordLen, parsed.D!.Length);
        }

        // Round-trip SPKI & PKCS#8 (string and UTF-8 overloads)
        var importedSpki = JwkCodec.ImportPublicKeySpki(pubJwk);
        var importedSpkiUtf8 = JwkCodec.ImportPublicKeySpki(Encoding.UTF8.GetBytes(privJwk));
        var importedPkcs8 = JwkCodec.ImportPrivateKeyPkcs8(privJwk);
        var importedPkcs8Utf8 = JwkCodec.ImportPrivateKeyPkcs8(Encoding.UTF8.GetBytes(privJwk));

        Assert.Equal(spki, importedSpki);
        Assert.Equal(spki, importedSpkiUtf8);
        Assert.Equal(importedPkcs8, importedPkcs8Utf8);

        // Sign with imported PKCS#8 -> Verify with original & imported SPKI
        var signature = CryptoSignatures.SignEcdsa(importedPkcs8, SampleMessage, curveBits);
        Assert.True(CryptoSignatures.VerifyEcdsa(spki, SampleMessage, signature, curveBits));
        Assert.True(CryptoSignatures.VerifyEcdsa(importedSpki, SampleMessage, signature, curveBits));

        // Sign with original PKCS#8 -> Verify with imported SPKI
        var originalSig = CryptoSignatures.SignEcdsa(pkcs8, SampleMessage, curveBits);
        Assert.True(CryptoSignatures.VerifyEcdsa(importedSpki, SampleMessage, originalSig, curveBits));

        // RFC 7638 thumbprint identical across public & private JWK and UTF-8 overload
        var pubThumb = JwkCodec.ComputeJwkThumbprint(pubJwk);
        var privThumb = JwkCodec.ComputeJwkThumbprint(privJwk);
        var utf8Thumb = JwkCodec.ComputeJwkThumbprint(Encoding.UTF8.GetBytes(pubJwk));
        Assert.Equal(43, pubThumb.Length);
        Assert.Equal(pubThumb, privThumb);
        Assert.Equal(pubThumb, utf8Thumb);
        Assert.Equal(32, JwkCodec.ComputeJwkThumbprintBytes(pubJwk).Length);
    }

    [Fact]
    public void Ec_ExportPrivateKeyJwk_Pkcs8WithoutOptionalPublicKey_DerivesCoordinates()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var fullParams = ecdsa.ExportParameters(includePrivateParameters: true);
        try
        {
            var spki = ecdsa.ExportSubjectPublicKeyInfo();
            var pkcs8NoPub = Asn1KeyCodec.EncodeEcdsaPkcs8PrivateKey(
                new ECParameters { Curve = fullParams.Curve, D = fullParams.D },
                256);

            var privJwk = JwkCodec.ExportPrivateKeyJwk(pkcs8NoPub);
            var importedSpki = JwkCodec.ImportPublicKeySpki(privJwk);
            Assert.Equal(spki, importedSpki);
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref fullParams);
        }
    }

    [Fact]
    public void Ed25519_RoundTrip_Raw_Spki_Pkcs8_SignVerify_AndRfc8037Vector()
    {
        // Official RFC 8037 Appendix A.1 / A.2 / A.3 test vector
        const string rfc8037PrivateJwk =
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\"," +
            "\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"," +
            "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
        const string expectedRfc8037Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

        Assert.Equal(expectedRfc8037Thumbprint, JwkCodec.ComputeJwkThumbprint(rfc8037PrivateJwk));

        var rawPub = JwkCodec.ImportEd25519PublicKey(rfc8037PrivateJwk);
        var rawSeed = JwkCodec.ImportEd25519PrivateKeySeed(rfc8037PrivateJwk);
        var spki = JwkCodec.ImportPublicKeySpki(rfc8037PrivateJwk);
        var pkcs8 = JwkCodec.ImportPrivateKeyPkcs8(rfc8037PrivateJwk);

        try
        {
            Assert.Equal(32, rawPub.Length);
            Assert.Equal(32, rawSeed.Length);
            Assert.Equal(44, spki.Length);
            Assert.Equal(48, pkcs8.Length);

            // Export from SPKI, PKCS#8, raw pub, raw seed, and 64B expanded key
            var jwkFromSpki = JwkCodec.ExportPublicKeyJwk(spki, alg: "EdDSA", use: "sig");
            var jwkFromRawPub = JwkCodec.ExportEd25519PublicKeyJwk(rawPub);
            var jwkFromPkcs8 = JwkCodec.ExportPrivateKeyJwk(pkcs8);
            var jwkFromSeed = JwkCodec.ExportEd25519PrivateKeyJwk(rawSeed);
            var expanded = Ed25519Core.ExportExpandedPrivateKey(rawSeed);
            try
            {
                var jwkFromExpanded = JwkCodec.ExportEd25519PrivateKeyJwk(expanded);
                Assert.Equal(jwkFromPkcs8, jwkFromSeed);
                Assert.Equal(jwkFromPkcs8, jwkFromExpanded);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(expanded);
            }

            Assert.Equal(expectedRfc8037Thumbprint, JwkCodec.ComputeJwkThumbprint(jwkFromSpki));
            Assert.Equal(expectedRfc8037Thumbprint, JwkCodec.ComputeJwkThumbprint(jwkFromRawPub));
            Assert.Equal(expectedRfc8037Thumbprint, JwkCodec.ComputeJwkThumbprint(jwkFromPkcs8));

            // Sign & verify round-trip across raw & DER representations
            var sig = CryptoSignatures.SignEd25519(pkcs8, SampleMessage);
            Assert.True(CryptoSignatures.VerifyEd25519(spki, SampleMessage, sig));
            Assert.True(CryptoSignatures.VerifyEd25519(rawPub, SampleMessage, sig));

            var sigFromSeed = CryptoSignatures.SignEd25519(rawSeed, SampleMessage);
            Assert.Equal(sig, sigFromSeed);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawSeed);
            SecureMemoryOperations.SecureClear(pkcs8);
        }
    }

    [Fact]
    public void Rsa2048_RoundTrip_Jwk_Spki_Pkcs8_SignVerify_AndRfc7638Vector()
    {
        // Official RFC 7638 §3.1 RSA JWK Thumbprint test vector
        const string rfc7638RsaJwk =
            "{\"kty\":\"RSA\"," +
            "\"n\":\"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\"," +
            "\"e\":\"AQAB\"," +
            "\"alg\":\"RS256\"," +
            "\"kid\":\"2011-04-29\"}";
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", JwkCodec.ComputeJwkThumbprint(rfc7638RsaJwk));

        var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        try
        {
            var pubJwk = JwkCodec.ExportPublicKeyJwk(spki, kid: "rsa-1", alg: "RS256", use: "sig");
            var privJwk = JwkCodec.ExportPrivateKeyJwk(pkcs8, kid: "rsa-1", alg: "RS256", use: "sig");

            Assert.Contains("\"kty\":\"RSA\"", pubJwk, StringComparison.Ordinal);
            Assert.DoesNotContain("\"d\":", pubJwk, StringComparison.Ordinal);
            Assert.Contains("\"qi\":", privJwk, StringComparison.Ordinal);

            var importedSpki = JwkCodec.ImportPublicKeySpki(pubJwk);
            var importedPkcs8 = JwkCodec.ImportPrivateKeyPkcs8(privJwk);
            try
            {
                Assert.Equal(spki, importedSpki);

                // Sign & verify with both PKCS#1 v1.5 and PSS
                var sigPkcs1 = CryptoSignatures.SignRsa(importedPkcs8, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Assert.True(CryptoSignatures.VerifyRsa(spki, SampleMessage, sigPkcs1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                Assert.True(CryptoSignatures.VerifyRsa(importedSpki, SampleMessage, sigPkcs1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                var sigPss = CryptoSignatures.SignRsa(importedPkcs8, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                Assert.True(CryptoSignatures.VerifyRsa(importedSpki, SampleMessage, sigPss, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

                // Thumbprint identical for public and private JWK
                Assert.Equal(JwkCodec.ComputeJwkThumbprint(pubJwk), JwkCodec.ComputeJwkThumbprint(privJwk));
            }
            finally
            {
                SecureMemoryOperations.SecureClear(importedPkcs8);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(pkcs8);
        }
    }

    [Theory]
    [InlineData(MLDsaSecurityLevel.MLDsa44, "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312)]
    [InlineData(MLDsaSecurityLevel.MLDsa65, "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952)]
    [InlineData(MLDsaSecurityLevel.MLDsa87, "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592)]
    public void Akp_MlDsa_CrossTfm_Raw_Spki_Pkcs8_AndThumbprint_RoundTrip(
        MLDsaSecurityLevel level,
        string expectedAlg,
        string expectedOid,
        int expectedPubSize)
    {
        var rawPub = new byte[expectedPubSize];
        var rawSeed = new byte[32];
        RandomNumberGenerator.Fill(rawPub);
        RandomNumberGenerator.Fill(rawSeed);

        var pubJwk = JwkCodec.ExportMlDsaPublicKeyJwk(rawPub, level, kid: $"pqc-{(int)level}", use: "sig");
        var privJwk = JwkCodec.ExportMlDsaPrivateKeyJwk(rawPub, rawSeed, level, kid: $"pqc-{(int)level}", use: "sig");

        Assert.Contains("\"kty\":\"AKP\"", pubJwk, StringComparison.Ordinal);
        Assert.Contains($"\"alg\":\"{expectedAlg}\"", pubJwk, StringComparison.Ordinal);
        Assert.DoesNotContain("\"priv\":", pubJwk, StringComparison.Ordinal);
        Assert.Contains("\"priv\":", privJwk, StringComparison.Ordinal);

        // Raw import round-trip
        var importedPub = JwkCodec.ImportMlDsaPublicKey(pubJwk, out var pubLevel);
        var importedSeed = JwkCodec.ImportMlDsaPrivateSeed(privJwk, out var privLevel);
        Assert.Equal(level, pubLevel);
        Assert.Equal(level, privLevel);
        Assert.Equal(rawPub, importedPub);
        Assert.Equal(rawSeed, importedSeed);
        Assert.Equal(rawPub, JwkCodec.ImportMlDsaPublicKey(pubJwk, level));
        Assert.Equal(rawSeed, JwkCodec.ImportMlDsaPrivateSeed(privJwk, level));

        // SPKI & PKCS#8 DER round-trip + OID verification
        var spki = JwkCodec.ImportPublicKeySpki(pubJwk);
        var pkcs8 = JwkCodec.ImportPrivateKeyPkcs8(privJwk);

        var spkiReader = new AsnReader(spki, AsnEncodingRules.DER);
        var spkiSeq = spkiReader.ReadSequence();
        var spkiAlg = spkiSeq.ReadSequence();
        Assert.Equal(expectedOid, spkiAlg.ReadObjectIdentifier());
        Assert.False(spkiAlg.HasData);

        var pkcs8Reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
        var pkcs8Seq = pkcs8Reader.ReadSequence();
        Assert.True(pkcs8Seq.TryReadInt32(out var pkcs8Ver) && pkcs8Ver == 0);
        var pkcs8Alg = pkcs8Seq.ReadSequence();
        Assert.Equal(expectedOid, pkcs8Alg.ReadObjectIdentifier());
        Assert.False(pkcs8Alg.HasData);

        // Re-export SPKI via generic ExportPublicKeyJwk and pair via ExportMlDsaPrivateKeyJwk
        var reexportedPubJwk = JwkCodec.ExportPublicKeyJwk(spki, kid: $"pqc-{(int)level}", use: "sig");
        var reexportedPrivJwk = JwkCodec.ExportMlDsaPrivateKeyJwk(spki, pkcs8, level, kid: $"pqc-{(int)level}", use: "sig");
        Assert.Equal(pubJwk, reexportedPubJwk);
        Assert.Equal(privJwk, reexportedPrivJwk);

        // Verify OneAsymmetricKey v1 (with [1] publicKey) works via ExportPrivateKeyJwk on ALL TFMs
        var oneAsymmetricKeyV1 = BuildMlDsaOneAsymmetricKeyV1(expectedOid, rawSeed, rawPub);
        var v1Jwk = JwkCodec.ExportPrivateKeyJwk(oneAsymmetricKeyV1);
        Assert.Equal(rawPub, JwkCodec.ImportMlDsaPublicKey(v1Jwk, level));
        Assert.Equal(rawSeed, JwkCodec.ImportMlDsaPrivateSeed(v1Jwk, level));

        // Verify RFC 9864 §3.3 JWK Thumbprint: SHA-256({"alg":"...","kty":"AKP","pub":"..."})
        var expectedCanonical = $"{{\"alg\":\"{expectedAlg}\",\"kty\":\"AKP\",\"pub\":\"{JwkJsonCodec.EncodeBase64Url(rawPub)}\"}}";
        var expectedThumbprint = JwkJsonCodec.EncodeBase64Url(SHA256.HashData(Encoding.ASCII.GetBytes(expectedCanonical)));
        Assert.Equal(expectedThumbprint, JwkCodec.ComputeJwkThumbprint(pubJwk));
        Assert.Equal(expectedThumbprint, JwkCodec.ComputeJwkThumbprint(privJwk));
    }

#if NET10_0_OR_GREATER
    [Theory]
    [InlineData(MLDsaSecurityLevel.MLDsa44)]
    [InlineData(MLDsaSecurityLevel.MLDsa65)]
    [InlineData(MLDsaSecurityLevel.MLDsa87)]
    public void Akp_MlDsa_Native_Jwk_Spki_Pkcs8_SignVerify_RoundTrip(MLDsaSecurityLevel level)
    {
        Assert.SkipUnless(MLDsaOperations.IsSupported(), "Native ML-DSA is unavailable on this platform.");

        using var keyPair = MLDsaOperations.GenerateKeyPair(level);

        var pubJwk = JwkCodec.ExportPublicKeyJwk(keyPair.SubjectPublicKeyInfo, kid: "native-pqc");
        var privJwk = JwkCodec.ExportPrivateKeyJwk(keyPair.Pkcs8PrivateKey, kid: "native-pqc");

        Assert.Equal(JwkCodec.ComputeJwkThumbprint(pubJwk), JwkCodec.ComputeJwkThumbprint(privJwk));

        var importedSpki = JwkCodec.ImportPublicKeySpki(pubJwk);
        var importedPkcs8 = JwkCodec.ImportPrivateKeyPkcs8(privJwk);
        var importedRawPub = JwkCodec.ImportMlDsaPublicKey(pubJwk, level);
        var importedSeed = JwkCodec.ImportMlDsaPrivateSeed(privJwk, level);

        try
        {
            Assert.Equal(keyPair.PublicKey, importedRawPub);
            Assert.Equal(keyPair.PrivateSeed, importedSeed);
            Assert.Equal(keyPair.SubjectPublicKeyInfo, importedSpki);

            // Sign with JWK-imported PKCS#8 and verify with original + imported SPKI + raw pub
            var sigFromPkcs8 = MLDsaOperations.Sign(importedPkcs8, SampleMessage, expectedLevel: level);
            Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, SampleMessage, sigFromPkcs8, expectedLevel: level));
            Assert.True(MLDsaOperations.Verify(importedSpki, SampleMessage, sigFromPkcs8, expectedLevel: level));
            Assert.True(MLDsaOperations.Verify(importedRawPub, SampleMessage, sigFromPkcs8, expectedLevel: level));

            // Sign with JWK-imported raw seed and verify with JWK-imported SPKI
            var sigFromSeed = MLDsaOperations.Sign(importedSeed, SampleMessage, expectedLevel: level);
            Assert.True(MLDsaOperations.Verify(importedSpki, SampleMessage, sigFromSeed, expectedLevel: level));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(importedPkcs8);
            SecureMemoryOperations.SecureClear(importedSeed);
        }
    }
#endif

    [Fact]
    public void DuplicateJsonKeys_LiteralAndEscapedAndNested_AreRejected()
    {
        const string validX = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

        var duplicatePayloads = new[]
        {
            // Literal duplicate kty
            $"{{\"kty\":\"OKP\",\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{validX}\"}}",
            // Escaped duplicate kty (\u006b == 'k')
            $"{{\"kty\":\"OKP\",\"\\u006bty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{validX}\"}}",
            // Escaped duplicate x (\u0078 == 'x')
            $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{validX}\",\"\\u0078\":\"{validX}\"}}",
            // Escaped duplicate metadata field kid (\u006bid == "kid")
            $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{validX}\",\"kid\":\"a\",\"\\u006bid\":\"b\"}}",
            // Duplicate key inside nested extension object
            $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{validX}\",\"ext_meta\":{{\"a\":1,\"\\u0061\":2}}}}"
        };

        foreach (var payload in duplicatePayloads)
        {
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(payload));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey(payload));
            Assert.Throws<CryptographicException>(() => JwkCodec.ComputeJwkThumbprint(payload));
        }
    }

    [Fact]
    public void StrictJsonSyntax_MalformedPayloads_AreRejected()
    {
        const string validEd25519 =
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";

        var malformedPayloads = new[]
        {
            validEd25519 + " trailing",
            validEd25519 + "{}",
            validEd25519 + " 123",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",}",
            "/* comment */" + validEd25519,
            validEd25519 + "// comment",
            "[]",
            "\"string\"",
            "123",
            "null",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"line1\nline2\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"\\uD800\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"\\uDC00\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"\\uDC00\\uD800\"}",
            "{\"kty\":123,\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":null}"
        };

        foreach (var payload in malformedPayloads)
        {
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(payload));
        }

        // UTF-8 BOM and invalid UTF-8 sequences rejected
        byte[] bomPrefixed = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(validEd25519)];
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(bomPrefixed));

        byte[] invalidUtf8 = [0x7B, 0x22, 0xFF, 0x22, 0x7D];
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(invalidUtf8));

        // Null & empty inputs throw ArgumentNullException / ArgumentException
        Assert.Throws<ArgumentNullException>(() => JwkCodec.ImportPublicKeySpki((string)null!));
        Assert.Throws<ArgumentException>(() => JwkCodec.ImportPublicKeySpki(string.Empty));
        Assert.Throws<ArgumentException>(() => JwkCodec.ImportPublicKeySpki(default(ReadOnlySpan<byte>)));
    }

    [Fact]
    public void StrictBase64Url_InvalidCharsPaddingWhitespaceAndNonCanonicalTrailingBits_AreRejected()
    {
        const string validX = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"; // 43 chars (rem == 3, last char 'o' = 40 = 0b101000)

        var badXValues = new[]
        {
            validX + "=",                                  // Padding '=' forbidden
            validX.Replace('_', '/'),                      // Standard Base64 '/'
            validX.Replace('_', '+'),                      // Standard Base64 '+'
            " " + validX,                                  // Leading whitespace
            validX + " ",                                  // Trailing whitespace
            validX + "\t",                                 // Trailing tab (escaped in JSON below)
            validX[..10] + "\n" + validX[10..],            // Embedded newline (escaped in JSON below)
            validX[..^1] + "p",                            // Non-canonical trailing bit ('p' = 41 = 0b101001, low 2 bits != 0!)
            validX[..^1] + "q",                            // Non-canonical trailing bit ('q' = 42 = 0b101010, low 2 bits != 0!)
            "A"                                            // Length % 4 == 1 invalid
        };

        foreach (var badX in badXValues)
        {
            var escapedX = badX.Replace("\n", "\\n", StringComparison.Ordinal).Replace("\t", "\\t", StringComparison.Ordinal);
            var jwk = $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{escapedX}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey(jwk));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(jwk));
        }

        // Also test rem == 2 non-canonical trailing bits directly via JwkJsonCodec (1 byte 0xFF -> "_w", "_x" has low 4 bits != 0)
        Assert.Equal([0xFF], JwkJsonCodec.DecodeBase64UrlStrict("_w", "test"));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.DecodeBase64UrlStrict("_x", "test"));
    }

    [Fact]
    public void Ec_NegativeSecurityTests_WrongLengthOffCurveMismatchedCrvAndMismatchedD_AreRejected()
    {
        using var ec256A = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ec256B = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pA = ec256A.ExportParameters(includePrivateParameters: true);
        var pB = ec256B.ExportParameters(includePrivateParameters: true);
        try
        {
            var xA = JwkJsonCodec.EncodeBase64Url(pA.Q.X!);
            var yA = JwkJsonCodec.EncodeBase64Url(pA.Q.Y!);
            var dA = JwkJsonCodec.EncodeBase64Url(pA.D!);
            var dB = JwkJsonCodec.EncodeBase64Url(pB.D!);

            // 1. Wrong coordinate lengths (31 bytes and 33 bytes for P-256)
            var shortX = JwkJsonCodec.EncodeBase64Url(pA.Q.X!.AsSpan(0, 31));
            var longX = JwkJsonCodec.EncodeBase64Url([0x00, .. pA.Q.X!]);
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{shortX}\",\"y\":\"{yA}\"}}"));
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{longX}\",\"y\":\"{yA}\"}}"));

            // 2. Mismatched crv (P-256 coordinates labeled as P-384, and unsupported curve)
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"{xA}\",\"y\":\"{yA}\"}}"));
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"{xA}\",\"y\":\"{yA}\"}}"));

            // 3. Mismatched alg vs crv
            var algCurveEx = Assert.Throws<KeyFormatException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES384\",\"x\":\"{xA}\",\"y\":\"{yA}\"}}"));
            Assert.IsAssignableFrom<CryptographicException>(algCurveEx);
            Assert.Equal(KeyValidationFailureReason.CurveMismatch, algCurveEx.FailureReason);
            Assert.Equal(256, algCurveEx.ActualKeySizeBits);
            Assert.Equal(384, algCurveEx.ExpectedKeySizeBits);

            // 4. Off-curve point (flip bit in y, and point (0, 0))
            var badYBytes = (byte[])pA.Q.Y!.Clone();
            badYBytes[^1] ^= 0x01;
            var badY = JwkJsonCodec.EncodeBase64Url(badYBytes);
            var offCurveEx = Assert.Throws<KeyFormatException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xA}\",\"y\":\"{badY}\"}}"));
            Assert.IsAssignableFrom<CryptographicException>(offCurveEx);
            Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, offCurveEx.FailureReason);

            var zeros32 = JwkJsonCodec.EncodeBase64Url(new byte[32]);
            var zeroPointEx = Assert.Throws<KeyFormatException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{zeros32}\",\"y\":\"{zeros32}\"}}"));
            Assert.IsAssignableFrom<CryptographicException>(zeroPointEx);
            Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, zeroPointEx.FailureReason);

            // 5. Mismatched private scalar d (key B's scalar with key A's point)
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xA}\",\"y\":\"{yA}\",\"d\":\"{dB}\"}}"));

            // 6. Scalar d == 0 rejected
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xA}\",\"y\":\"{yA}\",\"d\":\"{zeros32}\"}}"));

            // 7. Public-only EC JWK rejected by ImportPrivateKeyPkcs8
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xA}\",\"y\":\"{yA}\"}}"));

            // Sanity: matching dA works
            var pkcs8 = JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xA}\",\"y\":\"{yA}\",\"d\":\"{dA}\"}}");
            SecureMemoryOperations.SecureClear(pkcs8);
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref pA);
            Asn1KeyCodec.ClearEcParameters(ref pB);
        }
    }

    [Fact]
    public void Ed25519_NegativeSecurityTests_MismatchedDWrongLengthsAndUnsupportedCrv_AreRejected()
    {
        var ed = new Ed25519Core();
        var (seedA, pubA) = ed.GenerateKeyPair();
        var (seedB, _) = ed.GenerateKeyPair();
        try
        {
            var xA = JwkJsonCodec.EncodeBase64Url(pubA);
            var dB = JwkJsonCodec.EncodeBase64Url(seedB);

            // Mismatched d vs x rejected on ALL import methods
            var mismatched = $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{xA}\",\"d\":\"{dB}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(mismatched));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PrivateKeySeed(mismatched));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(mismatched));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey(mismatched));

            // Wrong lengths (31B, 33B)
            var x31 = JwkJsonCodec.EncodeBase64Url(pubA.AsSpan(0, 31));
            var x33 = JwkJsonCodec.EncodeBase64Url([.. pubA, 0x00]);
            var d31 = JwkJsonCodec.EncodeBase64Url(seedA.AsSpan(0, 31));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey($"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x31}\"}}"));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey($"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x33}\"}}"));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PrivateKeySeed($"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{xA}\",\"d\":\"{d31}\"}}"));

            // Unsupported OKP curve
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"OKP\",\"crv\":\"Ed448\",\"x\":\"{xA}\"}}"));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"{xA}\"}}"));

            // Non-canonical Ed25519 point (y >= p: all 0xFF)
            var nonCanonical = new byte[32];
            Array.Fill(nonCanonical, (byte)0xFF);
            var badX = JwkJsonCodec.EncodeBase64Url(nonCanonical);
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PublicKey($"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{badX}\"}}"));

            // Public-only OKP JWK rejected by private import
            var pubOnly = $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{xA}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(pubOnly));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportEd25519PrivateKeySeed(pubOnly));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seedA);
            SecureMemoryOperations.SecureClear(seedB);
        }
    }

    [Fact]
    public void Rsa_NegativeSecurityTests_1024BitPartialPrivateFieldsAndTamperedCrt_AreRejected()
    {
        // 1. 1024-bit RSA rejected on export, import, and thumbprint
        using (var rsa1024 = RSA.Create(1024))
        {
            var spki1024 = rsa1024.ExportSubjectPublicKeyInfo();
            var pkcs8_1024 = rsa1024.ExportPkcs8PrivateKey();
            var p1024 = rsa1024.ExportParameters(includePrivateParameters: true);
            try
            {
                var pubEx = Assert.Throws<KeyFormatException>(() => JwkCodec.ExportPublicKeyJwk(spki1024));
                Assert.Equal(KeyValidationFailureReason.WeakKeySize, pubEx.FailureReason);
                var privEx = Assert.Throws<KeyFormatException>(() => JwkCodec.ExportPrivateKeyJwk(pkcs8_1024));
                Assert.Equal(KeyValidationFailureReason.WeakKeySize, privEx.FailureReason);

                var jwk1024 =
                    $"{{\"kty\":\"RSA\",\"n\":\"{JwkJsonCodec.EncodeBase64Url(p1024.Modulus!)}\",\"e\":\"{JwkJsonCodec.EncodeBase64Url(p1024.Exponent!)}\"}}";
                var importEx = Assert.Throws<KeyFormatException>(() => JwkCodec.ImportPublicKeySpki(jwk1024));
                Assert.IsAssignableFrom<CryptographicException>(importEx);
                Assert.Equal(KeyValidationFailureReason.WeakKeySize, importEx.FailureReason);
                Assert.Equal(1024, importEx.ActualKeySizeBits);
                Assert.Equal(2048, importEx.ExpectedKeySizeBits);

                var thumbEx = Assert.Throws<KeyFormatException>(() => JwkCodec.ComputeJwkThumbprint(jwk1024));
                Assert.IsAssignableFrom<CryptographicException>(thumbEx);
                Assert.Equal(KeyValidationFailureReason.WeakKeySize, thumbEx.FailureReason);
                Assert.Equal(1024, thumbEx.ActualKeySizeBits);
                Assert.Equal(2048, thumbEx.ExpectedKeySizeBits);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(pkcs8_1024);
                Asn1KeyCodec.ClearRsaParameters(ref p1024);
            }
        }

        // 2. Partial private fields, oth, leading zero, and tampered CRT on a real 2048-bit key
        using var rsa2048 = RSA.Create(2048);
        var p = rsa2048.ExportParameters(includePrivateParameters: true);
        try
        {
            var n = JwkJsonCodec.EncodeBase64Url(p.Modulus!);
            var e = JwkJsonCodec.EncodeBase64Url(p.Exponent!);
            var d = JwkJsonCodec.EncodeBase64Url(p.D!);
            var primeP = JwkJsonCodec.EncodeBase64Url(p.P!);
            var primeQ = JwkJsonCodec.EncodeBase64Url(p.Q!);
            var dp = JwkJsonCodec.EncodeBase64Url(p.DP!);
            var dq = JwkJsonCodec.EncodeBase64Url(p.DQ!);
            var qi = JwkJsonCodec.EncodeBase64Url(p.InverseQ!);

            // Partial private fields (only d, or missing qi, or missing p)
            var onlyD = $"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{e}\",\"d\":\"{d}\"}}";
            var missingQi = $"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{e}\",\"d\":\"{d}\",\"p\":\"{primeP}\",\"q\":\"{primeQ}\",\"dp\":\"{dp}\",\"dq\":\"{dq}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(onlyD));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(onlyD));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(missingQi));
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(missingQi));

            // Multi-prime 'oth' rejected
            var withOth = $"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{e}\",\"oth\":[]}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki(withOth));

            // Non-canonical leading zero byte in Base64urlUInt 'n'
            var leadingZeroN = JwkJsonCodec.EncodeBase64Url([0x00, .. p.Modulus!]);
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"RSA\",\"n\":\"{leadingZeroN}\",\"e\":\"{e}\"}}"));

            // Even public exponent e = 2 rejected
            var evenE = JwkJsonCodec.EncodeBase64Url([0x02]);
            Assert.Throws<CryptographicException>(() =>
                JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{evenE}\"}}"));

            // Tampered CRT coefficient qi rejected
            var badQiBytes = (byte[])p.InverseQ!.Clone();
            badQiBytes[^1] ^= 0x01;
            var badQi = JwkJsonCodec.EncodeBase64Url(badQiBytes);
            var tamperedCrt = $"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{e}\",\"d\":\"{d}\",\"p\":\"{primeP}\",\"q\":\"{primeQ}\",\"dp\":\"{dp}\",\"dq\":\"{dq}\",\"qi\":\"{badQi}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(tamperedCrt));

            // Public-only RSA JWK rejected by ImportPrivateKeyPkcs8
            var pubOnly = $"{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"{e}\"}}";
            Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(pubOnly));
            _ = qi;
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref p);
        }
    }

    [Fact]
    public void Akp_AndUnknownKty_NegativeSecurityTests_AreRejected()
    {
        var pub44 = JwkJsonCodec.EncodeBase64Url(new byte[1312]);
        var seed32 = JwkJsonCodec.EncodeBase64Url(new byte[32]);
        var seed31 = JwkJsonCodec.EncodeBase64Url(new byte[31]);
        var seed33 = JwkJsonCodec.EncodeBase64Url(new byte[33]);

        // Unknown kty / missing kty
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki("{\"kty\":\"oct\",\"k\":\"AAAA\"}"));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki("{\"kty\":\"UNKNOWN\"}"));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki("{}"));

        // Unknown / missing AKP alg
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-128\",\"pub\":\"{pub44}\"}}"));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"AKP\",\"pub\":\"{pub44}\"}}"));

        // Mismatched pub length for ML-DSA-65 (passing 1312B instead of 1952B)
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"{pub44}\"}}"));

        // Wrong priv seed length (31B, 33B)
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"{pub44}\",\"priv\":\"{seed31}\"}}"));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"{pub44}\",\"priv\":\"{seed33}\"}}"));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPublicKeySpki($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"{pub44}\",\"priv\":\"{seed31}\"}}"));

        // Public-only AKP rejected by private import
        var pubOnlyAkp = $"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"{pub44}\"}}";
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportPrivateKeyPkcs8(pubOnlyAkp));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportMlDsaPrivateSeed(pubOnlyAkp, out _));

        // Expected level mismatch
        var privAkp = $"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"{pub44}\",\"priv\":\"{seed32}\"}}";
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportMlDsaPublicKey(privAkp, MLDsaSecurityLevel.MLDsa65));
        Assert.Throws<CryptographicException>(() => JwkCodec.ImportMlDsaPrivateSeed(privAkp, MLDsaSecurityLevel.MLDsa65));
    }

    [Fact]
    public void ValidJsonExtensions_EscapedValidStringsAndSurrogatePairs_AreAccepted()
    {
        // Valid escaped kty ("\u004fKP" == "OKP") plus valid extension fields (ext, key_ops, emoji surrogate pair in kid)
        const string jwk =
            "{\"kty\":\"\\u004fKP\",\"crv\":\"Ed25519\"," +
            "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"," +
            "\"ext\":true,\"key_ops\":[\"verify\"],\"kid\":\"key-\\uD83D\\uDE00-1\",\"meta\":{\"v\":1.5e+2,\"ok\":null}}";

        var pub = JwkCodec.ImportEd25519PublicKey(jwk);
        Assert.Equal(32, pub.Length);
        Assert.Equal("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", JwkCodec.ComputeJwkThumbprint(jwk));
    }

    [Fact]
    public void ManagedNetstandardJsonParserAndWriter_StrictRfc8259Parity()
    {
        // Directly exercises the netstandard2.0/2.1 zero-dependency RFC 8259 parser & string escaper
        const string validJwk =
            "{\"kty\":\"\\u004fKP\",\"crv\":\"Ed25519\"," +
            "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"," +
            "\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"," +
            "\"ext\":true,\"key_ops\":[\"sign\",\"verify\"],\"kid\":\"a\\\"b\\\\c\\n\\uD83D\\uDE00\",\"nested\":{\"num\":-0.25e+1,\"f\":false,\"n\":null}}";

        using (var parsed = JwkJsonCodec.ParseJwkManaged(Encoding.UTF8.GetBytes(validJwk)))
        {
            Assert.Equal("OKP", parsed.Kty);
            Assert.Equal("Ed25519", parsed.Crv);
            Assert.Equal("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", parsed.X);
            Assert.Equal("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A", Encoding.ASCII.GetString(parsed.D!));
            Assert.Equal("a\"b\\c\n\uD83D\uDE00", parsed.Kid);
        }

        // Reject duplicates (literal, escaped, nested), trailing commas, comments, trailing garbage, control chars, bad escapes, lone surrogates, bad numbers
        var invalidManaged = new[]
        {
            "{\"kty\":\"OKP\",\"kty\":\"OKP\"}",
            "{\"kty\":\"OKP\",\"\\u006bty\":\"OKP\"}",
            "{\"kty\":\"OKP\",\"nested\":{\"a\":1,\"\\u0061\":2}}",
            "{\"kty\":\"OKP\",}",
            "{\"kty\":\"OKP\",\"arr\":[1,]}",
            "/* c */{\"kty\":\"OKP\"}",
            "{\"kty\":\"OKP\"}// c",
            "{\"kty\":\"OKP\"} extra",
            "{\"kty\":\"OKP\",\"kid\":\"bad\nctrl\"}",
            "{\"kty\":\"OKP\",\"kid\":\"\\x41\"}",
            "{\"kty\":\"OKP\",\"kid\":\"\\uD800\"}",
            "{\"kty\":\"OKP\",\"kid\":\"\\uDC00\"}",
            "{\"kty\":\"OKP\",\"kid\":\"\\uD800\\u0041\"}",
            "{\"kty\":\"OKP\",\"n_val\":01}",
            "{\"kty\":\"OKP\",\"n_val\":.5}",
            "{\"kty\":\"OKP\",\"n_val\":1.}"
        };

        foreach (var bad in invalidManaged)
        {
            Assert.Throws<CryptographicException>(() => JwkJsonCodec.ParseJwkManaged(Encoding.UTF8.GetBytes(bad)));
        }

        // Invalid UTF-8 and BOM rejected
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.ParseJwkManaged([0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}']));
        Assert.Throws<CryptographicException>(() => JwkJsonCodec.ParseJwkManaged([0x7B, 0x22, 0xED, 0xA0, 0x80, 0x22, 0x7D]));

        // Managed JSON string escaping round-trips control chars, quotes, backslashes, multi-byte & emoji surrogates
        using var writerBuf = new JwkJsonCodec.PooledByteBufferWriter(64, clearOnDispose: false);
        JwkJsonCodec.JwkObjectWriter.WriteJsonEscapedString(writerBuf, "hi\"\\\b\f\n\r\t\u0001é€\uD83D\uDE00");
        Assert.Equal("\"hi\\\"\\\\\\b\\f\\n\\r\\t\\u0001é€\uD83D\uDE00\"", writerBuf.GetUtf8String());
    }

    private static byte[] BuildMlDsaOneAsymmetricKeyV1(string oid, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> rawPub)
    {
        Span<byte> inner = stackalloc byte[34];
        inner[0] = 0x80;
        inner[1] = 0x20;
        seed.CopyTo(inner.Slice(2));

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }

            writer.WriteOctetString(inner);
            writer.WriteBitString(rawPub, unusedBitCount: 0, new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: false));
        }

        return writer.Encode();
    }
}
