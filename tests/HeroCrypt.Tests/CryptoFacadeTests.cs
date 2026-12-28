using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Primitives.Argon2;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.Pbkdf2;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Primitives.XEdDsa;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.SlhDsa;
#endif
#if !NETSTANDARD2_0
using HeroCrypt.Protocols.HdWallet;
#endif
using HeroCrypt.Protocols.MessageExchange;
#if !NETSTANDARD2_0
using HeroCrypt.Protocols.SecretSharing;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Tests;

/// <summary>
/// Parity, negative-case, and hard zero-allocation (0 B/op) verification tests for the unified
/// <see cref="Crypto"/> root SDK facade.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class CryptoFacadeTests
{
    private static readonly byte[] SamplePlaintext = Encoding.UTF8.GetBytes(
        "The quick brown fox jumps over the lazy dog - HeroCrypt unified Crypto facade test payload.");
    private static readonly byte[] SampleAad = Encoding.UTF8.GetBytes("header-v1");
    private static readonly byte[] Payload1K = CreateDeterministicPayload(1024);

    // ─────────────────────────────────────────────────────────────────────────
    // 1. Fluent Builders Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void FluentBuilders_ReturnMatchingBuilderTypes_AndExecuteEndToEnd()
    {
        Assert.IsType<EncryptionBuilder>(Crypto.Encrypt());
        Assert.IsType<DecryptionBuilder>(Crypto.Decrypt());
        Assert.IsType<HashBuilder>(Crypto.Hash());
        Assert.IsType<SignatureBuilder>(Crypto.Sign());
        Assert.IsType<VerificationBuilder>(Crypto.Verify());
        Assert.IsType<KeyDerivationBuilder>(Crypto.DeriveKey());
        Assert.IsType<XWingBuilder>(Crypto.XWing());
        Assert.IsType<HybridPqcEncryptionBuilder>(Crypto.HybridPqc());
        Assert.IsType<AesGcmBuilder>(Crypto.AesGcm());
        Assert.IsType<AesSivBuilder>(Crypto.AesSiv());
        Assert.IsType<ChaCha20Poly1305Builder>(Crypto.ChaCha20Poly1305());
        Assert.IsType<XChaCha20Poly1305Builder>(Crypto.XChaCha20Poly1305());
        Assert.IsType<Ed25519Builder>(Crypto.Ed25519());
        Assert.IsType<XEdDsaBuilder>(Crypto.XEdDsa());
        Assert.IsType<EcdsaBuilder>(Crypto.Ecdsa());
        Assert.IsType<Secp256k1Builder>(Crypto.Secp256k1());
        Assert.IsType<Curve25519Builder>(Crypto.Curve25519());
        Assert.IsType<RsaBuilder>(Crypto.Rsa());
        Assert.IsType<Argon2Builder>(Crypto.Argon2());
        Assert.IsType<HkdfBuilder>(Crypto.Hkdf());
        Assert.IsType<Pbkdf2Builder>(Crypto.Pbkdf2());
        Assert.IsType<ScryptBuilder>(Crypto.Scrypt());
        Assert.IsType<Blake2bBuilder>(Crypto.Blake2b());

#if !NETSTANDARD
        Assert.IsType<HybridEncryptionBuilder>(Crypto.HybridEncryption());
#endif
#if !NETSTANDARD2_0
        Assert.IsType<HdWalletBuilder>(Crypto.HdWallet());
        Assert.IsType<SecretSharingBuilder>(Crypto.SecretSharing());
#endif
#if NET10_0_OR_GREATER
        Assert.IsType<MLKemBuilder>(Crypto.MLKem());
        Assert.IsType<MLDsaBuilder>(Crypto.MLDsa());
        if (SlhDsa.IsSupported)
        {
            Assert.IsType<SlhDsaBuilder>(Crypto.SlhDsa());
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(Crypto.SlhDsa);
        }
#endif

        // Quick end-to-end round-trip through Crypto fluent builders
        var key = Crypto.RandomBytes(32);
        using var enc = Crypto.Encrypt().WithChaCha20Poly1305().WithKey(key);
        var encResult = enc.Encrypt("Hello, unified Crypto!");
        using var dec = Crypto.Decrypt().WithChaCha20Poly1305().WithKey(key).WithNonce(encResult.Nonce);
        var roundTrip = dec.DecryptToString(encResult.Ciphertext);
        Assert.Equal("Hello, unified Crypto!", roundTrip);

        using var blake = Crypto.Blake2b().WithOutputLength(32);
        var builderHash = blake.ComputeHash(SamplePlaintext);
        Span<byte> spanHash = stackalloc byte[32];
        Assert.True(Crypto.TryHashBlake2b(SamplePlaintext, spanHash, out var written, outputLength: 32));
        Assert.Equal(32, written);
        Assert.Equal(builderHash, spanHash.ToArray());

        using var hkdf = Crypto.Hkdf()
            .WithInputKeyMaterial(key)
            .WithSalt(SampleAad)
            .WithInfo("facade-test"u8.ToArray())
            .WithOutputLength(32);
        var derived = hkdf.DeriveKey();
        Assert.Equal(32, derived.Length);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. AEAD Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Aead_AesGcm_ChaCha20_XChaCha20_MatchCryptoAeadAndRoundTrip()
    {
        var key = CreateDeterministicPayload(32);
        var nonce12 = CreateDeterministicPayload(12);
        var nonce24 = CreateDeterministicPayload(24);

        var ctFacade = new byte[SamplePlaintext.Length];
        var tagFacade = new byte[CryptoAead.TagSize];
        var ctDirect = new byte[SamplePlaintext.Length];
        var tagDirect = new byte[CryptoAead.TagSize];
        var ptOut = new byte[SamplePlaintext.Length];

        // AES-GCM
        Assert.True(Crypto.TryEncryptAesGcm(ctFacade, tagFacade, SamplePlaintext, key, nonce12, SampleAad));
        Assert.True(CryptoAead.TryEncryptAesGcm(ctDirect, tagDirect, SamplePlaintext, key, nonce12, SampleAad));
        Assert.Equal(ctDirect, ctFacade);
        Assert.Equal(tagDirect, tagFacade);
        Assert.True(Crypto.TryDecryptAesGcm(ptOut, ctFacade, tagFacade, key, nonce12, SampleAad));
        Assert.Equal(SamplePlaintext, ptOut);

        // Tampered tag fails & zeroes plaintext
        tagFacade[0] ^= 0xFF;
        Assert.False(Crypto.TryDecryptAesGcm(ptOut, ctFacade, tagFacade, key, nonce12, SampleAad));
        Assert.All(ptOut, b => Assert.Equal((byte)0, b));

        // ChaCha20-Poly1305
        Assert.True(Crypto.TryEncryptChaCha20Poly1305(ctFacade, tagFacade, SamplePlaintext, key, nonce12, SampleAad));
        Assert.True(CryptoAead.TryEncryptChaCha20Poly1305(ctDirect, tagDirect, SamplePlaintext, key, nonce12, SampleAad));
        Assert.Equal(ctDirect, ctFacade);
        Assert.Equal(tagDirect, tagFacade);
        Assert.True(Crypto.TryDecryptChaCha20Poly1305(ptOut, ctFacade, tagFacade, key, nonce12, SampleAad));
        Assert.Equal(SamplePlaintext, ptOut);

        // XChaCha20-Poly1305
        Assert.True(Crypto.TryEncryptXChaCha20Poly1305(ctFacade, tagFacade, SamplePlaintext, key, nonce24, SampleAad));
        Assert.True(CryptoAead.TryEncryptXChaCha20Poly1305(ctDirect, tagDirect, SamplePlaintext, key, nonce24, SampleAad));
        Assert.Equal(ctDirect, ctFacade);
        Assert.Equal(tagDirect, tagFacade);
        Assert.True(Crypto.TryDecryptXChaCha20Poly1305(ptOut, ctFacade, tagFacade, key, nonce24, SampleAad));
        Assert.Equal(SamplePlaintext, ptOut);

        // Too-small output buffer returns false
        Span<byte> small = stackalloc byte[4];
        Assert.False(Crypto.TryEncryptChaCha20Poly1305(small, tagFacade, SamplePlaintext, key, nonce12));
        Assert.False(Crypto.TryEncryptXChaCha20Poly1305(small, tagFacade, SamplePlaintext, key, nonce24));
        Assert.False(Crypto.TryEncryptAesGcm(small, tagFacade, SamplePlaintext, key, nonce12));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. Hashing Parity (SHA-2, SHA-3, SHAKE, RIPEMD-160, BLAKE2b)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Hashing_AllAlgorithms_MatchCryptoHashingAndCryptoAead()
    {
        Span<byte> a = stackalloc byte[64];
        Span<byte> b = stackalloc byte[64];

        // SHA-256
        Assert.True(Crypto.TryHashSha256(SamplePlaintext, a, out var wa));
        Assert.True(CryptoHashing.TryComputeSha256(SamplePlaintext, b, out var wb));
        Assert.Equal(32, wa);
        Assert.Equal(wb, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // SHA-384
        Assert.True(Crypto.TryHashSha384(SamplePlaintext, a, out wa));
        Assert.True(CryptoHashing.TryComputeSha384(SamplePlaintext, b, out wb));
        Assert.Equal(48, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // SHA-512
        Assert.True(Crypto.TryHashSha512(SamplePlaintext, a, out wa));
        Assert.True(CryptoHashing.TryComputeSha512(SamplePlaintext, b, out wb));
        Assert.Equal(64, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // SHA3-256 / 384 / 512
        Assert.True(Crypto.TryHashSha3_256(SamplePlaintext, a, out wa));
        Assert.True(CryptoHashing.TryComputeSha3_256(SamplePlaintext, b, out wb));
        Assert.Equal(32, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryHashSha3_384(SamplePlaintext, a, out wa));
        Assert.True(CryptoHashing.TryComputeSha3_384(SamplePlaintext, b, out wb));
        Assert.Equal(48, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryHashSha3_512(SamplePlaintext, a, out wa));
        Assert.True(CryptoHashing.TryComputeSha3_512(SamplePlaintext, b, out wb));
        Assert.Equal(64, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // SHAKE128 & SHAKE256 (both overloads)
        Assert.True(Crypto.TryShake128(SamplePlaintext, a[..40], out wa));
        Assert.True(CryptoHashing.TryComputeShake128(SamplePlaintext, b[..40], out wb));
        Assert.Equal(40, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryShake128(SamplePlaintext, a, 24, out wa));
        Assert.True(CryptoHashing.TryComputeShake128(SamplePlaintext, b, 24, out wb));
        Assert.Equal(24, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryShake256(SamplePlaintext, a[..48], out wa));
        Assert.True(CryptoHashing.TryComputeShake256(SamplePlaintext, b[..48], out wb));
        Assert.Equal(48, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryShake256(SamplePlaintext, a, 33, out wa));
        Assert.True(CryptoHashing.TryComputeShake256(SamplePlaintext, b, 33, out wb));
        Assert.Equal(33, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // RIPEMD-160 (with Testing policy)
        Assert.True(Crypto.TryHashRipemd160(SamplePlaintext, a, out wa, SecurityPolicyOptions.Testing));
        Assert.True(CryptoHashing.TryComputeRipemd160(SamplePlaintext, b, out wb, SecurityPolicyOptions.Testing));
        Assert.Equal(20, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        // BLAKE2b (default, custom length, keyed with salt & personalization)
        var blakeKey = CreateDeterministicPayload(32);
        var salt = CreateDeterministicPayload(16);
        var pers = CreateDeterministicPayload(16);
        Assert.True(Crypto.TryHashBlake2b(SamplePlaintext, a, out wa, outputLength: 32, key: blakeKey, salt: salt, personalization: pers));
        Assert.True(CryptoAead.TryComputeBlake2b(SamplePlaintext, b, out wb, outputLength: 32, key: blakeKey, salt: salt, personalization: pers));
        Assert.Equal(32, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. Signatures Parity (HMAC, Ed25519, ECDSA, RSA, ML-DSA)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Signatures_Hmac_Ed25519_Ecdsa_Rsa_MlDsa_RoundTripAndMatchOperations()
    {
        // HMAC-SHA256 / 384 / 512
        var hmacKey = Crypto.GenerateHmacKey(256);
        Assert.Equal(32, hmacKey.Length);

        var mac256 = Crypto.ComputeHmacSha256(hmacKey, SamplePlaintext);
        Assert.Equal(CryptoSignatures.ComputeHmacSha256(hmacKey, SamplePlaintext), mac256);
        Assert.True(Crypto.VerifyHmacSha256(hmacKey, SamplePlaintext, mac256));
        Span<byte> macBuf = stackalloc byte[64];
        Assert.True(Crypto.TryComputeHmacSha256(hmacKey, SamplePlaintext, macBuf, out var macLen));
        Assert.Equal(32, macLen);
        Assert.Equal(mac256, macBuf[..macLen].ToArray());

        var mac384 = Crypto.ComputeHmacSha384(hmacKey, SamplePlaintext);
        Assert.Equal(CryptoSignatures.ComputeHmacSha384(hmacKey, SamplePlaintext), mac384);
        Assert.True(Crypto.VerifyHmacSha384(hmacKey, SamplePlaintext, mac384));
        Assert.True(Crypto.TryComputeHmacSha384(hmacKey, SamplePlaintext, macBuf, out macLen));
        Assert.Equal(48, macLen);
        Assert.Equal(mac384, macBuf[..macLen].ToArray());

        var mac512 = Crypto.ComputeHmacSha512(hmacKey, SamplePlaintext);
        Assert.Equal(CryptoSignatures.ComputeHmacSha512(hmacKey, SamplePlaintext), mac512);
        Assert.True(Crypto.VerifyHmacSha512(hmacKey, SamplePlaintext, mac512));
        Assert.True(Crypto.TryComputeHmacSha512(hmacKey, SamplePlaintext, macBuf, out macLen));
        Assert.Equal(64, macLen);
        Assert.Equal(mac512, macBuf[..macLen].ToArray());

        // Ed25519
        var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
        var edSig = Crypto.SignEd25519(edSeed, SamplePlaintext);
        Assert.Equal(CryptoSignatures.SignEd25519(edSeed, SamplePlaintext), edSig);
        Assert.True(Crypto.VerifyEd25519(edPub, SamplePlaintext, edSig));
        Span<byte> edSigBuf = stackalloc byte[64];
        Assert.True(Crypto.TrySignEd25519(edSeed, SamplePlaintext, edSigBuf, out var edLen));
        Assert.Equal(64, edLen);
        Assert.Equal(edSig, edSigBuf.ToArray());

        // ECDSA (P-256)
        var (ecPriv, ecPub) = Crypto.GenerateEcdsaKeyPair(256);
        var ecSig1 = Crypto.SignEcdsa(ecPriv, SamplePlaintext, 256);
        Assert.True(Crypto.VerifyEcdsa(ecPub, SamplePlaintext, ecSig1, 256));
        var ecSig2 = Crypto.SignEcdsa(ecPriv, SamplePlaintext, 256, HashAlgorithmName.SHA256);
        Assert.True(Crypto.VerifyEcdsa(ecPub, SamplePlaintext, ecSig2, 256, HashAlgorithmName.SHA256));
        Span<byte> ecSigBuf = stackalloc byte[64];
        Assert.True(Crypto.TrySignEcdsa(ecPriv, SamplePlaintext, 256, HashAlgorithmName.SHA256, ecSigBuf, out var ecLen));
        Assert.Equal(64, ecLen);
        Assert.True(Crypto.VerifyEcdsa(ecPub, SamplePlaintext, ecSigBuf, 256));

        // RSA-2048 (Pkcs1 & Pss)
        var (rsaPriv, rsaPub) = Crypto.GenerateRsaKeyPair(2048);
        var rsaSig = Crypto.SignRsa(rsaPriv, SamplePlaintext, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.True(Crypto.VerifyRsa(rsaPub, SamplePlaintext, rsaSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        var rsaSigBuf = new byte[256];
        Assert.True(Crypto.TrySignRsa(rsaPriv, SamplePlaintext, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, rsaSigBuf, out var rsaLen));
        Assert.Equal(256, rsaLen);
        Assert.True(Crypto.VerifyRsa(rsaPub, SamplePlaintext, rsaSigBuf, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // ML-DSA (FIPS 204)
        Assert.True(Crypto.IsMlDsaSupported());
        using var mlDsaKeys = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa44);
        var mlSig = Crypto.SignMlDsa(mlDsaKeys.Pkcs8PrivateKey, SamplePlaintext, expectedLevel: MLDsaSecurityLevel.MLDsa44);
        Assert.True(Crypto.VerifyMlDsa(mlDsaKeys.SubjectPublicKeyInfo, SamplePlaintext, mlSig, expectedLevel: MLDsaSecurityLevel.MLDsa44));
        var mlSigBuf = new byte[mlDsaKeys.SignatureSizeInBytes];
        Assert.True(Crypto.TrySignMlDsa(mlDsaKeys.PrivateSeed, SamplePlaintext, mlSigBuf, out var mlLen, expectedLevel: MLDsaSecurityLevel.MLDsa44));
        Assert.Equal(mlDsaKeys.SignatureSizeInBytes, mlLen);
        Assert.True(Crypto.VerifyMlDsa(mlDsaKeys.PublicKey, SamplePlaintext, mlSigBuf, expectedLevel: MLDsaSecurityLevel.MLDsa44));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. Key Conversion & JWK Codec Parity
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void KeysAndJwk_RoundTripAndMatchConverterAndCodec()
    {
        // ECDSA coordinate extraction & SPKI encoding
        var (ecPriv, ecPub) = Crypto.GenerateEcdsaKeyPair(256);
        var (x, y) = Crypto.ExtractEcdsaPublicKeyCoordinates(ecPub, 256);
        Assert.Equal(32, x.Length);
        Assert.Equal(32, y.Length);
        var reEncodedSpki = Crypto.EncodeEcdsaSubjectPublicKeyInfo(x, y, 256);
        Assert.Equal(ecPub, reEncodedSpki);

        // Generic SPKI/PKCS#8 JWK export, import (string + UTF-8), thumbprint
        var ecPubJwk = Crypto.ExportPublicKeyJwk(ecPub, kid: "ec-1", alg: "ES256", use: "sig");
        Assert.Equal(JwkCodec.ExportPublicKeyJwk(ecPub, kid: "ec-1", alg: "ES256", use: "sig"), ecPubJwk);
        Assert.Equal(ecPub, Crypto.ImportPublicKeySpki(ecPubJwk));
        Assert.Equal(ecPub, Crypto.ImportPublicKeySpki(Encoding.UTF8.GetBytes(ecPubJwk)));

        var ecPrivJwk = Crypto.ExportPrivateKeyJwk(ecPriv, kid: "ec-1", alg: "ES256", use: "sig");
        var importedEcPriv = Crypto.ImportPrivateKeyPkcs8(ecPrivJwk);
        var importedEcPrivUtf8 = Crypto.ImportPrivateKeyPkcs8(Encoding.UTF8.GetBytes(ecPrivJwk));
        Assert.Equal(importedEcPriv, importedEcPrivUtf8);
        var ecSig = Crypto.SignEcdsa(importedEcPriv, SamplePlaintext, 256);
        Assert.True(Crypto.VerifyEcdsa(ecPub, SamplePlaintext, ecSig, 256));

        var thumbStr = Crypto.ComputeJwkThumbprint(ecPubJwk);
        var thumbUtf8 = Crypto.ComputeJwkThumbprint(Encoding.UTF8.GetBytes(ecPubJwk));
        var thumbBytesStr = Crypto.ComputeJwkThumbprintBytes(ecPubJwk);
        var thumbBytesUtf8 = Crypto.ComputeJwkThumbprintBytes(Encoding.UTF8.GetBytes(ecPubJwk));
        Assert.Equal(JwkCodec.ComputeJwkThumbprint(ecPubJwk), thumbStr);
        Assert.Equal(thumbStr, thumbUtf8);
        Assert.Equal(32, thumbBytesStr.Length);
        Assert.Equal(thumbBytesStr, thumbBytesUtf8);

        // Ed25519 conversions & JWK
        var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
        Assert.Equal(edPub, Crypto.DeriveEd25519PublicKey(edSeed));
        var edPkcs8 = Crypto.ExportEd25519Pkcs8PrivateKey(edSeed);
        var edExpanded = Crypto.ExportEd25519ExpandedPrivateKey(edSeed);
        var edSpki = Crypto.ExportEd25519SubjectPublicKeyInfo(edPub);
        Assert.Equal(48, edPkcs8.Length);
        Assert.Equal(64, edExpanded.Length);
        Assert.Equal(44, edSpki.Length);

        var edPubJwk = Crypto.ExportEd25519PublicKeyJwk(edPub, kid: "ed-1", alg: "EdDSA", use: "sig");
        var edPrivJwk = Crypto.ExportEd25519PrivateKeyJwk(edSeed, kid: "ed-1", alg: "EdDSA", use: "sig");
        Assert.Equal(edPub, Crypto.ImportEd25519PublicKey(edPubJwk));
        Assert.Equal(edPub, Crypto.ImportEd25519PublicKey(Encoding.UTF8.GetBytes(edPubJwk)));
        Assert.Equal(edSeed, Crypto.ImportEd25519PrivateKeySeed(edPrivJwk));
        Assert.Equal(edSeed, Crypto.ImportEd25519PrivateKeySeed(Encoding.UTF8.GetBytes(edPrivJwk)));

        // ML-DSA JWK (all 4 public + 4 private import overloads)
        using var mlDsaKeys = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa44);
        var mlPubJwk = Crypto.ExportMlDsaPublicKeyJwk(mlDsaKeys.PublicKey, MLDsaSecurityLevel.MLDsa44, kid: "pqc-1", use: "sig");
        var mlPrivJwk = Crypto.ExportMlDsaPrivateKeyJwk(mlDsaKeys.PublicKey, mlDsaKeys.PrivateSeed, MLDsaSecurityLevel.MLDsa44, kid: "pqc-1", use: "sig");
        var mlPubJwkUtf8 = Encoding.UTF8.GetBytes(mlPubJwk);
        var mlPrivJwkUtf8 = Encoding.UTF8.GetBytes(mlPrivJwk);

        Assert.Equal(mlDsaKeys.PublicKey, Crypto.ImportMlDsaPublicKey(mlPubJwk, out var pubLevel1));
        Assert.Equal(MLDsaSecurityLevel.MLDsa44, pubLevel1);
        Assert.Equal(mlDsaKeys.PublicKey, Crypto.ImportMlDsaPublicKey(mlPubJwkUtf8, out var pubLevel2));
        Assert.Equal(MLDsaSecurityLevel.MLDsa44, pubLevel2);
        Assert.Equal(mlDsaKeys.PublicKey, Crypto.ImportMlDsaPublicKey(mlPubJwk, MLDsaSecurityLevel.MLDsa44));
        Assert.Equal(mlDsaKeys.PublicKey, Crypto.ImportMlDsaPublicKey(mlPubJwkUtf8, MLDsaSecurityLevel.MLDsa44));

        Assert.Equal(mlDsaKeys.PrivateSeed, Crypto.ImportMlDsaPrivateSeed(mlPrivJwk, out var privLevel1));
        Assert.Equal(MLDsaSecurityLevel.MLDsa44, privLevel1);
        Assert.Equal(mlDsaKeys.PrivateSeed, Crypto.ImportMlDsaPrivateSeed(mlPrivJwkUtf8, out var privLevel2));
        Assert.Equal(MLDsaSecurityLevel.MLDsa44, privLevel2);
        Assert.Equal(mlDsaKeys.PrivateSeed, Crypto.ImportMlDsaPrivateSeed(mlPrivJwk, MLDsaSecurityLevel.MLDsa44));
        Assert.Equal(mlDsaKeys.PrivateSeed, Crypto.ImportMlDsaPrivateSeed(mlPrivJwkUtf8, MLDsaSecurityLevel.MLDsa44));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 6. Memory & Random Helpers
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void MemoryAndRandom_OperationsBehaveCorrectly()
    {
        // RentMemory -> IMemoryOwner<byte>
        using (IMemoryOwner<byte> owner = Crypto.RentMemory(64))
        {
            Assert.Equal(64, owner.Memory.Length);
            owner.Memory.Span.Fill(0xAB);
            Assert.Equal((byte)0xAB, owner.Memory.Span[0]);
        }

        // RentSpan -> SecureSpanScope
        using (var scope = Crypto.RentSpan(64))
        {
            Assert.Equal(64, scope.Length);
            scope.Span.Fill(0xCD);
            Assert.Equal((byte)0xCD, scope.Span[63]);
        }

        // ClearMemory (array + span)
        var secretArray = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        Crypto.ClearMemory(secretArray);
        Assert.All(secretArray, b => Assert.Equal((byte)0, b));

        Span<byte> secretSpan = stackalloc byte[8];
        secretSpan.Fill(0xEE);
        Crypto.ClearMemory(secretSpan);
        for (var i = 0; i < secretSpan.Length; i++)
        {
            Assert.Equal((byte)0, secretSpan[i]);
        }

        // ConstantTimeEquals
        ReadOnlySpan<byte> lhs = [1, 2, 3, 4];
        ReadOnlySpan<byte> rhsEqual = [1, 2, 3, 4];
        ReadOnlySpan<byte> rhsDiff = [1, 2, 3, 5];
        ReadOnlySpan<byte> rhsShort = [1, 2, 3];
        Assert.True(Crypto.ConstantTimeEquals(lhs, rhsEqual));
        Assert.False(Crypto.ConstantTimeEquals(lhs, rhsDiff));
        Assert.False(Crypto.ConstantTimeEquals(lhs, rhsShort));

        // FillRandom & RandomBytes
        var randSpan = new byte[32];
        Crypto.FillRandom(randSpan);
        Assert.Contains(randSpan, b => b != 0);

        Assert.Empty(Crypto.RandomBytes(0));
        var randBytes = Crypto.RandomBytes(32);
        Assert.Equal(32, randBytes.Length);
        Assert.Contains(randBytes, b => b != 0);

        Assert.Throws<ArgumentOutOfRangeException>(() => Crypto.RentMemory(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Crypto.RentSpan(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Crypto.RandomBytes(-1));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 7. Hard Zero-Allocation (0 B/op) Guarantees on Hot-Path Wrappers
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ZeroAlloc_AeadChaChaAndXChaCha_AllocateZeroBytes()
    {
        var key = CreateDeterministicPayload(32);
        var nonce12 = CreateDeterministicPayload(12);
        var nonce24 = CreateDeterministicPayload(24);
        var ct = new byte[Payload1K.Length];
        var pt = new byte[Payload1K.Length];
        Span<byte> tag = stackalloc byte[CryptoAead.TagSize];

        // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold (>= 30 calls)
        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryEncryptChaCha20Poly1305(ct, tag, Payload1K, key, nonce12, SampleAad));
            Assert.True(Crypto.TryDecryptChaCha20Poly1305(pt, ct, tag, key, nonce12, SampleAad));
            Assert.True(Crypto.TryEncryptXChaCha20Poly1305(ct, tag, Payload1K, key, nonce24, SampleAad));
            Assert.True(Crypto.TryDecryptXChaCha20Poly1305(pt, ct, tag, key, nonce24, SampleAad));
        }

        const int sampleCount = 25;
        Span<long> chaEncSamples = stackalloc long[sampleCount];
        Span<long> chaDecSamples = stackalloc long[sampleCount];
        Span<long> xChaEncSamples = stackalloc long[sampleCount];
        Span<long> xChaDecSamples = stackalloc long[sampleCount];
        var allOk = true;

        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryEncryptChaCha20Poly1305(ct, tag, Payload1K, key, nonce12, SampleAad);
            chaEncSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryDecryptChaCha20Poly1305(pt, ct, tag, key, nonce12, SampleAad);
            chaDecSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryEncryptXChaCha20Poly1305(ct, tag, Payload1K, key, nonce24, SampleAad);
            xChaEncSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryDecryptXChaCha20Poly1305(pt, ct, tag, key, nonce24, SampleAad);
            xChaDecSamples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        Assert.True(allOk);
        AssertZeroAllocSamples(chaEncSamples);
        AssertZeroAllocSamples(chaDecSamples);
        AssertZeroAllocSamples(xChaEncSamples);
        AssertZeroAllocSamples(xChaDecSamples);
    }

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

    [Fact]
    public void ZeroAlloc_AeadAesGcm_AddsZeroBytesOverheadOverCryptoAead()
    {
        var key = CreateDeterministicPayload(32);
        var nonce12 = CreateDeterministicPayload(12);
        var ct = new byte[Payload1K.Length];
        var pt = new byte[Payload1K.Length];
        Span<byte> tag = stackalloc byte[CryptoAead.TagSize];

        // Warmup both paths
        for (var i = 0; i < 8; i++)
        {
            Assert.True(CryptoAead.TryEncryptAesGcm(ct, tag, Payload1K, key, nonce12, SampleAad));
            Assert.True(CryptoAead.TryDecryptAesGcm(pt, ct, tag, key, nonce12, SampleAad));
            Assert.True(Crypto.TryEncryptAesGcm(ct, tag, Payload1K, key, nonce12, SampleAad));
            Assert.True(Crypto.TryDecryptAesGcm(pt, ct, tag, key, nonce12, SampleAad));
        }

        const int iterations = 16;

        var bDirectEnc = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            Assert.True(CryptoAead.TryEncryptAesGcm(ct, tag, Payload1K, key, nonce12, SampleAad));
        }
        var directEncAlloc = GC.GetAllocatedBytesForCurrentThread() - bDirectEnc;

        var bFacadeEnc = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesGcm(ct, tag, Payload1K, key, nonce12, SampleAad));
        }
        var facadeEncAlloc = GC.GetAllocatedBytesForCurrentThread() - bFacadeEnc;
        Assert.Equal(directEncAlloc, facadeEncAlloc);

        var bDirectDec = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            Assert.True(CryptoAead.TryDecryptAesGcm(pt, ct, tag, key, nonce12, SampleAad));
        }
        var directDecAlloc = GC.GetAllocatedBytesForCurrentThread() - bDirectDec;

        var bFacadeDec = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            Assert.True(Crypto.TryDecryptAesGcm(pt, ct, tag, key, nonce12, SampleAad));
        }
        var facadeDecAlloc = GC.GetAllocatedBytesForCurrentThread() - bFacadeDec;
        Assert.Equal(directDecAlloc, facadeDecAlloc);
    }

    [Fact]
    public void ZeroAlloc_AllHashingWrappers_AllocateZeroBytes()
    {
        Span<byte> digest = stackalloc byte[64];
        var blakeKey = CreateDeterministicPayload(32);

        // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold (>= 30 calls)
        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryHashSha256(Payload1K, digest, out _));
            Assert.True(Crypto.TryHashSha384(Payload1K, digest, out _));
            Assert.True(Crypto.TryHashSha512(Payload1K, digest, out _));
            Assert.True(Crypto.TryHashSha3_256(Payload1K, digest, out _));
            Assert.True(Crypto.TryHashSha3_384(Payload1K, digest, out _));
            Assert.True(Crypto.TryHashSha3_512(Payload1K, digest, out _));
            Assert.True(Crypto.TryShake128(Payload1K, digest[..32], out _));
            Assert.True(Crypto.TryShake256(Payload1K, digest[..64], out _));
            Assert.True(Crypto.TryHashRipemd160(Payload1K, digest, out _, SecurityPolicyOptions.Testing));
            Assert.True(Crypto.TryHashBlake2b(Payload1K, digest, out _, outputLength: 32));
            Assert.True(Crypto.TryHashBlake2b(Payload1K, digest, out _, outputLength: 32, key: blakeKey));
        }

        const int sampleCount = 25;
        Span<long> sha2Samples = stackalloc long[sampleCount];
        Span<long> sha3Samples = stackalloc long[sampleCount];
        Span<long> otherSamples = stackalloc long[sampleCount];
        var allOk = true;

        for (var i = 0; i < sampleCount; i++)
        {
            var b1 = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashSha256(Payload1K, digest, out _);
            allOk &= Crypto.TryHashSha384(Payload1K, digest, out _);
            allOk &= Crypto.TryHashSha512(Payload1K, digest, out _);
            sha2Samples[i] = GC.GetAllocatedBytesForCurrentThread() - b1;
        }

        for (var i = 0; i < sampleCount; i++)
        {
            var b2 = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashSha3_256(Payload1K, digest, out _);
            allOk &= Crypto.TryHashSha3_384(Payload1K, digest, out _);
            allOk &= Crypto.TryHashSha3_512(Payload1K, digest, out _);
            allOk &= Crypto.TryShake128(Payload1K, digest[..32], out _);
            allOk &= Crypto.TryShake256(Payload1K, digest[..64], out _);
            sha3Samples[i] = GC.GetAllocatedBytesForCurrentThread() - b2;
        }

        for (var i = 0; i < sampleCount; i++)
        {
            var b3 = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashRipemd160(Payload1K, digest, out _, SecurityPolicyOptions.Testing);
            allOk &= Crypto.TryHashBlake2b(Payload1K, digest, out _, outputLength: 32);
            allOk &= Crypto.TryHashBlake2b(Payload1K, digest, out _, outputLength: 32, key: blakeKey);
            otherSamples[i] = GC.GetAllocatedBytesForCurrentThread() - b3;
        }

        Assert.True(allOk);
        AssertZeroAllocSamples(sha2Samples);
        AssertZeroAllocSamples(sha3Samples);
        AssertZeroAllocSamples(otherSamples);
    }

    [Fact]
    public void ZeroAlloc_HmacAndEd25519AndMemoryAndRandom_AllocateZeroBytes()
    {
        var hmacKey = CreateDeterministicPayload(32);
        var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
        Span<byte> mac256 = stackalloc byte[32];
        Span<byte> mac384 = stackalloc byte[48];
        Span<byte> mac512 = stackalloc byte[64];
        Span<byte> edSig = stackalloc byte[64];
        Span<byte> randBuf = stackalloc byte[32];

        // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold (>= 30 calls)
        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryComputeHmacSha256(hmacKey, Payload1K, mac256, out _));
            Assert.True(Crypto.VerifyHmacSha256(hmacKey, Payload1K, mac256));
            Assert.True(Crypto.TryComputeHmacSha384(hmacKey, Payload1K, mac384, out _));
            Assert.True(Crypto.VerifyHmacSha384(hmacKey, Payload1K, mac384));
            Assert.True(Crypto.TryComputeHmacSha512(hmacKey, Payload1K, mac512, out _));
            Assert.True(Crypto.VerifyHmacSha512(hmacKey, Payload1K, mac512));
            Assert.True(Crypto.TrySignEd25519(edSeed, Payload1K, edSig, out _));
            Assert.True(Crypto.VerifyEd25519(edPub, Payload1K, edSig));
            using (var scope = Crypto.RentSpan(256))
            {
                Crypto.FillRandom(scope.Span);
                _ = Crypto.ConstantTimeEquals(scope.Span, scope.Span);
                Crypto.ClearMemory(scope.Span);
            }
            Crypto.FillRandom(randBuf);
        }

        const int sampleCount = 25;
        Span<long> hmacSamples = stackalloc long[sampleCount];
        Span<long> edSamples = stackalloc long[sampleCount];
        Span<long> memSamples = stackalloc long[sampleCount];
        var allOk = true;

        // HMAC TryCompute + Verify -> 0 B/op
        for (var i = 0; i < sampleCount; i++)
        {
            var bHmac = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryComputeHmacSha256(hmacKey, Payload1K, mac256, out _);
            allOk &= Crypto.VerifyHmacSha256(hmacKey, Payload1K, mac256);
            allOk &= Crypto.TryComputeHmacSha384(hmacKey, Payload1K, mac384, out _);
            allOk &= Crypto.VerifyHmacSha384(hmacKey, Payload1K, mac384);
            allOk &= Crypto.TryComputeHmacSha512(hmacKey, Payload1K, mac512, out _);
            allOk &= Crypto.VerifyHmacSha512(hmacKey, Payload1K, mac512);
            hmacSamples[i] = GC.GetAllocatedBytesForCurrentThread() - bHmac;
        }

        // Ed25519 TrySign + Verify -> 0 B/op
        for (var i = 0; i < sampleCount; i++)
        {
            var bEd = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TrySignEd25519(edSeed, Payload1K, edSig, out _);
            allOk &= Crypto.VerifyEd25519(edPub, Payload1K, edSig);
            edSamples[i] = GC.GetAllocatedBytesForCurrentThread() - bEd;
        }

        // RentSpan + FillRandom + ConstantTimeEquals + ClearMemory -> 0 B/op
        for (var i = 0; i < sampleCount; i++)
        {
            var bMem = GC.GetAllocatedBytesForCurrentThread();
            using (var scope = Crypto.RentSpan(256))
            {
                Crypto.FillRandom(scope.Span);
                allOk &= Crypto.ConstantTimeEquals(scope.Span, scope.Span);
                Crypto.ClearMemory(scope.Span);
            }
            memSamples[i] = GC.GetAllocatedBytesForCurrentThread() - bMem;
        }

        Assert.True(allOk);
        AssertZeroAllocSamples(hmacSamples);
        AssertZeroAllocSamples(edSamples);
        AssertZeroAllocSamples(memSamples);
    }

    private static byte[] CreateDeterministicPayload(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        return data;
    }
}
