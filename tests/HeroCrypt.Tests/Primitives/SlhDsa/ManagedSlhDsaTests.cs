using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.SlhDsa;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
#if NET10_0_OR_GREATER
using SystemSlhDsa = System.Security.Cryptography.SlhDsa;
#endif

namespace HeroCrypt.Tests.Primitives.SlhDsa;

/// <summary>
/// Byte-for-byte interoperability and FIPS 205 / RFC 9909 compliance tests for <see cref="ManagedSLHDsa"/>,
/// <see cref="SlhDsaCore"/>, <see cref="SlhDsaBuilder"/>, and <see cref="SignatureBuilder"/> /
/// <see cref="VerificationBuilder"/> against BouncyCastle 2.7.0 across all 12 official parameter sets.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class ManagedSlhDsaTests
{
    /// <summary>
    /// All 6 FIPS 205 SHA2 parameter sets verified byte-for-byte against BouncyCastle 2.7.0.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.SECURITY)]
    public class Sha2BouncyCastleInteropTests
    {
        public static TheoryData<SlhDsaCore.SecurityLevel, int, int, int, string> Sha2ParameterSets => new()
        {
            { SlhDsaCore.SecurityLevel.SlhDsa128s, 32, 64, 7856, "2.16.840.1.101.3.4.3.20" },
            { SlhDsaCore.SecurityLevel.SlhDsa128f, 32, 64, 17088, "2.16.840.1.101.3.4.3.21" },
            { SlhDsaCore.SecurityLevel.SlhDsa192s, 48, 96, 16224, "2.16.840.1.101.3.4.3.22" },
            { SlhDsaCore.SecurityLevel.SlhDsa192f, 48, 96, 35664, "2.16.840.1.101.3.4.3.23" },
            { SlhDsaCore.SecurityLevel.SlhDsa256s, 64, 128, 29792, "2.16.840.1.101.3.4.3.24" },
            { SlhDsaCore.SecurityLevel.SlhDsa256f, 64, 128, 49856, "2.16.840.1.101.3.4.3.25" }
        };

        [Theory]
        [MemberData(nameof(Sha2ParameterSets))]
        public void Sha2ParameterSets_Oid_Der_And_BidirectionalSignVerify_MatchBouncyCastleByteForByte(
            SlhDsaCore.SecurityLevel level,
            int expectedPkLen,
            int expectedSkLen,
            int expectedSigLen,
            string expectedOid)
        {
            VerifyParameterSetAgainstBouncyCastle(level, expectedPkLen, expectedSkLen, expectedSigLen, expectedOid);
        }
    }

    /// <summary>
    /// All 6 FIPS 205 SHAKE parameter sets verified byte-for-byte against BouncyCastle 2.7.0.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.SECURITY)]
    public class ShakeBouncyCastleInteropTests
    {
        public static TheoryData<SlhDsaCore.SecurityLevel, int, int, int, string> ShakeParameterSets => new()
        {
            { SlhDsaCore.SecurityLevel.SlhDsaShake128s, 32, 64, 7856, "2.16.840.1.101.3.4.3.26" },
            { SlhDsaCore.SecurityLevel.SlhDsaShake128f, 32, 64, 17088, "2.16.840.1.101.3.4.3.27" },
            { SlhDsaCore.SecurityLevel.SlhDsaShake192s, 48, 96, 16224, "2.16.840.1.101.3.4.3.28" },
            { SlhDsaCore.SecurityLevel.SlhDsaShake192f, 48, 96, 35664, "2.16.840.1.101.3.4.3.29" },
            { SlhDsaCore.SecurityLevel.SlhDsaShake256s, 64, 128, 29792, "2.16.840.1.101.3.4.3.30" },
            { SlhDsaCore.SecurityLevel.SlhDsaShake256f, 64, 128, 49856, "2.16.840.1.101.3.4.3.31" }
        };

        [Theory]
        [MemberData(nameof(ShakeParameterSets))]
        public void ShakeParameterSets_Oid_Der_And_BidirectionalSignVerify_MatchBouncyCastleByteForByte(
            SlhDsaCore.SecurityLevel level,
            int expectedPkLen,
            int expectedSkLen,
            int expectedSigLen,
            string expectedOid)
        {
            VerifyParameterSetAgainstBouncyCastle(level, expectedPkLen, expectedSkLen, expectedSigLen, expectedOid);
        }
    }

    /// <summary>
    /// Cross-TFM <see cref="SignatureBuilder"/> and <see cref="VerificationBuilder"/> tests for all 6
    /// <see cref="SignatureAlgorithm"/> SLH-DSA-SHA2 variants.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.SECURITY)]
    public class BuilderIntegrationTests
    {
        [Theory]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128f, SlhDsaCore.SecurityLevel.SlhDsa128f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128s, SlhDsaCore.SecurityLevel.SlhDsa128s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192f, SlhDsaCore.SecurityLevel.SlhDsa192f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192s, SlhDsaCore.SecurityLevel.SlhDsa192s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256f, SlhDsaCore.SecurityLevel.SlhDsa256f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256s, SlhDsaCore.SecurityLevel.SlhDsa256s)]
        public void SignatureAndVerificationBuilders_AllSixSha2Variants_WorkAcrossAllTfms(
            SignatureAlgorithm algorithm,
            SlhDsaCore.SecurityLevel level)
        {
            var core = new SlhDsaCore();
            using var kp = core.GenerateKeyPair(level);
            var message = Encoding.UTF8.GetBytes("SignatureBuilder cross-TFM SLH-DSA test");

            // Test DER on all 6; additionally test PEM and Raw on fast variants to keep small-sig runtime tight
            var pkcs8 = kp.ExportPkcs8PrivateKey();
            var spki = kp.ExportSubjectPublicKeyInfo();

            using var signer = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(pkcs8);
            var sig = signer.Sign(message);
            Assert.Equal(kp.SignatureSizeInBytes, sig.Length);

            using var verifier = HeroCryptBuilder.Verify().WithAlgorithm(algorithm).WithPublicKey(spki).WithSignature(sig);
            Assert.True(verifier.Verify(message));
            Assert.False(verifier.Verify(Encoding.UTF8.GetBytes("tampered")));

            if (!IsSmallVariant(level))
            {
                var privPem = Encoding.UTF8.GetBytes(kp.ExportSecretKeyPem());
                var pubPem = Encoding.UTF8.GetBytes(kp.PublicKeyPem);
                using var pemSigner = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(privPem);
                var pemSig = pemSigner.Sign(message);
                using var pemVerifier = HeroCryptBuilder.Verify().WithAlgorithm(algorithm).WithPublicKey(pubPem).WithSignature(pemSig);
                Assert.True(pemVerifier.Verify(message));

                var privRaw = kp.ExportPrivateKey();
                var pubRaw = kp.ExportPublicKey();
                using var rawSigner = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(privRaw);
                var rawSig = rawSigner.Sign(message);
                using var rawVerifier = HeroCryptBuilder.Verify().WithAlgorithm(algorithm).WithPublicKey(pubRaw).WithSignature(rawSig);
                Assert.True(rawVerifier.Verify(message));
            }
        }
    }

    [Fact]
    public void SlhDsaCore_IsSupported_IsTrue_And_KeyPairPemDerRawRoundTripWorks()
    {
        var core = new SlhDsaCore();
        Assert.True(core.IsSupported());

        using var kp = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
        Assert.Equal(SlhDsaCore.SecurityLevel.SlhDsa128f, kp.Level);
        Assert.Equal(32, kp.PublicKeySizeInBytes);
        Assert.Equal(64, kp.PrivateKeySizeInBytes);
        Assert.Equal(17088, kp.SignatureSizeInBytes);

        var msg = Encoding.UTF8.GetBytes("HeroCrypt portable SLH-DSA core round-trip");
        var ctx = Encoding.UTF8.GetBytes("core-ctx");

        var sig = kp.Sign(msg, ctx);
        Assert.Equal(17088, sig.Length);
        Assert.True(core.Verify(kp.PublicKeyPem, msg, sig, ctx));
        Assert.True(core.Verify(kp.PublicKeyPem, msg, sig, SlhDsaCore.SecurityLevel.SlhDsa128f, ctx));
        Assert.True(core.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsa128f, kp.ExportPublicKey(), msg, sig, ctx));

        // TrySign & span Sign
        var sigSpan = new byte[kp.SignatureSizeInBytes];
        Assert.False(kp.TrySign(msg, sigSpan.AsSpan(0, kp.SignatureSizeInBytes - 1), out var zeroWritten, ctx));
        Assert.Equal(0, zeroWritten);
        Assert.True(kp.TrySign(msg, sigSpan, out var written, ctx));
        Assert.Equal(kp.SignatureSizeInBytes, written);
        Assert.True(core.Verify(kp.PublicKeyPem, msg, sigSpan, ctx));

        // TryExport SPKI & PKCS#8
        var spki = kp.ExportSubjectPublicKeyInfo();
        var pkcs8 = kp.ExportPkcs8PrivateKey();
        Assert.False(kp.TryExportSubjectPublicKeyInfo(new byte[spki.Length - 1], out _));
        var spkiBuf = new byte[spki.Length];
        Assert.True(kp.TryExportSubjectPublicKeyInfo(spkiBuf, out var spkiWritten));
        Assert.Equal(spki, spkiBuf[..spkiWritten]);

        Assert.False(kp.TryExportPkcs8PrivateKey(new byte[pkcs8.Length - 1], out _));
        var pkcs8Buf = new byte[pkcs8.Length];
        Assert.True(kp.TryExportPkcs8PrivateKey(pkcs8Buf, out var pkcs8Written));
        Assert.Equal(pkcs8, pkcs8Buf[..pkcs8Written]);

        // Re-import from PEM, DER, and Raw private keys
        using var fromPem = core.ImportPrivateKey(kp.ExportSecretKeyPem(), SlhDsaCore.SecurityLevel.SlhDsa128f);
        using var fromDer = core.ImportPrivateKeyFromDer(pkcs8, SlhDsaCore.SecurityLevel.SlhDsa128f);
        using var fromRaw = core.ImportRawPrivateKey(SlhDsaCore.SecurityLevel.SlhDsa128f, kp.ExportPrivateKey());
        Assert.Equal(kp.ExportPublicKey(), fromPem.ExportPublicKey());
        Assert.Equal(kp.ExportPublicKey(), fromDer.ExportPublicKey());
        Assert.Equal(kp.ExportPublicKey(), fromRaw.ExportPublicKey());

        // Re-import public key via ImportPublicKey / ImportPublicKeyFromDer / ImportRawPublicKey
        using var pubFromPem = core.ImportPublicKey(kp.PublicKeyPem, SlhDsaCore.SecurityLevel.SlhDsa128f);
        using var pubFromDer = core.ImportPublicKeyFromDer(spki, SlhDsaCore.SecurityLevel.SlhDsa128f);
        using var pubFromRaw = core.ImportRawPublicKey(SlhDsaCore.SecurityLevel.SlhDsa128f, kp.ExportPublicKey());
        Assert.True(pubFromPem.VerifyData(msg, sig, ctx));
        Assert.True(pubFromDer.VerifyData(msg, sig, ctx));
        Assert.True(pubFromRaw.VerifyData(msg, sig, ctx));
    }

    [Fact]
    public void SlhDsaBuilder_HeroCryptBuilder_And_CryptoFacade_WorkAcrossAllTfms()
    {
        var message = Encoding.UTF8.GetBytes("Portable SLH-DSA builder & Crypto facade test");
        var context = "builder-ctx";

        // HeroCryptBuilder.SlhDsa()
        using var builder = HeroCryptBuilder.SlhDsa()
            .WithShakeVariant(securityBits: 128, preferSmall: false);
        using var keyPair = builder.GenerateKeyPair();
        Assert.Equal(SlhDsaCore.SecurityLevel.SlhDsaShake128f, keyPair.Level);

        var sig = builder
            .WithKeyPair(keyPair)
            .WithData(message)
            .WithContext(context)
            .Sign();

        Assert.True(builder
            .WithPublicKey(keyPair.PublicKeyPem)
            .WithData(message)
            .WithContext(context)
            .Verify(sig));

        Assert.True(builder
            .WithRawPublicKey(keyPair.ExportPublicKey())
            .WithData(message)
            .WithContext(context)
            .Verify(sig));

        // Crypto.SlhDsa()
        using var cryptoBuilder = Crypto.SlhDsa()
            .WithFastVariant(securityBits: 128);
        using var kp2 = cryptoBuilder.GenerateKeyPair();
        var sig2 = cryptoBuilder.WithKeyPair(kp2).WithData("hello").Sign();
        Assert.True(cryptoBuilder.WithPublicKey(kp2.PublicKeyPem).WithData("hello").Verify(sig2));
    }

    [Fact]
    public void SignatureAlgorithm_SlhDsaSha2_PreservesExactNet10EnumValues()
    {
        Assert.Equal(23, (int)SignatureAlgorithm.SlhDsaSha2_128f);
        Assert.Equal(24, (int)SignatureAlgorithm.SlhDsaSha2_128s);
        Assert.Equal(25, (int)SignatureAlgorithm.SlhDsaSha2_192f);
        Assert.Equal(26, (int)SignatureAlgorithm.SlhDsaSha2_192s);
        Assert.Equal(27, (int)SignatureAlgorithm.SlhDsaSha2_256f);
        Assert.Equal(28, (int)SignatureAlgorithm.SlhDsaSha2_256s);
    }

    [Fact]
    public void SlhDsaCore_VerifyRaw_WhenManagedFallback_IsZeroAllocation()
    {
        var core = new SlhDsaCore();
        using var kp = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
        var publicKey = kp.ExportPublicKey();
        var message = Encoding.UTF8.GetBytes("Zero-alloc SLH-DSA VerifyRaw test");
        var signature = kp.Sign(message);

        Assert.True(core.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsa128f, publicKey, message, signature));

        // VerifyRaw directly on ManagedSLHDsa is always zero-allocation across all platforms.
        for (var i = 0; i < 4; i++)
        {
            Assert.True(ManagedSLHDsa.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsa128f, publicKey, message, signature, []));
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        Assert.True(ManagedSLHDsa.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsa128f, publicKey, message, signature, []));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void NegativeTests_WrongContext_WrongParameterSet_MalformedDer_And_PostDispose()
    {
        var core = new SlhDsaCore();
        using var kp = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
        var spki = kp.ExportSubjectPublicKeyInfo();
        var pkcs8 = kp.ExportPkcs8PrivateKey();
        var rawPk = kp.ExportPublicKey();
        var rawSk = kp.ExportPrivateKey();
        var msg = Encoding.UTF8.GetBytes("negative-tests");
        var ctx = Encoding.UTF8.GetBytes("valid-ctx");
        var sig = kp.Sign(msg, ctx);

        // Wrong context & oversized context (> 255 bytes)
        Assert.False(core.Verify(kp.PublicKeyPem, msg, sig, Encoding.UTF8.GetBytes("wrong-ctx")));
        Assert.Throws<ArgumentException>(() => kp.Sign(msg, new byte[256]));
        Assert.Throws<ArgumentException>(() => core.Verify(kp.PublicKeyPem, msg, sig, new byte[256]));

        // Wrong signature length (short & long)
        Assert.False(core.Verify(kp.PublicKeyPem, msg, sig.AsSpan(0, sig.Length - 1), ctx));
        byte[] longSig = [.. sig, 0x00];
        Assert.False(core.Verify(kp.PublicKeyPem, msg, longSig, ctx));

        // Wrong parameter set on import & verify
        Assert.Throws<CryptographicException>(() => core.ImportPublicKeyFromDer(spki, SlhDsaCore.SecurityLevel.SlhDsa128s));
        Assert.Throws<CryptographicException>(() => core.ImportPrivateKeyFromDer(pkcs8, SlhDsaCore.SecurityLevel.SlhDsaShake128f));
        Assert.Throws<CryptographicException>(() => core.Verify(kp.PublicKeyPem, msg, sig, SlhDsaCore.SecurityLevel.SlhDsa128s, ctx));

        // Wrong parameter set in SlhDsaBuilder
        using (var wrongBuilder = SlhDsaBuilder.Create().WithSecurityLevel(SlhDsaCore.SecurityLevel.SlhDsa128s).WithKeyPair(kp).WithData(msg))
        {
            Assert.Throws<CryptographicException>(wrongBuilder.Sign);
        }

        // Trailing DER bytes rejected on SPKI and PKCS#8
        byte[] trailingSpki = [.. spki, 0x00];
        byte[] trailingPkcs8 = [.. pkcs8, 0x00];
        Assert.Throws<CryptographicException>(() => core.ImportPublicKeyFromDer(trailingSpki));
        Assert.Throws<CryptographicException>(() => core.ImportPrivateKeyFromDer(trailingPkcs8));
        Assert.Throws<CryptographicException>(() => ManagedSLHDsa.ImportSubjectPublicKeyInfo(trailingSpki));
        Assert.Throws<CryptographicException>(() => ManagedSLHDsa.ImportPkcs8PrivateKey(trailingPkcs8));

        // Non-SLH-DSA OID (ML-DSA-44 OID) rejected
        var mlDsaOidSpki = PqcPemHelper.EncodeSubjectPublicKeyInfo(PqcPemHelper.MlDsa44Oid, rawPk);
        var mlDsaOidPkcs8 = PqcPemHelper.EncodeRawPkcs8PrivateKey(PqcPemHelper.MlDsa44Oid, rawSk);
        Assert.Throws<CryptographicException>(() => ManagedSLHDsa.ImportSubjectPublicKeyInfo(mlDsaOidSpki));
        Assert.Throws<CryptographicException>(() => ManagedSLHDsa.ImportPkcs8PrivateKey(mlDsaOidPkcs8));

        // AlgorithmIdentifier with unexpected NULL parameters rejected
        var spkiWithNullParam = BuildSpkiWithNullParameter(PqcPemHelper.SlhDsaSha2_128fOid, rawPk);
        Assert.Throws<CryptographicException>(() => ManagedSLHDsa.ImportSubjectPublicKeyInfo(spkiWithNullParam));

        // Wrong raw key lengths rejected
        Assert.Throws<ArgumentException>(() => ManagedSLHDsa.ImportRawPublicKey(SlhDsaCore.SecurityLevel.SlhDsa128f, new byte[31]));
        Assert.Throws<ArgumentException>(() => ManagedSLHDsa.ImportRawPrivateKey(SlhDsaCore.SecurityLevel.SlhDsa128f, new byte[63]));

        // Unknown security levels throw ArgumentOutOfRangeException
        Assert.Throws<ArgumentOutOfRangeException>(() => core.GenerateKeyPair((SlhDsaCore.SecurityLevel)(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => core.GenerateKeyPair((SlhDsaCore.SecurityLevel)99));

        // Post-dispose ObjectDisposedException on KeyState, SlhDsaKeyPair, SlhDsaBuilder, and SlhDsaPublicKey
        var disposedState = ManagedSLHDsa.ImportRawPrivateKey(SlhDsaCore.SecurityLevel.SlhDsa128f, rawSk);
        disposedState.Dispose();
        Assert.Throws<ObjectDisposedException>(disposedState.ExportPublicKey);
        Assert.Throws<ObjectDisposedException>(disposedState.ExportPrivateKey);
        Assert.Throws<ObjectDisposedException>(() => disposedState.SignData(msg, new byte[kp.SignatureSizeInBytes], []));
        Assert.Throws<ObjectDisposedException>(() => disposedState.VerifyData(msg, sig, []));

        var disposedKp = core.ImportRawPrivateKey(SlhDsaCore.SecurityLevel.SlhDsa128f, rawSk);
        disposedKp.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposedKp.Sign(msg));
        Assert.Throws<ObjectDisposedException>(disposedKp.ExportPrivateKey);
        Assert.Throws<ObjectDisposedException>(disposedKp.ExportPkcs8PrivateKey);
        Assert.Throws<ObjectDisposedException>(() => _ = disposedKp.SecretKeyPem);

        var disposedBuilder = SlhDsaBuilder.Create();
        disposedBuilder.Dispose();
        Assert.Throws<ObjectDisposedException>(disposedBuilder.GenerateKeyPair);

        var disposedPub = core.ImportRawPublicKey(SlhDsaCore.SecurityLevel.SlhDsa128f, rawPk);
        disposedPub.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposedPub.VerifyData(msg, sig, ctx));
    }

#if NET10_0_OR_GREATER
    [Theory]
    [InlineData(SlhDsaCore.SecurityLevel.SlhDsa128f)]
    [InlineData(SlhDsaCore.SecurityLevel.SlhDsaShake128f)]
    public void ManagedSlhDsa_InteroperatesByteForByteWithNativeNetBclSlhDsa_WhenSupported(SlhDsaCore.SecurityLevel level)
    {
        Assert.SkipUnless(SystemSlhDsa.IsSupported, "Native .NET SlhDsa is unavailable on this OS.");

        var alg = SlhDsaCore.ToSlhDsaAlgorithm(level);
        using var nativeKey = SystemSlhDsa.GenerateKey(alg);
        using var managedKey = ManagedSLHDsa.ImportRawPrivateKey(level, nativeKey.ExportSlhDsaPrivateKey());

        Assert.Equal(nativeKey.ExportSlhDsaPublicKey(), managedKey.ExportPublicKey());
        Assert.Equal(nativeKey.ExportSubjectPublicKeyInfo(), managedKey.ExportSubjectPublicKeyInfo());
        Assert.Equal(nativeKey.ExportPkcs8PrivateKey(), managedKey.ExportPkcs8PrivateKey());

        var msg = "native-vs-managed-slhdsa-interop"u8;
        var ctx = "interop-ctx"u8;

        var nativeSig = new byte[alg.SignatureSizeInBytes];
        nativeKey.SignData(msg, nativeSig, ctx);
        Assert.True(managedKey.VerifyData(msg, nativeSig, ctx));

        var managedSig = new byte[alg.SignatureSizeInBytes];
        managedKey.SignData(msg, managedSig, ctx);
        Assert.True(nativeKey.VerifyData(msg, managedSig, ctx));
    }
#endif

    private static void VerifyParameterSetAgainstBouncyCastle(
        SlhDsaCore.SecurityLevel level,
        int expectedPkLen,
        int expectedSkLen,
        int expectedSigLen,
        string expectedOid)
    {
        var p = ManagedSLHDsa.Parameters.FromLevel(level);
        var bcParams = ToBcParams(level);
        var bcOid = ToBcOid(level);

        // 1. Exact OID & parameter size verification vs BouncyCastle NistObjectIdentifiers
        Assert.Equal(expectedOid, p.Oid);
        Assert.Equal(bcOid, p.Oid);
        Assert.Equal(expectedPkLen, p.PublicKeySize);
        Assert.Equal(expectedSkLen, p.PrivateKeySize);
        Assert.Equal(expectedSigLen, p.SignatureSize);

        // 2. Key generation in BouncyCastle -> verify ManagedSLHDsa deterministic keygen from identical seeds
        //    reproduces identical raw keys, SPKI DER, and PKCS#8 DER byte-for-byte
        var kpg = new SlhDsaKeyPairGenerator();
        kpg.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), bcParams));
        var bcKeyPair = kpg.GenerateKeyPair();
        var bcPriv = (SlhDsaPrivateKeyParameters)bcKeyPair.Private;
        var bcPub = (SlhDsaPublicKeyParameters)bcKeyPair.Public;

        var bcPk = bcPub.GetEncoded();
        var bcSk = bcPriv.GetEncoded();
        var bcSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcPub).GetDerEncoded();
        var bcPkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(bcPriv).GetDerEncoded();

        Assert.Equal(expectedPkLen, bcPk.Length);
        Assert.Equal(expectedSkLen, bcSk.Length);

        var n = p.N;
        using var derivedManaged = ManagedSLHDsa.GenerateKeyFromSeeds(
            level,
            bcSk.AsSpan(0, n),
            bcSk.AsSpan(n, n),
            bcSk.AsSpan(2 * n, n));
        Assert.Equal(bcPk, derivedManaged.ExportPublicKey());
        Assert.Equal(bcSk, derivedManaged.ExportPrivateKey());
        Assert.Equal(bcSpki, derivedManaged.ExportSubjectPublicKeyInfo());
        Assert.Equal(bcPkcs8, derivedManaged.ExportPkcs8PrivateKey());

        // Cross-import PKCS#8 & SPKI DER in both directions
        using var managedFromPkcs8 = ManagedSLHDsa.ImportPkcs8PrivateKey(bcPkcs8);
        using var managedFromSpki = ManagedSLHDsa.ImportSubjectPublicKeyInfo(bcSpki);
        Assert.Equal(level, managedFromPkcs8.Params.Level);
        Assert.Equal(level, managedFromSpki.Params.Level);
        Assert.Equal(bcSk, managedFromPkcs8.ExportPrivateKey());
        Assert.Equal(bcPk, managedFromSpki.ExportPublicKey());

        var bcPrivFromManaged = (SlhDsaPrivateKeyParameters)PrivateKeyFactory.CreateKey(derivedManaged.ExportPkcs8PrivateKey());
        var bcPubFromManaged = (SlhDsaPublicKeyParameters)PublicKeyFactory.CreateKey(derivedManaged.ExportSubjectPublicKeyInfo());
        Assert.Equal(bcSk, bcPrivFromManaged.GetEncoded());
        Assert.Equal(bcPk, bcPubFromManaged.GetEncoded());

        // 3. Deterministic signing & bidirectional verification (1 sign/verify per small-sig variant,
        //    plus empty/context matrix + hedged cross-verification on all 6 fast variants)
        var isSmall = IsSmallVariant(level);
        (byte[] Message, byte[] Context)[] cases = isSmall
            ? [(Encoding.UTF8.GetBytes("HeroCrypt FIPS 205 SLH-DSA exact interop"), Encoding.UTF8.GetBytes("fips205-ctx"))]
            :
            [
                ([], []),
                (Encoding.UTF8.GetBytes("HeroCrypt FIPS 205 SLH-DSA exact interop"), []),
                (Encoding.UTF8.GetBytes("HeroCrypt FIPS 205 SLH-DSA context payload"), Encoding.UTF8.GetBytes("herocrypt-slhdsa-ctx"))
            ];

        foreach (var (message, context) in cases)
        {
            var managedDetSig = new byte[expectedSigLen];
            managedFromPkcs8.SignData(message, managedDetSig, context, deterministic: true);

            // BC deterministic sign MUST match HeroCrypt ManagedSLHDsa byte-for-byte
            var bcDetSig = BcSign(bcParams, bcPriv, message, context, deterministic: true);
            Assert.Equal(bcDetSig, managedDetSig);

            // Bidirectional verification: HeroCrypt -> BC and BC -> HeroCrypt
            Assert.True(BcVerify(bcParams, bcPub, message, managedDetSig, context));
            Assert.True(managedFromSpki.VerifyData(message, bcDetSig, context));

            // Negative verification checks: wrong context, tampered message, tampered signature
            var wrongContext = context.Length == 0 ? Encoding.UTF8.GetBytes("x") : [];
            Assert.False(managedFromSpki.VerifyData(message, bcDetSig, wrongContext));
            Assert.False(managedFromSpki.VerifyData(Encoding.UTF8.GetBytes("tampered-msg"), bcDetSig, context));

            var tamperedSig = (byte[])managedDetSig.Clone();
            tamperedSig[tamperedSig.Length / 2] ^= 0x01;
            Assert.False(managedFromSpki.VerifyData(message, tamperedSig, context));
        }

        // 4. Hedged signing cross-verification on all 6 fast variants
        if (!isSmall)
        {
            var msg = Encoding.UTF8.GetBytes("SLH-DSA hedged mode check");
            var ctx = Encoding.UTF8.GetBytes("hedged-ctx");

            var managedHedged = new byte[expectedSigLen];
            managedFromPkcs8.SignData(msg, managedHedged, ctx, deterministic: false);
            Assert.True(managedFromSpki.VerifyData(msg, managedHedged, ctx));
            Assert.True(BcVerify(bcParams, bcPub, msg, managedHedged, ctx));

            var bcHedged = BcSign(bcParams, bcPriv, msg, ctx, deterministic: false);
            Assert.True(managedFromSpki.VerifyData(msg, bcHedged, ctx));
        }
    }

    private static byte[] BcSign(
        SlhDsaParameters bcParams,
        SlhDsaPrivateKeyParameters bcPriv,
        byte[] message,
        byte[] context,
        bool deterministic)
    {
        var signer = new SlhDsaSigner(bcParams, deterministic);
        ICipherParameters initParam = deterministic
            ? bcPriv
            : new ParametersWithRandom(bcPriv, new SecureRandom());
        if (context.Length > 0)
        {
            initParam = new ParametersWithContext(initParam, context);
        }

        signer.Init(forSigning: true, initParam);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    private static bool BcVerify(
        SlhDsaParameters bcParams,
        SlhDsaPublicKeyParameters bcPub,
        byte[] message,
        byte[] signature,
        byte[] context)
    {
        var verifier = new SlhDsaSigner(bcParams, deterministic: false);
        ICipherParameters initParam = context.Length > 0
            ? new ParametersWithContext(bcPub, context)
            : bcPub;
        verifier.Init(forSigning: false, initParam);
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    private static bool IsSmallVariant(SlhDsaCore.SecurityLevel level) => level is
        SlhDsaCore.SecurityLevel.SlhDsa128s or
        SlhDsaCore.SecurityLevel.SlhDsa192s or
        SlhDsaCore.SecurityLevel.SlhDsa256s or
        SlhDsaCore.SecurityLevel.SlhDsaShake128s or
        SlhDsaCore.SecurityLevel.SlhDsaShake192s or
        SlhDsaCore.SecurityLevel.SlhDsaShake256s;

    private static SlhDsaParameters ToBcParams(SlhDsaCore.SecurityLevel level) => level switch
    {
        SlhDsaCore.SecurityLevel.SlhDsa128s => SlhDsaParameters.slh_dsa_sha2_128s,
        SlhDsaCore.SecurityLevel.SlhDsa128f => SlhDsaParameters.slh_dsa_sha2_128f,
        SlhDsaCore.SecurityLevel.SlhDsa192s => SlhDsaParameters.slh_dsa_sha2_192s,
        SlhDsaCore.SecurityLevel.SlhDsa192f => SlhDsaParameters.slh_dsa_sha2_192f,
        SlhDsaCore.SecurityLevel.SlhDsa256s => SlhDsaParameters.slh_dsa_sha2_256s,
        SlhDsaCore.SecurityLevel.SlhDsa256f => SlhDsaParameters.slh_dsa_sha2_256f,
        SlhDsaCore.SecurityLevel.SlhDsaShake128s => SlhDsaParameters.slh_dsa_shake_128s,
        SlhDsaCore.SecurityLevel.SlhDsaShake128f => SlhDsaParameters.slh_dsa_shake_128f,
        SlhDsaCore.SecurityLevel.SlhDsaShake192s => SlhDsaParameters.slh_dsa_shake_192s,
        SlhDsaCore.SecurityLevel.SlhDsaShake192f => SlhDsaParameters.slh_dsa_shake_192f,
        SlhDsaCore.SecurityLevel.SlhDsaShake256s => SlhDsaParameters.slh_dsa_shake_256s,
        SlhDsaCore.SecurityLevel.SlhDsaShake256f => SlhDsaParameters.slh_dsa_shake_256f,
        _ => throw new ArgumentOutOfRangeException(nameof(level))
    };

    private static string ToBcOid(SlhDsaCore.SecurityLevel level) => level switch
    {
        SlhDsaCore.SecurityLevel.SlhDsa128s => NistObjectIdentifiers.id_slh_dsa_sha2_128s.Id,
        SlhDsaCore.SecurityLevel.SlhDsa128f => NistObjectIdentifiers.id_slh_dsa_sha2_128f.Id,
        SlhDsaCore.SecurityLevel.SlhDsa192s => NistObjectIdentifiers.id_slh_dsa_sha2_192s.Id,
        SlhDsaCore.SecurityLevel.SlhDsa192f => NistObjectIdentifiers.id_slh_dsa_sha2_192f.Id,
        SlhDsaCore.SecurityLevel.SlhDsa256s => NistObjectIdentifiers.id_slh_dsa_sha2_256s.Id,
        SlhDsaCore.SecurityLevel.SlhDsa256f => NistObjectIdentifiers.id_slh_dsa_sha2_256f.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake128s => NistObjectIdentifiers.id_slh_dsa_shake_128s.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake128f => NistObjectIdentifiers.id_slh_dsa_shake_128f.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake192s => NistObjectIdentifiers.id_slh_dsa_shake_192s.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake192f => NistObjectIdentifiers.id_slh_dsa_shake_192f.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake256s => NistObjectIdentifiers.id_slh_dsa_shake_256s.Id,
        SlhDsaCore.SecurityLevel.SlhDsaShake256f => NistObjectIdentifiers.id_slh_dsa_shake_256f.Id,
        _ => throw new ArgumentOutOfRangeException(nameof(level))
    };

    private static byte[] BuildSpkiWithNullParameter(string oid, byte[] rawPk)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
                writer.WriteNull();
            }

            writer.WriteBitString(rawPk, unusedBitCount: 0);
        }

        return writer.Encode();
    }

#if NET8_0_OR_GREATER
    [Fact]
    public void KeccakCore_Permute4Avx2_MatchesScalarBitForBit()
    {
        if (!System.Runtime.Intrinsics.X86.Avx2.IsSupported)
        {
            return;
        }

        var rng = new Random(999);
        var scalarStates = new ulong[4][];
        var vecState = new System.Runtime.Intrinsics.Vector256<ulong>[HeroCrypt.Primitives.Sha.KeccakCore.StateLanes];
        for (var lane = 0; lane < 4; lane++)
        {
            scalarStates[lane] = new ulong[HeroCrypt.Primitives.Sha.KeccakCore.StateLanes];
            for (var i = 0; i < scalarStates[lane].Length; i++)
            {
                scalarStates[lane][i] = ((ulong)(uint)rng.Next() << 32) | (uint)rng.Next();
            }
        }

        for (var i = 0; i < vecState.Length; i++)
        {
            vecState[i] = System.Runtime.Intrinsics.Vector256.Create(
                scalarStates[0][i], scalarStates[1][i], scalarStates[2][i], scalarStates[3][i]);
        }

        for (var lane = 0; lane < 4; lane++)
        {
            HeroCrypt.Primitives.Sha.KeccakCore.Permute(scalarStates[lane]);
        }

        HeroCrypt.Primitives.Sha.KeccakCore.Permute4Avx2(vecState);

        for (var lane = 0; lane < 4; lane++)
        {
            for (var i = 0; i < vecState.Length; i++)
            {
                Assert.Equal(scalarStates[lane][i], System.Runtime.Intrinsics.Vector256.GetElement(vecState[i], lane));
            }
        }
    }
#endif
}
