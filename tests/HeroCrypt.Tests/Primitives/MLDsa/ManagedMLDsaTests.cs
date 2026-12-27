using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.MLDsa;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Tests.Primitives.MLDsa;

/// <summary>
/// Byte-for-byte interoperability and FIPS 204 compliance tests for <see cref="ManagedMLDsa"/>
/// against BouncyCastle 2.7.0 and native .NET <c>MLDsa</c>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class ManagedMLDsaTests
{
    public static TheoryData<MLDsaCore.SecurityLevel, int, int, int> AllLevels => new()
    {
        { MLDsaCore.SecurityLevel.MLDsa44, 1312, 2560, 2420 },
        { MLDsaCore.SecurityLevel.MLDsa65, 1952, 4032, 3309 },
        { MLDsaCore.SecurityLevel.MLDsa87, 2592, 4896, 4627 }
    };

    [Theory]
    [MemberData(nameof(AllLevels))]
    public void KeyGen_DeterministicAndHedgedSign_Verify_MatchBouncyCastleByteForByte(
        MLDsaCore.SecurityLevel level,
        int expectedPkLen,
        int expectedSkLen,
        int expectedSigLen)
    {
        var bcParams = ToBcParams(level);
        var seed = DeterministicBytes(32, (byte)((int)level + 41));

        // 1. KeyGen from identical 32-byte seed must match BouncyCastle byte-for-byte
        using var managedKey = ManagedMLDsa.ImportPrivateSeed(level, seed);
        var managedPk = managedKey.ExportPublicKey();
        var managedSk = managedKey.ExportPrivateKey();
        var managedSpki = managedKey.ExportSubjectPublicKeyInfo();
        var managedPkcs8 = managedKey.ExportPkcs8PrivateKey();

        Assert.Equal(expectedPkLen, managedPk.Length);
        Assert.Equal(expectedSkLen, managedSk.Length);

        var bcPriv = MLDsaPrivateKeyParameters.FromSeed(bcParams, seed);
        var bcPub = bcPriv.GetPublicKey();
        var bcPk = bcPub.GetEncoded();
        var bcSk = bcPriv.GetEncoded();
        var bcSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcPub).GetDerEncoded();
        var bcPkcs8Seed = PrivateKeyInfoFactory.CreatePrivateKeyInfo(
            bcPriv.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.SeedOnly)).GetDerEncoded();
        var bcPkcs8Expanded = PrivateKeyInfoFactory.CreatePrivateKeyInfo(
            bcPriv.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly)).GetDerEncoded();

        Assert.Equal(bcPk, managedPk);
        Assert.Equal(bcSk, managedSk);
        Assert.Equal(bcSpki, managedSpki);
        Assert.Equal(bcPkcs8Seed, managedPkcs8);

        // 2. SPKI & PKCS#8 cross-import with BouncyCastle
        var bcPubFromManaged = (MLDsaPublicKeyParameters)PublicKeyFactory.CreateKey(managedSpki);
        Assert.Equal(managedPk, bcPubFromManaged.GetEncoded());

        var bcPrivFromManaged = (MLDsaPrivateKeyParameters)PrivateKeyFactory.CreateKey(managedPkcs8);
        Assert.Equal(managedSk, bcPrivFromManaged.GetEncoded());

        using var managedFromBcSpki = ManagedMLDsa.ImportSubjectPublicKeyInfo(bcSpki);
        Assert.Equal(bcPk, managedFromBcSpki.ExportPublicKey());

        using var managedFromBcSeed = ManagedMLDsa.ImportPkcs8PrivateKey(bcPkcs8Seed);
        Assert.Equal(bcSk, managedFromBcSeed.ExportPrivateKey());
        Assert.Equal(seed, managedFromBcSeed.ExportPrivateSeed());

        using var managedFromBcExpanded = ManagedMLDsa.ImportPkcs8PrivateKey(bcPkcs8Expanded);
        Assert.Equal(bcPk, managedFromBcExpanded.ExportPublicKey());
        Assert.Equal(bcSk, managedFromBcExpanded.ExportPrivateKey());
        Assert.Throws<CryptographicException>(managedFromBcExpanded.ExportPrivateSeed);

        // 3. Deterministic signing MUST match BouncyCastle byte-for-byte (empty msg, normal msg, with context)
        (byte[] Message, byte[] Context)[] cases =
        [
            ([], []),
            (Encoding.UTF8.GetBytes("HeroCrypt FIPS 204 ML-DSA exact deterministic verification"), []),
            (Encoding.UTF8.GetBytes("eyJhbGciOiJNTC1EU0EtNjUifQ.payload"), Encoding.UTF8.GetBytes("sd-jwt-kb"))
        ];

        foreach (var (message, context) in cases)
        {
            var managedDetSig = new byte[expectedSigLen];
            managedKey.SignData(message, managedDetSig, context, deterministic: true);

            var bcDetSigner = new MLDsaSigner(bcParams, deterministic: true);
            if (context.Length > 0)
            {
                bcDetSigner.Init(forSigning: true, new ParametersWithContext(bcPriv, context));
            }
            else
            {
                bcDetSigner.Init(forSigning: true, bcPriv);
            }

            bcDetSigner.BlockUpdate(message, 0, message.Length);
            var bcDetSig = bcDetSigner.GenerateSignature();

            Assert.Equal(bcDetSig, managedDetSig);
            Assert.True(managedFromBcSpki.VerifyData(message, bcDetSig, context));

            // 4. Hedged signing cross-verifies in both directions
            var managedHedgedSig = new byte[expectedSigLen];
            managedKey.SignData(message, managedHedgedSig, context, deterministic: false);
            Assert.True(managedKey.VerifyData(message, managedHedgedSig, context));

            var bcVerifier = new MLDsaSigner(bcParams, deterministic: false);
            if (context.Length > 0)
            {
                bcVerifier.Init(forSigning: false, new ParametersWithContext(bcPub, context));
            }
            else
            {
                bcVerifier.Init(forSigning: false, bcPub);
            }

            bcVerifier.BlockUpdate(message, 0, message.Length);
            Assert.True(bcVerifier.VerifySignature(managedHedgedSig));

            var bcHedgedSigner = new MLDsaSigner(bcParams, deterministic: false);
            if (context.Length > 0)
            {
                bcHedgedSigner.Init(forSigning: true, new ParametersWithContext(new ParametersWithRandom(bcPriv, new SecureRandom()), context));
            }
            else
            {
                bcHedgedSigner.Init(forSigning: true, new ParametersWithRandom(bcPriv, new SecureRandom()));
            }

            bcHedgedSigner.BlockUpdate(message, 0, message.Length);
            var bcHedgedSig = bcHedgedSigner.GenerateSignature();
            Assert.True(managedKey.VerifyData(message, bcHedgedSig, context));
        }
    }

    [Theory]
    [MemberData(nameof(AllLevels))]
    public void Verify_RejectsMalformedHintsNormAndTampering_AndRawSkValidation(
        MLDsaCore.SecurityLevel level,
        int expectedPkLen,
        int expectedSkLen,
        int expectedSigLen)
    {
        var p = ManagedMLDsa.Parameters.FromLevel(level);
        using var key = ManagedMLDsa.GenerateKey(level);
        Assert.Equal(expectedPkLen, key.ExportPublicKey().Length);
        var message = "canonical-hint-check"u8.ToArray();
        var sig = new byte[expectedSigLen];
        key.SignData(message, sig, []);
        Assert.True(key.VerifyData(message, sig, []));

        // Non-zero trailing padding byte in hint section (when hint count < omega) must be rejected
        var hintOffset = p.CTildeSize + (p.L * p.ZPolyBytes);
        var badHintTrailing = (byte[])sig.Clone();
        var usedHints = badHintTrailing[hintOffset + p.Omega + p.K - 1];
        if (usedHints < p.Omega)
        {
            badHintTrailing[hintOffset + p.Omega - 1] = 0x01;
            Assert.False(key.VerifyData(message, badHintTrailing, []));
        }

        // Hint count exceeding omega must be rejected
        var badHintLimit = (byte[])sig.Clone();
        badHintLimit[hintOffset + p.Omega + p.K - 1] = (byte)(p.Omega + 1);
        Assert.False(key.VerifyData(message, badHintLimit, []));

        // Decreasing hint cumulative counts must be rejected
        var badHintDecreasing = (byte[])sig.Clone();
        badHintDecreasing[hintOffset + p.Omega] = 5;
        badHintDecreasing[hintOffset + p.Omega + 1] = 4;
        Assert.False(key.VerifyData(message, badHintDecreasing, []));

        // Wrong signature length returns false
        Assert.False(key.VerifyData(message, sig.AsSpan(0, expectedSigLen - 1), []));
        Assert.False(key.VerifyData(message, [.. sig, 0x00], []));

        // Tampered raw sk (tr or t0 corrupted) rejected on import
        var sk = key.ExportPrivateKey();
        Assert.Equal(expectedSkLen, sk.Length);
        var badTrSk = (byte[])sk.Clone();
        badTrSk[64] ^= 0x01;
        Assert.Throws<CryptographicException>(() => ManagedMLDsa.ImportRawPrivateKey(level, badTrSk));

        var badT0Sk = (byte[])sk.Clone();
        badT0Sk[^1] ^= 0x01;
        Assert.Throws<CryptographicException>(() => ManagedMLDsa.ImportRawPrivateKey(level, badT0Sk));

        // PKCS#8 "both" CHOICE succeeds when consistent and rejects mismatch
        var seed = key.ExportPrivateSeed();
        var bothDer = BuildPkcs8BothChoice(p.Oid, seed, sk);
        using (var importedBoth = ManagedMLDsa.ImportPkcs8PrivateKey(bothDer))
        {
            Assert.Equal(key.ExportPublicKey(), importedBoth.ExportPublicKey());
            Assert.Equal(seed, importedBoth.ExportPrivateSeed());
        }

        var mismatchedSk = (byte[])sk.Clone();
        mismatchedSk[32] ^= 0x01; // flip K
        Assert.Throws<CryptographicException>(() => ManagedMLDsa.ImportPkcs8PrivateKey(BuildPkcs8BothChoice(p.Oid, seed, mismatchedSk)));
    }

#if NET10_0_OR_GREATER
    [Theory]
    [MemberData(nameof(AllLevels))]
    public void ManagedMLDsa_InteroperatesByteForByteWithNativeNetBclMLDsa(
        MLDsaCore.SecurityLevel level,
        int expectedPkLen,
        int expectedSkLen,
        int expectedSigLen)
    {
        Assert.SkipUnless(SystemMLDsa.IsSupported, "Native .NET MLDsa is unavailable on this OS.");

        var algorithm = MLDsaCore.ToMLDsaAlgorithm(level);
        var seed = DeterministicBytes(32, (byte)((int)level + 77));

        using var nativeKey = SystemMLDsa.ImportMLDsaPrivateSeed(algorithm, seed);
        using var managedKey = ManagedMLDsa.ImportPrivateSeed(level, seed);

        Assert.Equal(expectedPkLen, managedKey.Params.PublicKeySize);
        Assert.Equal(expectedSkLen, managedKey.Params.PrivateKeySize);

        // Exact byte-for-byte match on pk, sk, SPKI DER, PKCS#8 DER
        Assert.Equal(nativeKey.ExportMLDsaPublicKey(), managedKey.ExportPublicKey());
        Assert.Equal(nativeKey.ExportMLDsaPrivateKey(), managedKey.ExportPrivateKey());
        Assert.Equal(nativeKey.ExportSubjectPublicKeyInfo(), managedKey.ExportSubjectPublicKeyInfo());
        Assert.Equal(nativeKey.ExportPkcs8PrivateKey(), managedKey.ExportPkcs8PrivateKey());

        var message = "cross-interop-native-and-managed-mldsa"u8;
        var context = "herocrypt-ctx"u8;

        // Native Sign -> Managed Verify
        var nativeSig = new byte[expectedSigLen];
        nativeKey.SignData(message, nativeSig, context);
        Assert.True(managedKey.VerifyData(message, nativeSig, context));
        Assert.False(managedKey.VerifyData(message, nativeSig, "wrong-ctx"u8));

        // Managed Sign -> Native Verify
        var managedSig = new byte[expectedSigLen];
        managedKey.SignData(message, managedSig, context);
        Assert.True(nativeKey.VerifyData(message, managedSig, context));
        Assert.False(nativeKey.VerifyData(message, managedSig, "wrong-ctx"u8));

        // External-mu: ManagedMLDsa SignMu over mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
        // must verify with native MLDsa.VerifyData(msg, sig, ctx) and ManagedMLDsa.VerifyMu
        var tr = HeroCrypt.Primitives.Sha.KeccakCore.Shake256(managedKey.ExportPublicKey(), 64);
        var mu = new byte[64];
        using (var sponge = HeroCrypt.Primitives.Sha.KeccakCore.CreateShake256())
        {
            sponge.Absorb(tr);
            sponge.AbsorbByte(0x00);
            sponge.AbsorbByte((byte)context.Length);
            sponge.Absorb(context);
            sponge.Absorb(message);
            sponge.Squeeze(mu);
        }

        var managedMuSig = new byte[expectedSigLen];
        managedKey.SignMu(mu, managedMuSig);
        Assert.True(managedKey.VerifyMu(mu, managedMuSig));
        Assert.True(nativeKey.VerifyData(message, managedMuSig, context));

        try
        {
            var nativeMuSig = new byte[expectedSigLen];
            nativeKey.SignMu(mu, nativeMuSig);
            Assert.True(managedKey.VerifyMu(mu, nativeMuSig));
            Assert.True(nativeKey.VerifyMu(mu, managedMuSig));
        }
        catch (PlatformNotSupportedException)
        {
            // Windows CNG does not expose external-mu ML-DSA signing/verification yet.
        }
    }
#endif

    private static MLDsaParameters ToBcParams(MLDsaCore.SecurityLevel level) => level switch
    {
        MLDsaCore.SecurityLevel.MLDsa44 => MLDsaParameters.ml_dsa_44,
        MLDsaCore.SecurityLevel.MLDsa65 => MLDsaParameters.ml_dsa_65,
        MLDsaCore.SecurityLevel.MLDsa87 => MLDsaParameters.ml_dsa_87,
        _ => throw new ArgumentOutOfRangeException(nameof(level))
    };

    private static byte[] BuildPkcs8BothChoice(string oid, byte[] seed, byte[] expanded)
    {
        var inner = new AsnWriter(AsnEncodingRules.DER);
        using (inner.PushSequence())
        {
            inner.WriteOctetString(seed);
            inner.WriteOctetString(expanded);
        }

        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteInteger(0);
            using (outer.PushSequence())
            {
                outer.WriteObjectIdentifier(oid);
            }

            outer.WriteOctetString(inner.Encode());
        }

        return outer.Encode();
    }

    private static byte[] DeterministicBytes(int length, byte seed)
    {
        var result = new byte[length];
        for (var i = 0; i < length; i++)
        {
            result[i] = (byte)((i * 43 + seed) & 0xFF);
        }

        return result;
    }
}
