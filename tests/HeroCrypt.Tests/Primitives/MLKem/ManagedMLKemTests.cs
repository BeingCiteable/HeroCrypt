using System.Formats.Asn1;
using System.Security.Cryptography;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.Sha;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
#if NET10_0_OR_GREATER
using SystemMLKem = System.Security.Cryptography.MLKem;
#endif

namespace HeroCrypt.Tests.Primitives.MLKem;

/// <summary>
/// Byte-for-byte interoperability and FIPS 203 compliance tests for <see cref="ManagedMLKem"/>
/// against BouncyCastle 2.7.0 and native .NET <c>MLKem</c>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class ManagedMLKemTests
{
    public static TheoryData<MLKemCore.SecurityLevel, int, int, int> AllLevels => new()
    {
        { MLKemCore.SecurityLevel.MLKem512, 800, 1632, 768 },
        { MLKemCore.SecurityLevel.MLKem768, 1184, 2400, 1088 },
        { MLKemCore.SecurityLevel.MLKem1024, 1568, 3168, 1568 }
    };

    [Theory]
    [MemberData(nameof(AllLevels))]
    public void KeyGenFromSeed_And_EncapsDecaps_MatchBouncyCastleByteForByte(
        MLKemCore.SecurityLevel level,
        int expectedEkLen,
        int expectedDkLen,
        int expectedCtLen)
    {
        var bcParams = ToBcParams(level);
        var seed = DeterministicBytes(64, (byte)((int)level + 17));

        // 1. KeyGen from identical 64-byte seed (d || z) must match BouncyCastle byte-for-byte
        using var managedKey = ManagedMLKem.ImportPrivateSeed(level, seed);
        var managedEk = managedKey.ExportEncapsulationKey();
        var managedDk = managedKey.ExportDecapsulationKey();
        var managedSpki = managedKey.ExportSubjectPublicKeyInfo();
        var managedPkcs8 = managedKey.ExportPkcs8PrivateKey();

        Assert.Equal(expectedEkLen, managedEk.Length);
        Assert.Equal(expectedDkLen, managedDk.Length);

        var bcPriv = MLKemPrivateKeyParameters.FromSeed(bcParams, seed);
        var bcPub = bcPriv.GetPublicKey();
        var bcEk = bcPub.GetEncoded();
        var bcDk = bcPriv.GetEncoded();
        var bcSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcPub).GetDerEncoded();
        var bcPkcs8Seed = PrivateKeyInfoFactory.CreatePrivateKeyInfo(
            bcPriv.WithPreferredFormat(MLKemPrivateKeyParameters.Format.SeedOnly)).GetDerEncoded();
        var bcPkcs8Expanded = PrivateKeyInfoFactory.CreatePrivateKeyInfo(
            bcPriv.WithPreferredFormat(MLKemPrivateKeyParameters.Format.EncodingOnly)).GetDerEncoded();

        Assert.Equal(bcEk, managedEk);
        Assert.Equal(bcDk, managedDk);
        Assert.Equal(bcSpki, managedSpki);
        Assert.Equal(bcPkcs8Seed, managedPkcs8);

        // 2. BouncyCastle imports ManagedMLKem SPKI & PKCS#8 DER cleanly
        var bcPubFromManagedSpki = (MLKemPublicKeyParameters)PublicKeyFactory.CreateKey(managedSpki);
        Assert.Equal(managedEk, bcPubFromManagedSpki.GetEncoded());

        var bcPrivFromManagedPkcs8 = (MLKemPrivateKeyParameters)PrivateKeyFactory.CreateKey(managedPkcs8);
        Assert.Equal(managedDk, bcPrivFromManagedPkcs8.GetEncoded());

        // 3. ManagedMLKem imports BouncyCastle SPKI & PKCS#8 (seed, expanded, and both CHOICE forms)
        using var managedFromBcSpki = ManagedMLKem.ImportSubjectPublicKeyInfo(bcSpki);
        Assert.Equal(bcEk, managedFromBcSpki.ExportEncapsulationKey());

        using var managedFromBcSeedPkcs8 = ManagedMLKem.ImportPkcs8PrivateKey(bcPkcs8Seed);
        Assert.Equal(bcDk, managedFromBcSeedPkcs8.ExportDecapsulationKey());
        Assert.Equal(seed, managedFromBcSeedPkcs8.ExportPrivateSeed());

        using var managedFromBcExpandedPkcs8 = ManagedMLKem.ImportPkcs8PrivateKey(bcPkcs8Expanded);
        Assert.Equal(bcDk, managedFromBcExpandedPkcs8.ExportDecapsulationKey());
        Assert.Throws<CryptographicException>(managedFromBcExpandedPkcs8.ExportPrivateSeed);

        // 4. ManagedMLKem Encaps -> BouncyCastle Decaps
        var ct1 = new byte[expectedCtLen];
        var ss1 = new byte[32];
        managedKey.Encapsulate(ct1, ss1);

        var bcDecap = new MLKemDecapsulator(bcParams);
        bcDecap.Init(bcPriv);
        var bcRecovered1 = new byte[32];
        bcDecap.Decapsulate(ct1, 0, ct1.Length, bcRecovered1, 0, bcRecovered1.Length);
        Assert.Equal(ss1, bcRecovered1);

        // 5. BouncyCastle Encaps -> ManagedMLKem Decaps
        var bcEncap = new MLKemEncapsulator(bcParams);
        bcEncap.Init(new ParametersWithRandom(bcPub, new SecureRandom()));
        var ct2 = new byte[expectedCtLen];
        var ss2 = new byte[32];
        bcEncap.Encapsulate(ct2, 0, ct2.Length, ss2, 0, ss2.Length);

        var managedRecovered2 = new byte[32];
        managedKey.Decapsulate(ct2, managedRecovered2);
        Assert.Equal(ss2, managedRecovered2);

        // 6. Implicit rejection on tampered ciphertext: must equal J(z || ct) and match BouncyCastle byte-for-byte
        var tamperedCt = (byte[])ct2.Clone();
        tamperedCt[0] ^= 0x80;
        var managedRejected = new byte[32];
        managedKey.Decapsulate(tamperedCt, managedRejected);

        var bcRejected = new byte[32];
        bcDecap.Decapsulate(tamperedCt, 0, tamperedCt.Length, bcRejected, 0, bcRejected.Length);

        var expectedImplicitReject = KeccakCore.Shake256([.. seed.AsSpan(32, 32), .. tamperedCt], 32);
        Assert.Equal(expectedImplicitReject, managedRejected);
        Assert.Equal(bcRejected, managedRejected);
        Assert.NotEqual(ss2, managedRejected);
    }

    [Theory]
    [MemberData(nameof(AllLevels))]
    public void Fips203_ValidationChecks_RejectInvalidKeysAndPkcs8BothChoice(
        MLKemCore.SecurityLevel level,
        int expectedEkLen,
        int expectedDkLen,
        int _)
    {
        using var key = ManagedMLKem.GenerateKey(level);
        var ek = key.ExportEncapsulationKey();
        var dk = key.ExportDecapsulationKey();
        var seed = key.ExportPrivateSeed();
        Assert.Equal(expectedEkLen, ek.Length);
        Assert.Equal(expectedDkLen, dk.Length);

        // FIPS 203 §7.2: encapsulation key with coefficient >= 3329 (0x0FFF = 4095) must be rejected
        var badEk = (byte[])ek.Clone();
        badEk[0] = 0xFF;
        badEk[1] |= 0x0F;
        Assert.Throws<CryptographicException>(() => ManagedMLKem.ImportEncapsulationKey(level, badEk));

        // FIPS 203 §7.3: decapsulation key with corrupted H(ek) must be rejected
        var badDk = (byte[])dk.Clone();
        badDk[^33] ^= 0x01;
        Assert.Throws<CryptographicException>(() => ManagedMLKem.ImportDecapsulationKey(level, badDk));

        // PKCS#8 "both" CHOICE (SEQUENCE { seed, expandedKey }) succeeds when consistent and rejects mismatch
        var oid = ManagedMLKem.Parameters.FromLevel(level).Oid;
        var bothDer = BuildPkcs8BothChoice(oid, seed, dk);
        using (var importedBoth = ManagedMLKem.ImportPkcs8PrivateKey(bothDer))
        {
            Assert.Equal(ek, importedBoth.ExportEncapsulationKey());
            Assert.Equal(seed, importedBoth.ExportPrivateSeed());
        }

        var mismatchedDk = (byte[])dk.Clone();
        mismatchedDk[^1] ^= 0x01;
        var badBothDer = BuildPkcs8BothChoice(oid, seed, mismatchedDk);
        Assert.Throws<CryptographicException>(() => ManagedMLKem.ImportPkcs8PrivateKey(badBothDer));
    }

#if NET10_0_OR_GREATER
    [Theory]
    [MemberData(nameof(AllLevels))]
    public void ManagedMLKem_InteroperatesByteForByteWithNativeNetBclMLKem(
        MLKemCore.SecurityLevel level,
        int expectedEkLen,
        int expectedDkLen,
        int expectedCtLen)
    {
        Assert.SkipUnless(SystemMLKem.IsSupported, "Native .NET MLKem is unavailable on this OS.");

        var algorithm = MLKemCore.ToMLKemAlgorithm(level);
        var seed = DeterministicBytes(64, (byte)((int)level + 99));

        using var nativeKey = SystemMLKem.ImportPrivateSeed(algorithm, seed);
        using var managedKey = ManagedMLKem.ImportPrivateSeed(level, seed);

        Assert.Equal(expectedEkLen, managedKey.Params.EncapsulationKeySize);
        Assert.Equal(expectedDkLen, managedKey.Params.DecapsulationKeySize);

        // Exact byte-for-byte match on ek, dk, SPKI DER, PKCS#8 DER
        Assert.Equal(nativeKey.ExportEncapsulationKey(), managedKey.ExportEncapsulationKey());
        Assert.Equal(nativeKey.ExportDecapsulationKey(), managedKey.ExportDecapsulationKey());
        Assert.Equal(nativeKey.ExportSubjectPublicKeyInfo(), managedKey.ExportSubjectPublicKeyInfo());
        Assert.Equal(nativeKey.ExportPkcs8PrivateKey(), managedKey.ExportPkcs8PrivateKey());

        // Native Encaps -> Managed Decaps
        var ctNative = new byte[expectedCtLen];
        var ssNative = new byte[32];
        nativeKey.Encapsulate(ctNative, ssNative);

        var ssManagedDecap = new byte[32];
        managedKey.Decapsulate(ctNative, ssManagedDecap);
        Assert.Equal(ssNative, ssManagedDecap);

        // Managed Encaps -> Native Decaps
        var ctManaged = new byte[expectedCtLen];
        var ssManaged = new byte[32];
        managedKey.Encapsulate(ctManaged, ssManaged);

        var ssNativeDecap = new byte[32];
        nativeKey.Decapsulate(ctManaged, ssNativeDecap);
        Assert.Equal(ssManaged, ssNativeDecap);

        // Implicit rejection matches native byte-for-byte
        var tampered = (byte[])ctManaged.Clone();
        tampered[^1] ^= 0x01;
        var nativeRej = new byte[32];
        var managedRej = new byte[32];
        nativeKey.Decapsulate(tampered, nativeRej);
        managedKey.Decapsulate(tampered, managedRej);
        Assert.Equal(nativeRej, managedRej);
    }
#endif

    private static MLKemParameters ToBcParams(MLKemCore.SecurityLevel level) => level switch
    {
        MLKemCore.SecurityLevel.MLKem512 => MLKemParameters.ml_kem_512,
        MLKemCore.SecurityLevel.MLKem768 => MLKemParameters.ml_kem_768,
        MLKemCore.SecurityLevel.MLKem1024 => MLKemParameters.ml_kem_1024,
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
            result[i] = (byte)((i * 37 + seed) & 0xFF);
        }

        return result;
    }
}
