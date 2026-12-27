using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive unit and cryptographic interoperability tests for X-Wing hybrid KEM
/// (X25519 + ML-KEM-768 per draft-connolly-cfrg-xwing-kem).
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class XWingTests
{
    private static readonly byte[] XWingLabel = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    [Theory]
    [InlineData(XWingCombinerMode.Auto)]
    [InlineData(XWingCombinerMode.HkdfSha256)]
    public void KeyGen_Encapsulate_Decapsulate_RoundTrip(XWingCombinerMode mode)
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

        using var keyPair = core.GenerateKeyPair(mode);
        var publicKey = keyPair.ExportPublicKey();
        Assert.Equal(XWingCore.PublicKeySize, publicKey.Length);

        using var enc = core.Encapsulate(publicKey, keyPair.CombinerMode);
        Assert.Equal(XWingCore.CiphertextSize, enc.Ciphertext.Length);
        Assert.Equal(XWingCore.SharedSecretSize, enc.SharedSecret.Length);
        Assert.Equal(keyPair.CombinerMode, enc.CombinerMode);

        var recovered = keyPair.Decapsulate(enc.Ciphertext);
        Assert.Equal(enc.SharedSecret, recovered);
    }

    [Fact]
    public void StandardSha3Combiner_MatchesIndependentBouncyCastleReference()
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsStandardXWingSupported(), "Native ML-KEM + SHA3-256 + SHAKE256 are required.");

        // 1. Verify seed expansion (SHAKE256 -> ML-KEM-768 seed + X25519 scalar)
        var seed = Convert.FromHexString("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        using var kp1 = core.ImportSeed(seed, XWingCombinerMode.Sha3_256);
        using var kp2 = core.ImportSeed(seed, XWingCombinerMode.Sha3_256);

        var pk1 = kp1.ExportPublicKey();
        var pk2 = kp2.ExportPublicKey();
        Assert.Equal(pk1, pk2);

        // Cross-check SHAKE256(seed, 96) + X25519 public key against BouncyCastle
        var bcShake = new ShakeDigest(256);
        bcShake.BlockUpdate(seed, 0, seed.Length);
        var bcExpanded = new byte[96];
        bcShake.OutputFinal(bcExpanded, 0, bcExpanded.Length);

        var bcX25519Pub = new byte[32];
        X25519.ScalarMultBase(bcExpanded, 64, bcX25519Pub, 0);
        Assert.Equal(bcX25519Pub, pk1[XWingCore.MlKemPublicKeySize..]);

        // 2. Verify SHA3-256 combiner formula against BouncyCastle Sha3Digest(256)
        var ssM = SHA256.HashData("ssM"u8);
        var ssX = SHA256.HashData("ssX"u8);
        var ctX = SHA256.HashData("ctX"u8);
        var pkX = SHA256.HashData("pkX"u8);

        var actual = new byte[32];
        XWingCore.Combine(ssM, ssX, ctX, pkX, XWingCombinerMode.Sha3_256, SecurityPolicyOptions.Default, actual);

        var bcSha3 = new Sha3Digest(256);
        bcSha3.BlockUpdate(ssM, 0, ssM.Length);
        bcSha3.BlockUpdate(ssX, 0, ssX.Length);
        bcSha3.BlockUpdate(ctX, 0, ctX.Length);
        bcSha3.BlockUpdate(pkX, 0, pkX.Length);
        bcSha3.BlockUpdate(XWingLabel, 0, XWingLabel.Length);
        var expected = new byte[32];
        bcSha3.DoFinal(expected, 0);

        Assert.Equal(expected, actual);

        // 3. Full encap/decap roundtrip in standard SHA3-256 mode
        using var enc = core.Encapsulate(pk1, XWingCombinerMode.Sha3_256);
        var recovered = kp2.Decapsulate(enc.Ciphertext);
        Assert.Equal(enc.SharedSecret, recovered);
    }

    [Theory]
    [InlineData(0)] // First byte of ML-KEM-768 ciphertext
    [InlineData(512)] // Middle byte of ML-KEM-768 ciphertext
    [InlineData(1087)] // Last byte of ML-KEM-768 ciphertext
    [InlineData(1088)] // First byte of X25519 ephemeral public key
    [InlineData(1119)] // Last byte of X25519 ephemeral public key
    public void Decapsulate_DetectsBitFlipInEitherComponent(int flipOffset)
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

        using var keyPair = core.GenerateKeyPair();
        using var enc = core.Encapsulate(keyPair.ExportPublicKey(), keyPair.CombinerMode);

        var tampered = (byte[])enc.Ciphertext.Clone();
        tampered[flipOffset] ^= 0x01;

        var recovered = keyPair.Decapsulate(tampered);
        Assert.NotEqual(enc.SharedSecret, recovered);
    }

    [Fact]
    public void Encapsulate_And_Decapsulate_RejectLowOrderX25519Points()
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

        using var keyPair = core.GenerateKeyPair();
        var pkWithZeroX25519 = keyPair.ExportPublicKey();
        Array.Clear(pkWithZeroX25519, XWingCore.MlKemPublicKeySize, XWingCore.X25519KeySize);

        Assert.Throws<CryptographicException>(() => core.Encapsulate(pkWithZeroX25519, keyPair.CombinerMode));

        using var enc = core.Encapsulate(keyPair.ExportPublicKey(), keyPair.CombinerMode);
        var ctWithZeroX25519 = (byte[])enc.Ciphertext.Clone();
        Array.Clear(ctWithZeroX25519, XWingCore.MlKemCiphertextSize, XWingCore.X25519KeySize);

        Assert.Throws<CryptographicException>(() => keyPair.Decapsulate(ctWithZeroX25519));
    }

    [Fact]
    public void PemImportExport_And_LabelValidation_Work()
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

        using var keyPair = core.GenerateKeyPair();
        var pubPem = keyPair.ExportPublicKeyPem();
        var privPem = keyPair.ExportPrivateKeyPem();

        Assert.Contains("-----BEGIN XWING PUBLIC KEY-----", pubPem);
        Assert.Contains("-----BEGIN XWING PRIVATE KEY-----", privPem);

        // Wrong PEM labels rejected
        Assert.Throws<ArgumentException>(() => XWingCore.ImportPublicKeyPem(privPem));
        Assert.Throws<ArgumentException>(() => core.ImportPrivateKeyPem(pubPem));

        // Roundtrip
        using var enc = core.Encapsulate(pubPem, keyPair.CombinerMode);
        using var imported = core.ImportPrivateKeyPem(privPem, keyPair.CombinerMode);
        Assert.Equal(enc.SharedSecret, imported.Decapsulate(enc.Ciphertext));
    }

    [Fact]
    public void TryApis_And_Builder_And_DisposalSafety()
    {
        var core = new XWingCore();
        Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

        using var builder = HeroCryptBuilder.XWing();
        using var keyPair = builder.GenerateKeyPair();
        var pk = keyPair.ExportPublicKey();
        var pkSnapshot = (byte[])pk.Clone();

        // TryEncapsulate / TryDecapsulate with too-small buffers
        Assert.False(core.TryEncapsulate(pk, new byte[10], new byte[32], out var ctW, out var ssW));
        Assert.Equal(0, ctW);
        Assert.Equal(0, ssW);

        var ct = new byte[XWingCore.CiphertextSize];
        var ss1 = new byte[XWingCore.SharedSecretSize];
        Assert.True(core.TryEncapsulate(pk, ct, ss1, out ctW, out ssW, keyPair.CombinerMode));
        Assert.Equal(XWingCore.CiphertextSize, ctW);
        Assert.Equal(XWingCore.SharedSecretSize, ssW);

        Assert.False(keyPair.TryDecapsulate(ct, new byte[8], out var decSmall));
        Assert.Equal(0, decSmall);

        var ss2 = new byte[XWingCore.SharedSecretSize];
        Assert.True(keyPair.TryDecapsulate(ct, ss2, out var decW));
        Assert.Equal(XWingCore.SharedSecretSize, decW);
        Assert.Equal(ss1, ss2);

        // Builder fluent roundtrip + caller buffer non-aliasing
        using (var encBuilder = HeroCryptBuilder.XWing().WithCombinerMode(keyPair.CombinerMode).WithPublicKey(pk))
        using (var enc = encBuilder.Encapsulate())
        using (var decBuilder = HeroCryptBuilder.XWing().WithKeyPair(keyPair))
        {
            Assert.Equal(enc.SharedSecret, decBuilder.Decapsulate(enc.Ciphertext));
        }
        Assert.Equal(pkSnapshot, pk);

        // Invalid lengths
        Assert.Throws<ArgumentException>(() => core.ImportSeed(new byte[16]));
        Assert.Throws<ArgumentException>(() => core.Encapsulate(new byte[32]));
        Assert.Throws<ArgumentException>(() => keyPair.Decapsulate(new byte[32]));

        // Disposal safety
        var disposedKp = core.GenerateKeyPair();
        disposedKp.Dispose();
        Assert.Throws<ObjectDisposedException>(disposedKp.ExportPublicKey);
        Assert.Throws<ObjectDisposedException>(disposedKp.ExportSeed);
        Assert.Throws<ObjectDisposedException>(disposedKp.ExportPrivateKeyPem);
        Assert.Throws<ObjectDisposedException>(() => disposedKp.Decapsulate(ct));

        var disposedBuilder = HeroCryptBuilder.XWing();
        disposedBuilder.Dispose();
        Assert.Throws<ObjectDisposedException>(disposedBuilder.GenerateKeyPair);
    }
}
