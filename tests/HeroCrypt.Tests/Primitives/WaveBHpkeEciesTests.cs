using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive Wave B test suite covering RFC 9180 HPKE (Base mode, single-shot Seal/Open,
/// stateful contexts, Secret Export, and official Appendix A.1.1/A.2.1/A.3.1 KATs) and ECIES
/// (NIST P-256 + HKDF-SHA256 + AES-256-GCM and NIST P-384 + HKDF-SHA384 + AES-256-GCM).
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class WaveBHpkeEciesTests
{
    // ─────────────────────────────────────────────────────────────────────────
    // 0. Zero [NotImplemented] Remaining on EncryptionAlgorithm
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void EncryptionAlgorithm_HasZeroNotImplementedAttributes()
    {
        var remaining = typeof(EncryptionAlgorithm)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.GetCustomAttribute<NotImplementedAttribute>() is not null)
            .Select(f => f.Name)
            .ToArray();

        Assert.Empty(remaining);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 1. HPKE Official RFC 9180 Appendix A Known Answer Tests
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Hpke_Rfc9180_AppendixA11_X25519_HkdfSha256_Aes128Gcm_MatchesAllValues()
    {
        var suite = HpkeCipherSuite.X25519HkdfSha256Aes128Gcm;
        var info = Convert.FromHexString("4f6465206f6e2061204772656369616e2055726e");
        var ikmE = Convert.FromHexString("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
        var expectedPkEm = Convert.FromHexString("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
        var expectedSkEm = Convert.FromHexString("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736");
        var ikmR = Convert.FromHexString("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
        var expectedPkRm = Convert.FromHexString("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        var expectedSkRm = Convert.FromHexString("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
        var expectedEnc = Convert.FromHexString("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
        var expectedSharedSecret = Convert.FromHexString("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc");
        var expectedKey = Convert.FromHexString("4531685d41d65f03dc48f6b8302c05b0");
        var expectedBaseNonce = Convert.FromHexString("56d890e5accaaf011cff4b7d");
        var expectedExporterSecret = Convert.FromHexString("45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8");

        var pt = Convert.FromHexString("4265617574792069732074727574682c20747275746820626561757479");
        var aad0 = Convert.FromHexString("436f756e742d30");
        var ct0 = Convert.FromHexString("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a");
        var aad1 = Convert.FromHexString("436f756e742d31");
        var ct1 = Convert.FromHexString("af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84");
        var aad2 = Convert.FromHexString("436f756e742d32");
        var ct2 = Convert.FromHexString("498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180");

        var core = new HpkeCore();

        using var ephemeral = core.DeriveKeyPair(suite.Kem, ikmE);
        Assert.Equal(expectedSkEm, ephemeral.PrivateKey);
        Assert.Equal(expectedPkEm, ephemeral.PublicKey);

        using var recipient = core.DeriveKeyPair(suite.Kem, ikmR);
        Assert.Equal(expectedSkRm, recipient.PrivateKey);
        Assert.Equal(expectedPkRm, recipient.PublicKey);

        using var senderCtx = core.SetupBaseSenderDeterministic(suite, recipient.PublicKey, info, ikmE, out var sharedSecret);
        Assert.Equal(expectedEnc, senderCtx.EncapsulatedKey);
        Assert.Equal(expectedSharedSecret, sharedSecret);
        Assert.Equal(expectedKey, senderCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, senderCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, senderCtx.GetExporterSecretForTests());

        using var recipientCtx = core.SetupBaseRecipient(suite, senderCtx.EncapsulatedKey, recipient.PrivateKey, info);
        Assert.Equal(expectedKey, recipientCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, recipientCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, recipientCtx.GetExporterSecretForTests());

        // Multi-sequence encryptions (seq = 0, 1, 2)
        var actualCt0 = senderCtx.Seal(pt, aad0);
        Assert.Equal(ct0, actualCt0);
        Assert.Equal(pt, recipientCtx.Open(actualCt0, aad0));

        var actualCt1 = senderCtx.Seal(pt, aad1);
        Assert.Equal(ct1, actualCt1);
        Assert.Equal(pt, recipientCtx.Open(actualCt1, aad1));

        var actualCt2 = senderCtx.Seal(pt, aad2);
        Assert.Equal(ct2, actualCt2);
        Assert.Equal(pt, recipientCtx.Open(actualCt2, aad2));

        // Nonce derivation checks for seq = 0, 1, 2, 4, 255, 256
        AssertComputeNonce(expectedBaseNonce, 0, "56d890e5accaaf011cff4b7d");
        AssertComputeNonce(expectedBaseNonce, 1, "56d890e5accaaf011cff4b7c");
        AssertComputeNonce(expectedBaseNonce, 2, "56d890e5accaaf011cff4b7f");
        AssertComputeNonce(expectedBaseNonce, 4, "56d890e5accaaf011cff4b79");
        AssertComputeNonce(expectedBaseNonce, 255, "56d890e5accaaf011cff4b82");
        AssertComputeNonce(expectedBaseNonce, 256, "56d890e5accaaf011cff4a7d");

        // Secret Export checks (A.1.1.2)
        AssertExport(senderCtx, recipientCtx, "", 32, "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee");
        AssertExport(senderCtx, recipientCtx, "00", 32, "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5");
        AssertExport(senderCtx, recipientCtx, "54657374436f6e74657874", 32, "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931");

        // Single-shot OpenBase on seq=0 vector
        Assert.Equal(pt, core.OpenBase(suite, expectedEnc, expectedSkRm, ct0, info, aad0));
    }

    [Fact]
    public void Hpke_Rfc9180_AppendixA21_X25519_HkdfSha256_ChaCha20Poly1305_MatchesAllValues()
    {
        var suite = HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305;
        var info = Convert.FromHexString("4f6465206f6e2061204772656369616e2055726e");
        var ikmE = Convert.FromHexString("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        var expectedPkEm = Convert.FromHexString("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        var expectedSkEm = Convert.FromHexString("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
        var ikmR = Convert.FromHexString("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        var expectedPkRm = Convert.FromHexString("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        var expectedSkRm = Convert.FromHexString("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        var expectedEnc = Convert.FromHexString("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        var expectedSharedSecret = Convert.FromHexString("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
        var expectedKey = Convert.FromHexString("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91");
        var expectedBaseNonce = Convert.FromHexString("5c4d98150661b848853b547f");
        var expectedExporterSecret = Convert.FromHexString("a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922");

        var pt = Convert.FromHexString("4265617574792069732074727574682c20747275746820626561757479");
        var aad0 = Convert.FromHexString("436f756e742d30");
        var ct0 = Convert.FromHexString("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
        var aad1 = Convert.FromHexString("436f756e742d31");
        var ct1 = Convert.FromHexString("6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c");
        var aad2 = Convert.FromHexString("436f756e742d32");
        var ct2 = Convert.FromHexString("71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b");

        var core = new HpkeCore();

        using var ephemeral = core.DeriveKeyPair(suite.Kem, ikmE);
        Assert.Equal(expectedSkEm, ephemeral.PrivateKey);
        Assert.Equal(expectedPkEm, ephemeral.PublicKey);

        using var recipient = core.DeriveKeyPair(suite.Kem, ikmR);
        Assert.Equal(expectedSkRm, recipient.PrivateKey);
        Assert.Equal(expectedPkRm, recipient.PublicKey);

        using var senderCtx = core.SetupBaseSenderDeterministic(suite, recipient.PublicKey, info, ikmE, out var sharedSecret);
        Assert.Equal(expectedEnc, senderCtx.EncapsulatedKey);
        Assert.Equal(expectedSharedSecret, sharedSecret);
        Assert.Equal(expectedKey, senderCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, senderCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, senderCtx.GetExporterSecretForTests());

        using var recipientCtx = core.SetupBaseRecipient(suite, senderCtx.EncapsulatedKey, recipient.PrivateKey, info);
        Assert.Equal(expectedKey, recipientCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, recipientCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, recipientCtx.GetExporterSecretForTests());

        var actualCt0 = senderCtx.Seal(pt, aad0);
        Assert.Equal(ct0, actualCt0);
        Assert.Equal(pt, recipientCtx.Open(actualCt0, aad0));

        var actualCt1 = senderCtx.Seal(pt, aad1);
        Assert.Equal(ct1, actualCt1);
        Assert.Equal(pt, recipientCtx.Open(actualCt1, aad1));

        var actualCt2 = senderCtx.Seal(pt, aad2);
        Assert.Equal(ct2, actualCt2);
        Assert.Equal(pt, recipientCtx.Open(actualCt2, aad2));

        AssertComputeNonce(expectedBaseNonce, 0, "5c4d98150661b848853b547f");
        AssertComputeNonce(expectedBaseNonce, 1, "5c4d98150661b848853b547e");
        AssertComputeNonce(expectedBaseNonce, 2, "5c4d98150661b848853b547d");
        AssertComputeNonce(expectedBaseNonce, 4, "5c4d98150661b848853b547b");
        AssertComputeNonce(expectedBaseNonce, 255, "5c4d98150661b848853b5480");
        AssertComputeNonce(expectedBaseNonce, 256, "5c4d98150661b848853b557f");

        AssertExport(senderCtx, recipientCtx, "", 32, "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e");
        AssertExport(senderCtx, recipientCtx, "00", 32, "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69");
        AssertExport(senderCtx, recipientCtx, "54657374436f6e74657874", 32, "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53");

        Assert.Equal(pt, core.OpenBase(suite, expectedEnc, expectedSkRm, ct0, info, aad0));
    }

    [Fact]
    public void Hpke_Rfc9180_AppendixA31_P256_HkdfSha256_Aes128Gcm_MatchesAllValues()
    {
        var suite = HpkeCipherSuite.P256HkdfSha256Aes128Gcm;
        var info = Convert.FromHexString("4f6465206f6e2061204772656369616e2055726e");
        var ikmE = Convert.FromHexString("4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e");
        var expectedPkEm = Convert.FromHexString(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a" +
            "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4");
        var expectedSkEm = Convert.FromHexString("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb");
        var ikmR = Convert.FromHexString("668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550");
        var expectedPkRm = Convert.FromHexString(
            "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a" +
            "826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0");
        var expectedSkRm = Convert.FromHexString("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2");
        var expectedEnc = expectedPkEm;
        var expectedSharedSecret = Convert.FromHexString("c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8");
        var expectedKey = Convert.FromHexString("868c066ef58aae6dc589b6cfdd18f97e");
        var expectedBaseNonce = Convert.FromHexString("4e0bc5018beba4bf004cca59");
        var expectedExporterSecret = Convert.FromHexString("14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f");

        var pt = Convert.FromHexString("4265617574792069732074727574682c20747275746820626561757479");
        var aad0 = Convert.FromHexString("436f756e742d30");
        var ct0 = Convert.FromHexString("5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434");
        var aad1 = Convert.FromHexString("436f756e742d31");
        var ct1 = Convert.FromHexString("fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82");
        var aad2 = Convert.FromHexString("436f756e742d32");
        var ct2 = Convert.FromHexString("895cabfac50ce6c6eb02ffe6c048bf53b7f7be9a91fc559402cbc5b8dcaeb52b2ccc93e466c28fb55fed7a7fec");

        var core = new HpkeCore();

        using var ephemeral = core.DeriveKeyPair(suite.Kem, ikmE);
        Assert.Equal(expectedSkEm, ephemeral.PrivateKey);
        Assert.Equal(expectedPkEm, ephemeral.PublicKey);

        using var recipient = core.DeriveKeyPair(suite.Kem, ikmR);
        Assert.Equal(expectedSkRm, recipient.PrivateKey);
        Assert.Equal(expectedPkRm, recipient.PublicKey);

        using var senderCtx = core.SetupBaseSenderDeterministic(suite, recipient.PublicKey, info, ikmE, out var sharedSecret);
        Assert.Equal(expectedEnc, senderCtx.EncapsulatedKey);
        Assert.Equal(expectedSharedSecret, sharedSecret);
        Assert.Equal(expectedKey, senderCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, senderCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, senderCtx.GetExporterSecretForTests());

        using var recipientCtx = core.SetupBaseRecipient(suite, senderCtx.EncapsulatedKey, recipient.PrivateKey, info);
        Assert.Equal(expectedKey, recipientCtx.GetKeyForTests());
        Assert.Equal(expectedBaseNonce, recipientCtx.GetBaseNonceForTests());
        Assert.Equal(expectedExporterSecret, recipientCtx.GetExporterSecretForTests());

        var actualCt0 = senderCtx.Seal(pt, aad0);
        Assert.Equal(ct0, actualCt0);
        Assert.Equal(pt, recipientCtx.Open(actualCt0, aad0));

        var actualCt1 = senderCtx.Seal(pt, aad1);
        Assert.Equal(ct1, actualCt1);
        Assert.Equal(pt, recipientCtx.Open(actualCt1, aad1));

        var actualCt2 = senderCtx.Seal(pt, aad2);
        Assert.Equal(ct2, actualCt2);
        Assert.Equal(pt, recipientCtx.Open(actualCt2, aad2));

        AssertComputeNonce(expectedBaseNonce, 0, "4e0bc5018beba4bf004cca59");
        AssertComputeNonce(expectedBaseNonce, 1, "4e0bc5018beba4bf004cca58");
        AssertComputeNonce(expectedBaseNonce, 2, "4e0bc5018beba4bf004cca5b");
        AssertComputeNonce(expectedBaseNonce, 4, "4e0bc5018beba4bf004cca5d");
        AssertComputeNonce(expectedBaseNonce, 255, "4e0bc5018beba4bf004ccaa6");
        AssertComputeNonce(expectedBaseNonce, 256, "4e0bc5018beba4bf004ccb59");

        AssertExport(senderCtx, recipientCtx, "", 32, "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d");
        AssertExport(senderCtx, recipientCtx, "00", 32, "6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796");
        AssertExport(senderCtx, recipientCtx, "54657374436f6e74657874", 32, "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a");

        Assert.Equal(pt, core.OpenBase(suite, expectedEnc, expectedSkRm, ct0, info, aad0));
    }

    [Fact]
    public void Hpke_X25519_HkdfSha256_Aes256Gcm_DeterministicIkmE_RoundTripAndTamperRejection()
    {
        var suite = HpkeCipherSuite.X25519HkdfSha256Aes256Gcm;
        var info = "HeroCrypt-HPKE-AES256GCM-KAT"u8.ToArray();
        var ikmE = Convert.FromHexString("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
        var ikmR = Convert.FromHexString("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
        var pt0 = "Beauty is truth, truth beauty"u8.ToArray();
        var pt1 = "Second message in HPKE AES-256-GCM sequence"u8.ToArray();
        var aad0 = "Count-0"u8.ToArray();
        var aad1 = "Count-1"u8.ToArray();

        var core = new HpkeCore();
        using var recipient = core.DeriveKeyPair(suite.Kem, ikmR);

        using var sender1 = core.SetupBaseSenderDeterministic(suite, recipient.PublicKey, info, ikmE, out var ss1);
        using var sender2 = core.SetupBaseSenderDeterministic(suite, recipient.PublicKey, info, ikmE, out var ss2);
        Assert.Equal(ss1, ss2);
        Assert.Equal(32, sender1.GetKeyForTests().Length);
        Assert.Equal(sender1.GetKeyForTests(), sender2.GetKeyForTests());
        Assert.Equal(sender1.GetBaseNonceForTests(), sender2.GetBaseNonceForTests());
        Assert.Equal(sender1.EncapsulatedKey, sender2.EncapsulatedKey);

        // Key schedule domain separation: AES-256-GCM must derive different base_nonce/exporter than AES-128-GCM with same ikmE/ikmR
        using var sender128 = core.SetupBaseSenderDeterministic(HpkeCipherSuite.X25519HkdfSha256Aes128Gcm, recipient.PublicKey, info, ikmE, out var ss128);
        Assert.Equal(ss1, ss128); // KEM shared_secret depends only on KEM
        Assert.NotEqual(sender1.GetBaseNonceForTests(), sender128.GetBaseNonceForTests());
        Assert.NotEqual(sender1.GetExporterSecretForTests(), sender128.GetExporterSecretForTests());

        using var receiver = core.SetupBaseRecipient(suite, sender1.EncapsulatedKey, recipient.PrivateKey, info);
        var ct0 = sender1.Seal(pt0, aad0);
        var ct1 = sender1.Seal(pt1, aad1);

        Assert.Equal(pt0, receiver.Open(ct0, aad0));
        Assert.Equal(1UL, receiver.SequenceNumber);

        // Tampered ciphertext must fail and NOT increment recipient sequence number
        var tamperedCt1 = (byte[])ct1.Clone();
        tamperedCt1[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() => receiver.Open(tamperedCt1, aad1));
        Assert.Equal(1UL, receiver.SequenceNumber);

        // Tampered AAD must fail and NOT increment sequence number
        Assert.ThrowsAny<CryptographicException>(() => receiver.Open(ct1, "wrong-aad"u8));
        Assert.Equal(1UL, receiver.SequenceNumber);

        // Valid ct1 succeeds after rejected tamper attempts
        Assert.Equal(pt1, receiver.Open(ct1, aad1));
        Assert.Equal(2UL, receiver.SequenceNumber);

        // Tampered encapsulated key fails OpenBase
        var tamperedEnc = (byte[])sender1.EncapsulatedKey.Clone();
        tamperedEnc[0] ^= 0x80;
        Assert.ThrowsAny<CryptographicException>(() =>
            core.OpenBase(suite, tamperedEnc, recipient.PrivateKey, ct0, info, aad0));

        // Wrong info fails OpenBase
        Assert.ThrowsAny<CryptographicException>(() =>
            core.OpenBase(suite, sender1.EncapsulatedKey, recipient.PrivateKey, ct0, "wrong-info"u8, aad0));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. HPKE Builder, Facade, Validation & Security Policy Tests
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(HpkeKemId.DhkemX25519HkdfSha256, HpkeAeadId.ChaCha20Poly1305)]
    [InlineData(HpkeKemId.DhkemX25519HkdfSha256, HpkeAeadId.Aes128Gcm)]
    [InlineData(HpkeKemId.DhkemX25519HkdfSha256, HpkeAeadId.Aes256Gcm)]
    [InlineData(HpkeKemId.DhkemP256HkdfSha256, HpkeAeadId.Aes128Gcm)]
    public void HpkeBuilder_ViaCryptoAndHeroCryptBuilder_RoundTripsEmptyAndNonEmptyPayloads(HpkeKemId kem, HpkeAeadId aead)
    {
        var suite = new HpkeCipherSuite(kem, HpkeKdfId.HkdfSha256, aead);

        using var hpke = Crypto.Hpke().WithSuite(suite);
        Assert.IsType<HpkeBuilder>(HeroCryptBuilder.Hpke());

        using var keyPair = hpke.GenerateKeyPair();
        Assert.Equal(suite.PrivateKeySize, keyPair.PrivateKey.Length);
        Assert.Equal(suite.PublicKeySize, keyPair.PublicKey.Length);

        var plaintext = "HeroCrypt RFC 9180 HPKE test payload"u8.ToArray();
        var sealedMsg = hpke
            .WithRecipientPublicKey(keyPair.PublicKey)
            .WithInfo("session-info")
            .WithAssociatedData("header-aad")
            .Seal(plaintext);

        Assert.Equal(suite.EncapsulatedKeySize, sealedMsg.EncapsulatedKey.Length);
        Assert.Equal(plaintext.Length + suite.TagSize, sealedMsg.Ciphertext.Length);

        var opened = hpke
            .WithRecipientPrivateKey(keyPair.PrivateKey)
            .Open(sealedMsg.EncapsulatedKey, sealedMsg.Ciphertext);
        Assert.Equal(plaintext, opened);

        // Empty plaintext round-trip
        var emptySealed = hpke.Seal([]);
        Assert.Equal(suite.TagSize, emptySealed.Ciphertext.Length);
        Assert.Empty(hpke.Open(emptySealed.EncapsulatedKey, emptySealed.Ciphertext));
    }

    [Fact]
    public void Hpke_InvalidPeerAndEphemeralPoints_AreRejected()
    {
        var core = new HpkeCore();

        // X25519 all-zero low-order public key
        var zeroX25519 = new byte[32];
        Assert.ThrowsAny<CryptographicException>(() =>
            core.SealBase(HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305, zeroX25519, "msg"u8));

        // P-256 invalid points validated via NistCurveMath
        using var p256KeyPair = core.GenerateKeyPair(HpkeKemId.DhkemP256HkdfSha256);

        // (0, 0) point
        var zeroP256 = new byte[65];
        zeroP256[0] = 0x04;
        var zeroEx = Assert.Throws<KeyFormatException>(() =>
            core.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, zeroP256, "msg"u8));
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, zeroEx.FailureReason);

        // Off-curve point (flip bit in valid public key Y coordinate)
        var offCurveP256 = (byte[])p256KeyPair.PublicKey.Clone();
        offCurveP256[^1] ^= 0x01;
        Assert.Throws<KeyFormatException>(() =>
            core.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, offCurveP256, "msg"u8));
        Assert.Throws<KeyFormatException>(() =>
            core.OpenBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, offCurveP256, p256KeyPair.PrivateKey, new byte[32]));

        // Coordinates >= p (all 0xFF)
        var geP = new byte[65];
        geP[0] = 0x04;
        Array.Fill(geP, (byte)0xFF, 1, 64);
        Assert.Throws<KeyFormatException>(() =>
            core.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, geP, "msg"u8));

        // Compressed SEC1 prefix (0x02)
        var compressed = new byte[33];
        compressed[0] = 0x02;
        Assert.Throws<KeyFormatException>(() =>
            core.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, compressed, "msg"u8));
    }

    [Fact]
    public void Hpke_SecurityPolicy_EnforcesStrictAndComplianceRules()
    {
        using var x25519Keys = new HpkeCore().GenerateKeyPair(HpkeKemId.DhkemX25519HkdfSha256);
        using var p256Keys = new HpkeCore().GenerateKeyPair(HpkeKemId.DhkemP256HkdfSha256);

        // Strict blocks 128-bit AES-GCM, allows AES-256-GCM and ChaCha20-Poly1305
        var strictCore = new HpkeCore(SecurityPolicyOptions.Strict);
        Assert.Throws<SecurityPolicyException>(() =>
            strictCore.SealBase(HpkeCipherSuite.X25519HkdfSha256Aes128Gcm, x25519Keys.PublicKey, "data"u8));
        Assert.Throws<SecurityPolicyException>(() =>
            strictCore.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, p256Keys.PublicKey, "data"u8));

        var strictAes256 = strictCore.SealBase(HpkeCipherSuite.X25519HkdfSha256Aes256Gcm, x25519Keys.PublicKey, "data"u8);
        Assert.Equal("data"u8.ToArray(), strictCore.OpenBase(HpkeCipherSuite.X25519HkdfSha256Aes256Gcm, strictAes256.EncapsulatedKey, x25519Keys.PrivateKey, strictAes256.Ciphertext));

        // Compliance (FIPS) allows P-256 + AES-128-GCM, blocks X25519 / ChaCha20-Poly1305
        var fipsCore = new HpkeCore(SecurityPolicyOptions.Compliance);
        Assert.Throws<SecurityPolicyException>(() =>
            fipsCore.SealBase(HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305, x25519Keys.PublicKey, "data"u8));
        var fipsSealed = fipsCore.SealBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, p256Keys.PublicKey, "fips-data"u8);
        Assert.Equal("fips-data"u8.ToArray(), fipsCore.OpenBase(HpkeCipherSuite.P256HkdfSha256Aes128Gcm, fipsSealed.EncapsulatedKey, p256Keys.PrivateKey, fipsSealed.Ciphertext));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. ECIES (P-256 & P-384) Tests
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(EciesCurve.P256, 32, 65)]
    [InlineData(EciesCurve.P384, 48, 97)]
    public void EciesBuilder_ViaCryptoAndHeroCryptBuilder_RoundTripsAndRandomizesEphemeralKeys(
        EciesCurve curve,
        int expectedPrivateKeyLength,
        int expectedPublicKeyLength)
    {
        Assert.IsType<EciesBuilder>(HeroCryptBuilder.Ecies());

        using var ecies = Crypto.Ecies().WithCurve(curve);
        using var keyPair = ecies.GenerateKeyPair();
        Assert.Equal(expectedPrivateKeyLength, keyPair.PrivateKey.Length);
        Assert.Equal(expectedPublicKeyLength, keyPair.PublicKey.Length);
        Assert.Equal((byte)0x04, keyPair.PublicKey[0]);

        var plaintext = "HeroCrypt ECIES confidential message"u8.ToArray();
        var enc1 = ecies
            .WithRecipientPublicKey(keyPair.PublicKey)
            .WithAssociatedData("ecies-aad")
            .WithSharedInfo("ecies-info")
            .Encrypt(plaintext);
        var enc2 = ecies.Encrypt(plaintext);

        Assert.Equal(expectedPublicKeyLength, enc1.EphemeralPublicKey.Length);
        Assert.Equal(EciesCore.NonceSize, enc1.Nonce.Length);
        Assert.Equal(plaintext.Length + EciesCore.TagSize, enc1.Ciphertext.Length);
        Assert.NotEqual(enc1.EphemeralPublicKey, enc2.EphemeralPublicKey);
        Assert.NotEqual(enc1.Nonce, enc2.Nonce);
        Assert.NotEqual(enc1.Ciphertext, enc2.Ciphertext);

        var dec1 = ecies
            .WithRecipientPrivateKey(keyPair.PrivateKey)
            .Decrypt(enc1.Ciphertext, enc1.EphemeralPublicKey, enc1.Nonce);
        var dec2 = ecies.Decrypt(enc2.Ciphertext, enc2.EphemeralPublicKey, enc2.Nonce);
        Assert.Equal(plaintext, dec1);
        Assert.Equal(plaintext, dec2);

        // Empty plaintext round-trip
        var emptyEnc = ecies.Encrypt([]);
        Assert.Equal(EciesCore.TagSize, emptyEnc.Ciphertext.Length);
        Assert.Empty(ecies.Decrypt(emptyEnc.Ciphertext, emptyEnc.EphemeralPublicKey, emptyEnc.Nonce));
    }

    [Theory]
    [InlineData(EciesCurve.P256)]
    [InlineData(EciesCurve.P384)]
    public void Ecies_TamperedInputs_AreRejected(EciesCurve curve)
    {
        var core = new EciesCore();
        using var recipient = core.GenerateKeyPair(curve);
        using var otherRecipient = core.GenerateKeyPair(curve);

        var plaintext = "Tamper detection payload"u8.ToArray();
        var aad = "aad-1"u8.ToArray();
        var info = "info-1"u8.ToArray();

        var encrypted = core.Encrypt(plaintext, recipient.PublicKey, curve, aad, info);

        // Tampered ciphertext/tag
        var tamperedCt = (byte[])encrypted.Ciphertext.Clone();
        tamperedCt[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() =>
            core.Decrypt(tamperedCt, encrypted.EphemeralPublicKey, encrypted.Nonce, recipient.PrivateKey, curve, aad, info));

        // Tampered nonce
        var tamperedNonce = (byte[])encrypted.Nonce.Clone();
        tamperedNonce[0] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() =>
            core.Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, tamperedNonce, recipient.PrivateKey, curve, aad, info));

        // Wrong AAD
        Assert.ThrowsAny<CryptographicException>(() =>
            core.Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, encrypted.Nonce, recipient.PrivateKey, curve, "wrong-aad"u8, info));

        // Wrong sharedInfo
        Assert.ThrowsAny<CryptographicException>(() =>
            core.Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, encrypted.Nonce, recipient.PrivateKey, curve, aad, "wrong-info"u8));

        // Wrong recipient private key
        Assert.ThrowsAny<CryptographicException>(() =>
            core.Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, encrypted.Nonce, otherRecipient.PrivateKey, curve, aad, info));
    }

    [Theory]
    [InlineData(EciesCurve.P256, 32)]
    [InlineData(EciesCurve.P384, 48)]
    public void Ecies_InvalidSec1AndOffCurvePoints_AreRejectedByNistCurveMath(EciesCurve curve, int coordLen)
    {
        var core = new EciesCore();
        using var validKeyPair = core.GenerateKeyPair(curve);
        var pointLen = 1 + (2 * coordLen);
        var dummyCt = new byte[32];
        var dummyNonce = new byte[12];

        // 1. (0, 0) point
        var zeroPoint = new byte[pointLen];
        zeroPoint[0] = 0x04;
        var ex1 = Assert.Throws<KeyFormatException>(() => core.Encrypt("msg"u8, zeroPoint, curve));
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, ex1.FailureReason);
        Assert.Throws<KeyFormatException>(() => core.Decrypt(dummyCt, zeroPoint, dummyNonce, validKeyPair.PrivateKey, curve));

        // 2. Off-curve point (valid point with Y LSB flipped)
        var offCurve = (byte[])validKeyPair.PublicKey.Clone();
        offCurve[^1] ^= 0x01;
        Assert.Throws<KeyFormatException>(() => core.Encrypt("msg"u8, offCurve, curve));
        Assert.Throws<KeyFormatException>(() => core.Decrypt(dummyCt, offCurve, dummyNonce, validKeyPair.PrivateKey, curve));

        // 3. Coordinates >= p (all 0xFF)
        var geP = new byte[pointLen];
        geP[0] = 0x04;
        Array.Fill(geP, (byte)0xFF, 1, pointLen - 1);
        Assert.Throws<KeyFormatException>(() => core.Encrypt("msg"u8, geP, curve));
        Assert.Throws<KeyFormatException>(() => core.Decrypt(dummyCt, geP, dummyNonce, validKeyPair.PrivateKey, curve));

        // 4. Compressed SEC1 point (0x02 / 0x03)
        var compressed = new byte[1 + coordLen];
        compressed[0] = 0x02;
        Assert.Throws<KeyFormatException>(() => core.Encrypt("msg"u8, compressed, curve));
        Assert.Throws<KeyFormatException>(() => core.Decrypt(dummyCt, compressed, dummyNonce, validKeyPair.PrivateKey, curve));

        // 5. Wrong prefix byte (0x06 hybrid)
        var hybridPrefix = (byte[])validKeyPair.PublicKey.Clone();
        hybridPrefix[0] = 0x06;
        Assert.Throws<KeyFormatException>(() => core.Encrypt("msg"u8, hybridPrefix, curve));

        // 6. Invalid private scalar (all zeros or all 0xFF >= order)
        var zeroScalar = new byte[coordLen];
        var overOrderScalar = new byte[coordLen];
        Array.Fill(overOrderScalar, (byte)0xFF);
        Assert.Throws<ArgumentException>(() => core.Decrypt(dummyCt, validKeyPair.PublicKey, dummyNonce, zeroScalar, curve));
        Assert.Throws<ArgumentException>(() => core.Decrypt(dummyCt, validKeyPair.PublicKey, dummyNonce, overOrderScalar, curve));
    }

    [Theory]
    [InlineData(EciesCurve.P256)]
    [InlineData(EciesCurve.P384)]
    public void Ecies_AllowedUnderStandardStrictAndCompliancePolicies(EciesCurve curve)
    {
        SecurityPolicyOptions[] policies =
        [
            SecurityPolicyOptions.Default,
            SecurityPolicyOptions.Strict,
            SecurityPolicyOptions.Compliance
        ];

        foreach (var policy in policies)
        {
            var core = new EciesCore(policy);
            using var kp = core.GenerateKeyPair(curve);
            var enc = core.Encrypt("policy-ok"u8, kp.PublicKey, curve);
            var dec = core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, enc.Nonce, kp.PrivateKey, curve);
            Assert.Equal("policy-ok"u8.ToArray(), dec);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. EncryptionBuilder & DecryptionBuilder Seamless Integration
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(EncryptionAlgorithm.HpkeX25519ChaCha20Poly1305)]
    [InlineData(EncryptionAlgorithm.HpkeX25519AesGcm128)]
    [InlineData(EncryptionAlgorithm.HpkeX25519AesGcm256)]
    [InlineData(EncryptionAlgorithm.HpkeP256AesGcm128)]
    [InlineData(EncryptionAlgorithm.EciesP256)]
    [InlineData(EncryptionAlgorithm.EciesP384)]
    public void EncryptionAndDecryptionBuilders_AllSixWaveBAlgorithms_RoundTripAndRejectMissingEncapsulatedKey(EncryptionAlgorithm algorithm)
    {
        var (privateKey, publicKey) = GenerateKeyPairForAlgorithm(algorithm);
        var plaintext = "Builder integration payload for " + algorithm;
        var aad = "associated-metadata";

        var encResult = Crypto.Encrypt()
            .WithAlgorithm(algorithm)
            .WithKey(publicKey)
            .WithAssociatedData(aad)
            .Encrypt(plaintext);

        Assert.NotNull(encResult.EncapsulatedKey);
        Assert.NotEmpty(encResult.EncapsulatedKey);
        Assert.NotEmpty(encResult.Ciphertext);

        // 1. Decrypt via FromEncryptionResult
        var decryptedViaResult = Crypto.Decrypt()
            .FromEncryptionResult(encResult)
            .WithAlgorithm(algorithm)
            .WithKey(privateKey)
            .WithAssociatedData(aad)
            .DecryptToString(encResult.Ciphertext);
        Assert.Equal(plaintext, decryptedViaResult);

        // 2. Decrypt via explicit WithEncapsulatedKey (+ WithNonce for ECIES; without WithNonce for HPKE)
        using var explicitDec = Crypto.Decrypt()
            .WithAlgorithm(algorithm)
            .WithKey(privateKey)
            .WithEncapsulatedKey(encResult.EncapsulatedKey)
            .WithAssociatedData(aad);

        if (algorithm is EncryptionAlgorithm.EciesP256 or EncryptionAlgorithm.EciesP384)
        {
            Assert.Equal(12, encResult.Nonce.Length);
            explicitDec.WithNonce(encResult.Nonce);
        }
        else
        {
            Assert.Empty(encResult.Nonce);
        }

        Assert.Equal(plaintext, explicitDec.DecryptToString(encResult.Ciphertext));

        // 3. Missing encapsulated key must throw InvalidOperationException
        using var missingEncDec = Crypto.Decrypt()
            .WithAlgorithm(algorithm)
            .WithKey(privateKey)
            .WithAssociatedData(aad);
        if (algorithm is EncryptionAlgorithm.EciesP256 or EncryptionAlgorithm.EciesP384)
        {
            missingEncDec.WithNonce(encResult.Nonce);
        }

        Assert.Throws<InvalidOperationException>(() => missingEncDec.Decrypt(encResult.Ciphertext));

        // 4. WithRandomKey() and TryEncrypt() must throw NotSupportedException for hybrid algorithms
        Assert.Throws<NotSupportedException>(() =>
            Crypto.Encrypt().WithAlgorithm(algorithm).WithRandomKey());

        var ctDst = new byte[256];
        var nonceDst = new byte[32];
        Assert.Throws<NotSupportedException>(() =>
            Crypto.Encrypt().WithAlgorithm(algorithm).WithKey(publicKey)
                .TryEncrypt(Encoding.UTF8.GetBytes(plaintext), ctDst, nonceDst, out _, out _));
    }

    [Fact]
    public void EncryptionBuilder_HpkeWithExplicitNonce_ThrowsInvalidOperationException()
    {
        using var kp = Crypto.Hpke().WithX25519ChaCha20Poly1305().GenerateKeyPair();
        Assert.Throws<InvalidOperationException>(() =>
            Crypto.Encrypt()
                .WithHpkeX25519ChaCha20Poly1305()
                .WithKey(kp.PublicKey)
                .WithNonce(new byte[12])
                .Encrypt("hello"));
    }

    [Fact]
    public void BuildersAndKeyPairs_ThrowObjectDisposedExceptionAfterDispose()
    {
        var hpke = Crypto.Hpke().WithX25519ChaCha20Poly1305();
        var hpkeKp = hpke.GenerateKeyPair();
        var senderCtx = hpke.WithRecipientPublicKey(hpkeKp.PublicKey).SetupSender();
        var recipientCtx = hpke.WithRecipientPrivateKey(hpkeKp.PrivateKey).SetupRecipient(senderCtx.EncapsulatedKey);

        hpke.Dispose();
        hpkeKp.Dispose();
        senderCtx.Dispose();
        recipientCtx.Dispose();

        Assert.Throws<ObjectDisposedException>(hpke.GenerateKeyPair);
        Assert.Throws<ObjectDisposedException>(() => _ = hpkeKp.PrivateKey);
        Assert.Throws<ObjectDisposedException>(() => senderCtx.Seal("x"u8));
        Assert.Throws<ObjectDisposedException>(() => recipientCtx.Open(new byte[32]));

        var ecies = Crypto.Ecies().WithP256();
        var eciesKp = ecies.GenerateKeyPair();
        ecies.Dispose();
        eciesKp.Dispose();

        Assert.Throws<ObjectDisposedException>(ecies.GenerateKeyPair);
        Assert.Throws<ObjectDisposedException>(() => _ = eciesKp.PrivateKey);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private static void AssertComputeNonce(byte[] baseNonce, ulong seq, string expectedHex)
    {
        Span<byte> actual = stackalloc byte[12];
        HpkeCore.ComputeNonce(baseNonce, seq, actual);
        Assert.Equal(Convert.FromHexString(expectedHex), actual.ToArray());
    }

    private static void AssertExport(
        HpkeSenderContext sender,
        HpkeRecipientContext recipient,
        string contextHex,
        int length,
        string expectedHex)
    {
        var context = string.IsNullOrEmpty(contextHex) ? [] : Convert.FromHexString(contextHex);
        var expected = Convert.FromHexString(expectedHex);
        Assert.Equal(expected, sender.Export(context, length));
        Assert.Equal(expected, recipient.Export(context, length));
    }

    private static (byte[] PrivateKey, byte[] PublicKey) GenerateKeyPairForAlgorithm(EncryptionAlgorithm algorithm)
    {
        return algorithm switch
        {
            EncryptionAlgorithm.HpkeX25519ChaCha20Poly1305 or
            EncryptionAlgorithm.HpkeX25519AesGcm128 or
            EncryptionAlgorithm.HpkeX25519AesGcm256 => GenerateHpkePair(HpkeKemId.DhkemX25519HkdfSha256),
            EncryptionAlgorithm.HpkeP256AesGcm128 => GenerateHpkePair(HpkeKemId.DhkemP256HkdfSha256),
            EncryptionAlgorithm.EciesP256 => GenerateEciesPair(EciesCurve.P256),
            EncryptionAlgorithm.EciesP384 => GenerateEciesPair(EciesCurve.P384),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null)
        };
    }

    private static (byte[] PrivateKey, byte[] PublicKey) GenerateHpkePair(HpkeKemId kem)
    {
        using var kp = new HpkeCore().GenerateKeyPair(kem);
        return (kp.PrivateKey, kp.PublicKey);
    }

    private static (byte[] PrivateKey, byte[] PublicKey) GenerateEciesPair(EciesCurve curve)
    {
        using var kp = new EciesCore().GenerateKeyPair(curve);
        return (kp.PrivateKey, kp.PublicKey);
    }
}
