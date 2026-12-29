using System.Security.Cryptography;
using HeroCrypt.Protocols.SecretSharing;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Protocols.SecretSharing;

[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class ThresholdSignaturesTests
{
    [Fact]
    public void EdDsaFrost_TwoOfThree_ProducesValidRfc8032Ed25519Signature()
    {
        byte[] message = "HeroCrypt FROST Ed25519 test"u8.ToArray();
        var core = new ThresholdSignatures();
        using var keygen = core.GenerateKeys(numParties: 3, threshold: 2, ThresholdSignatures.SignatureScheme.EdDSA);

        Assert.True(keygen.Success);
        Assert.Equal(3, keygen.KeyShares.Length);
        Assert.Equal(32, keygen.PublicKey.Length);

        var (nonces1, comm1) = core.Commit(keygen.KeyShares[0]);
        var (nonces3, comm3) = core.Commit(keygen.KeyShares[2]);
        using (nonces1)
        using (nonces3)
        {
            FrostSigningCommitment[] commitments = [comm1, comm3];
            var partial1 = core.SignPartial(message, keygen.KeyShares[0], nonces1, commitments);
            var partial3 = core.SignPartial(message, keygen.KeyShares[2], nonces3, commitments);

            var signature = core.CombineSignatures(
                message,
                [partial1, partial3],
                keygen.PublicKey,
                ThresholdSignatures.SignatureScheme.EdDSA);

            Assert.Equal(64, signature.Size);
            Assert.True(core.VerifySignature(message, signature, keygen.PublicKey));
            Assert.True(Crypto.VerifyEd25519(keygen.PublicKey, message, signature.ToBytes()));
        }
    }

    [Fact]
    public void VerifySignature_PubliclyComputedForgery_IsRejected()
    {
        byte[] message = [1, 2, 3];
        var core = new ThresholdSignatures();
        using var keygen = core.GenerateKeys(3, 2, ThresholdSignatures.SignatureScheme.EdDSA);

        var r = RandomNumberGenerator.GetBytes(32);
        var s = RandomNumberGenerator.GetBytes(32);
        var edDsaForgery = new ThresholdSignatures.ThresholdSignature(
            r, s, [1, 2], ThresholdSignatures.SignatureScheme.EdDSA);

        Assert.False(core.VerifySignature(message, edDsaForgery, keygen.PublicKey));

        var schnorrForgery = new ThresholdSignatures.ThresholdSignature(
            r, s, [1, 2], ThresholdSignatures.SignatureScheme.Schnorr);
        Assert.Throws<NotSupportedException>(() =>
            core.VerifySignature(message, schnorrForgery, keygen.PublicKey));
    }

    [Theory]
    [InlineData(ThresholdSignatures.SignatureScheme.Schnorr)]
    [InlineData(ThresholdSignatures.SignatureScheme.ECDSA)]
    [InlineData(ThresholdSignatures.SignatureScheme.BLS)]
    public void Operations_UnsupportedSchemes_ThrowNotSupportedException(ThresholdSignatures.SignatureScheme scheme)
    {
        var core = new ThresholdSignatures();
        var keyShare = new ThresholdSignatures.KeyShare(1, 1, new byte[32], new byte[32], [], 2, 3, scheme);
        var partial = new ThresholdSignatures.PartialSignature(1, 1, new byte[32], new byte[64]);
        var signature = new ThresholdSignatures.ThresholdSignature(new byte[32], new byte[32], [1, 2], scheme);

        Assert.Throws<NotSupportedException>(() => core.GenerateKeys(3, 2, scheme));
        Assert.Throws<NotSupportedException>(() => core.Commit(keyShare));
        Assert.Throws<NotSupportedException>(() => core.SignPartial([1], keyShare, [1, 2]));
        Assert.Throws<NotSupportedException>(() => core.CombineSignatures([1], [partial], new byte[32], scheme));
        Assert.Throws<NotSupportedException>(() => core.VerifySignature([1], signature, new byte[32]));
    }

    [Fact]
    public void SingleRoundSignPartial_IsRejectedEvenForEdDsa()
    {
        var core = new ThresholdSignatures();
        using var keygen = core.GenerateKeys(3, 2, ThresholdSignatures.SignatureScheme.EdDSA);

        Assert.Throws<NotSupportedException>(() =>
            core.SignPartial([1, 2, 3], keygen.KeyShares[0], [1, 2]));
    }

    [Fact]
    public void TestingPolicy_UnsupportedSchemeStillThrowsNotSupported()
    {
        Assert.Throws<NotSupportedException>(() =>
            new ThresholdSignatures(SecurityPolicyOptions.Testing).GenerateKeys(3, 2, ThresholdSignatures.SignatureScheme.Schnorr));
    }
}
