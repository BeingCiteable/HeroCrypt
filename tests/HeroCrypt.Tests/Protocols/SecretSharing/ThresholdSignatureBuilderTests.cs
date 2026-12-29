using HeroCrypt.Protocols.SecretSharing;

namespace HeroCrypt.Tests.Protocols.SecretSharing;

[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class ThresholdSignatureBuilderTests
{
    [Fact]
    public void ConfiguredBuilder_EdDsaFrost_RoundTripsEndToEnd()
    {
        byte[] message = "builder frost roundtrip"u8.ToArray();
        using var keygen = HeroCryptBuilder.ThresholdSignature()
            .WithParties(3)
            .WithThreshold(2)
            .WithScheme(ThresholdSignatures.SignatureScheme.EdDSA)
            .GenerateKeys();

        var (nonces1, comm1) = HeroCryptBuilder.ThresholdSignature()
            .WithKeyShare(keygen.KeyShares[0])
            .Commit();
        var (nonces2, comm2) = HeroCryptBuilder.ThresholdSignature()
            .WithKeyShare(keygen.KeyShares[1])
            .Commit();

        using (nonces1)
        using (nonces2)
        {
            FrostSigningCommitment[] commitments = [comm1, comm2];

            var partial1 = HeroCryptBuilder.ThresholdSignature()
                .WithMessage(message)
                .WithKeyShare(keygen.KeyShares[0])
                .WithNonces(nonces1)
                .WithCommitments(commitments)
                .SignPartial();

            var partial2 = HeroCryptBuilder.ThresholdSignature()
                .WithMessage(message)
                .WithKeyShare(keygen.KeyShares[1])
                .WithNonces(nonces2)
                .WithCommitments(commitments)
                .SignPartial();

            var combined = HeroCryptBuilder.ThresholdSignature()
                .WithScheme(ThresholdSignatures.SignatureScheme.EdDSA)
                .WithThreshold(2)
                .WithMessage(message)
                .WithPublicKey(keygen.PublicKey)
                .WithCommitments(commitments)
                .WithVerificationShares(keygen.VerificationShares)
                .WithPartialSignatures([partial1, partial2])
                .CombineSignatures();

            var valid = HeroCryptBuilder.ThresholdSignature()
                .WithMessage(message)
                .WithPublicKey(keygen.PublicKey)
                .VerifySignature(combined);

            Assert.True(valid);
            Assert.True(Crypto.VerifyEd25519(keygen.PublicKey, message, combined.ToBytes()));
        }
    }

    [Fact]
    public void ConfiguredBuilder_UnsupportedScheme_ThrowsNotSupportedException()
    {
        var scheme = ThresholdSignatures.SignatureScheme.Schnorr;
        var keyShare = new ThresholdSignatures.KeyShare(1, 1, new byte[32], new byte[32], [], 2, 3, scheme);
        var partial = new ThresholdSignatures.PartialSignature(1, 1, new byte[32], new byte[64]);
        var signature = new ThresholdSignatures.ThresholdSignature(new byte[32], new byte[32], [1, 2], scheme);
        var builder = HeroCryptBuilder.ThresholdSignature()
            .WithParties(3)
            .WithThreshold(2)
            .WithScheme(scheme)
            .WithMessage([1])
            .WithKeyShare(keyShare)
            .WithSigners([1, 2])
            .WithPartialSignatures([partial])
            .WithPublicKey(new byte[32]);

        Assert.Throws<NotSupportedException>(builder.GenerateKeys);
        Assert.Throws<NotSupportedException>(() => builder.Commit());
        Assert.Throws<NotSupportedException>(builder.SignPartial);
        Assert.Throws<NotSupportedException>(builder.CombineSignatures);
        Assert.Throws<NotSupportedException>(() => builder.VerifySignature(signature));
    }
}
