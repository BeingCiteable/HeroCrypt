using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Protocols.HdWallet;
using HeroCrypt.Protocols.SecretSharing;

namespace HeroCrypt.Tests.Protocols;

/// <summary>
/// Comprehensive verification tests for HeroCrypt 1.5.0 Wave 1 flagship features:
/// RFC 9591 FROST(Ed25519, SHA-512), BIP32 Base58Check xprv/xpub + CKDpub, and Streaming Chunked AEAD.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class Wave150ProtocolsStreamingTests
{
    // ═══════════════════════════════════════════════════════════════════════════
    // 1. FROST RFC 9591 §6.1 / Appendix E.1 (Ed25519, SHA-512)
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public void FrostEd25519_Rfc9591AppendixE1_MatchesAllIntermediateAndFinalVectors()
    {
        // Official RFC 9591 Appendix E.1 test vector for FROST(Ed25519, SHA-512)
        var groupSecretKey = Convert.FromHexString("7b1c33d3f5291d85de664833beb1ad469f7fb6025a0ec78b3a790c6e13a98304");
        var expectedGroupPublicKey = Convert.FromHexString("15d21ccd7ee42959562fc8aa63224c8851fb3ec85a3faf66040d380fb9738673");
        var message = Convert.FromHexString("74657374"); // "test"
        var coeff1 = Convert.FromHexString("178199860edd8c62f5212ee91eff1295d0d670ab4ed4506866bae57e7030b204");

        var expectedP1Share = Convert.FromHexString("929dcc590407aae7d388761cddb0c0db6f5627aea8e217f4a033f2ec83d93509");
        var expectedP2Share = Convert.FromHexString("a91e66e012e4364ac9aaa405fcafd370402d9859f7b6685c07eed76bf409e80d");
        var expectedP3Share = Convert.FromHexString("d3cb090a075eb154e82fdb4b3cb507f110040905468bb9c46da8bdea643a9a02");

        var p1HidingRand = Convert.FromHexString("0fd2e39e111cdc266f6c0f4d0fd45c947761f1f5d3cb583dfcb9bbaf8d4c9fec");
        var p1BindingRand = Convert.FromHexString("69cd85f631d5f7f2721ed5e40519b1366f340a87c2f6856363dbdcda348a7501");
        var expectedP1HidingNonce = Convert.FromHexString("812d6104142944d5a55924de6d49940956206909f2acaeedecda2b726e630407");
        var expectedP1BindingNonce = Convert.FromHexString("b1110165fc2334149750b28dd813a39244f315cff14d4e89e6142f262ed83301");
        var expectedP1HidingComm = Convert.FromHexString("b5aa8ab305882a6fc69cbee9327e5a45e54c08af61ae77cb8207be3d2ce13de3");
        var expectedP1BindingComm = Convert.FromHexString("67e98ab55aa310c3120418e5050c9cf76cf387cb20ac9e4b6fdb6f82a469f932");
        var expectedP1BindingFactor = Convert.FromHexString("f2cb9d7dd9beff688da6fcc83fa89046b3479417f47f55600b106760eb3b5603");
        var expectedP1SigShare = Convert.FromHexString("001719ab5a53ee1a12095cd088fd149702c0720ce5fd2f29dbecf24b7281b603");

        var p3HidingRand = Convert.FromHexString("86d64a260059e495d0fb4fcc17ea3da7452391baa494d4b00321098ed2a0062f");
        var p3BindingRand = Convert.FromHexString("13e6b25afb2eba51716a9a7d44130c0dbae0004a9ef8d7b5550c8a0e07c61775");
        var expectedP3HidingNonce = Convert.FromHexString("c256de65476204095ebdc01bd11dc10e57b36bc96284595b8215222374f99c0e");
        var expectedP3BindingNonce = Convert.FromHexString("243d71944d929063bc51205714ae3c2218bd3451d0214dfb5aeec2a90c35180d");
        var expectedP3HidingComm = Convert.FromHexString("cfbdb165bd8aad6eb79deb8d287bcc0ab6658ae57fdcc98ed12c0669e90aec91");
        var expectedP3BindingComm = Convert.FromHexString("7487bc41a6e712eea2f2af24681b58b1cf1da278ea11fe4e8b78398965f13552");
        var expectedP3BindingFactor = Convert.FromHexString("b087686bf35a13f3dc78e780a34b0fe8a77fef1b9938c563f5573d71d8d7890f");
        var expectedP3SigShare = Convert.FromHexString("bd86125de990acc5e1f13781d8e32c03a9bbd4c53539bbc106058bfd14326007");

        var expectedSig = Convert.FromHexString(
            "36282629c383bb820a88b71cae937d41f2f2adfcc3d02e55507e2fb9e2dd3cbe" +
            "bd9d2b0844e49ae0f3fa935161e1419aab7b47d21a37ebeae1f17d4987b3160b");

        using var pkg = FrostEd25519.GenerateKeysDeterministic(groupSecretKey, [coeff1], maxParticipants: 3);

        Assert.Equal(expectedGroupPublicKey, pkg.GroupPublicKey);
        Assert.Equal(expectedP1Share, pkg.KeyShares[0].SecretShare);
        Assert.Equal(expectedP2Share, pkg.KeyShares[1].SecretShare);
        Assert.Equal(expectedP3Share, pkg.KeyShares[2].SecretShare);

        // Verify Feldman VSS commitments for every participant share
        Assert.All(pkg.KeyShares, ks => Assert.True(FrostEd25519.VerifyKeyShare(ks, pkg.VssCommitments)));

        // Round 1 (deterministic randomness from Appendix E.1)
        var (p1Nonces, p1Comm, p1HidingNonce, p1BindingNonce) =
            FrostEd25519.CommitDeterministic(pkg.KeyShares[0], p1HidingRand, p1BindingRand);
        var (p3Nonces, p3Comm, p3HidingNonce, p3BindingNonce) =
            FrostEd25519.CommitDeterministic(pkg.KeyShares[2], p3HidingRand, p3BindingRand);

        using (p1Nonces)
        using (p3Nonces)
        {
            Assert.Equal(expectedP1HidingNonce, p1HidingNonce);
            Assert.Equal(expectedP1BindingNonce, p1BindingNonce);
            Assert.Equal(expectedP1HidingComm, p1Comm.HidingCommitment);
            Assert.Equal(expectedP1BindingComm, p1Comm.BindingCommitment);

            Assert.Equal(expectedP3HidingNonce, p3HidingNonce);
            Assert.Equal(expectedP3BindingNonce, p3BindingNonce);
            Assert.Equal(expectedP3HidingComm, p3Comm.HidingCommitment);
            Assert.Equal(expectedP3BindingComm, p3Comm.BindingCommitment);

            FrostSigningCommitment[] commitments = [p1Comm, p3Comm];

            // Verify binding factors match Appendix E.1 byte-for-byte
            var bindingFactors = FrostEd25519.ComputeBindingFactorsForTest(pkg.GroupPublicKey, commitments, message);
            Assert.Equal(expectedP1BindingFactor, bindingFactors[0]);
            Assert.Equal(expectedP3BindingFactor, bindingFactors[1]);

            // Round 2
            var p1SigShare = FrostEd25519.SignShare(pkg.KeyShares[0], p1Nonces, commitments, message);
            var p3SigShare = FrostEd25519.SignShare(pkg.KeyShares[2], p3Nonces, commitments, message);

            Assert.Equal(expectedP1SigShare, p1SigShare.Share);
            Assert.Equal(expectedP3SigShare, p3SigShare.Share);
            Assert.True(p1Nonces.IsConsumed);
            Assert.True(p3Nonces.IsConsumed);

            // Individual share verification
            Assert.True(FrostEd25519.VerifySignatureShare(
                pkg.VerificationShares[0], p1Comm, p1SigShare, commitments, pkg.GroupPublicKey, message));
            Assert.True(FrostEd25519.VerifySignatureShare(
                pkg.VerificationShares[2], p3Comm, p3SigShare, commitments, pkg.GroupPublicKey, message));

            // Aggregation + RFC 8032 Ed25519 verification
            var signature = FrostEd25519.Aggregate(
                commitments,
                [p1SigShare, p3SigShare],
                pkg.GroupPublicKey,
                pkg.VerificationShares,
                message,
                minSigners: 2);

            Assert.Equal(expectedSig, signature);
            Assert.True(FrostEd25519.Verify(message, signature, pkg.GroupPublicKey));
            Assert.True(Crypto.VerifyEd25519(pkg.GroupPublicKey, message, signature));
        }
    }

    [Theory]
    [InlineData(2, 3, new[] { 1, 2 })]
    [InlineData(2, 3, new[] { 1, 3 })]
    [InlineData(2, 3, new[] { 2, 3 })]
    [InlineData(2, 3, new[] { 3, 1 })] // Unsorted input order must still succeed
    [InlineData(2, 3, new[] { 1, 2, 3 })]
    [InlineData(3, 5, new[] { 1, 2, 3 })]
    [InlineData(3, 5, new[] { 2, 4, 5 })]
    [InlineData(3, 5, new[] { 5, 1, 3 })]
    [InlineData(3, 5, new[] { 1, 2, 3, 4, 5 })]
    public void FrostEd25519_MultiSubsetRoundTrips_VerifyWithCryptoVerifyEd25519(
        int threshold,
        int maxParticipants,
        int[] signerIds)
    {
        var message = Encoding.UTF8.GetBytes($"FROST {threshold}-of-{maxParticipants} subset [{string.Join(",", signerIds)}]");
        using var pkg = FrostEd25519.GenerateKeys(maxParticipants, threshold);

        Assert.Equal(maxParticipants, pkg.KeyShares.Length);
        Assert.Equal(threshold, pkg.VssCommitments.Length);
        Assert.All(pkg.KeyShares, ks => Assert.True(FrostEd25519.VerifyKeyShare(ks, pkg.VssCommitments)));

        var nonces = new FrostSigningNonces[signerIds.Length];
        var commitments = new FrostSigningCommitment[signerIds.Length];
        try
        {
            for (var i = 0; i < signerIds.Length; i++)
            {
                (nonces[i], commitments[i]) = FrostEd25519.Commit(pkg.KeyShares[signerIds[i] - 1]);
            }

            var shares = new FrostSignatureShare[signerIds.Length];
            for (var i = 0; i < signerIds.Length; i++)
            {
                shares[i] = FrostEd25519.SignShare(pkg.KeyShares[signerIds[i] - 1], nonces[i], commitments, message);
            }

            var signature = FrostEd25519.Aggregate(
                commitments,
                shares,
                pkg.GroupPublicKey,
                pkg.VerificationShares,
                message,
                minSigners: threshold);

            Assert.Equal(64, signature.Length);
            Assert.True(Crypto.VerifyEd25519(pkg.GroupPublicKey, message, signature));
            Assert.True(FrostEd25519.Verify(message, signature, pkg.GroupPublicKey));

            // Tampered message must fail verification
            var wrongMessage = Encoding.UTF8.GetBytes("tampered message");
            Assert.False(Crypto.VerifyEd25519(pkg.GroupPublicKey, wrongMessage, signature));
        }
        finally
        {
            foreach (var n in nonces)
            {
                n?.Dispose();
            }
        }
    }

    [Fact]
    public void FrostEd25519_SecurityGuards_RejectNonceReuseDuplicatesFewerThanThresholdForgedSharesAndZeroize()
    {
        var message = "frost security guard test"u8.ToArray();
        var pkg = FrostEd25519.GenerateKeys(maxParticipants: 3, threshold: 2);

        // 1. Single-use nonce reuse guard
        var (n1, c1) = FrostEd25519.Commit(pkg.KeyShares[0]);
        var (n2, c2) = FrostEd25519.Commit(pkg.KeyShares[1]);
        using (n1)
        using (n2)
        {
            FrostSigningCommitment[] comms = [c1, c2];
            var s1 = FrostEd25519.SignShare(pkg.KeyShares[0], n1, comms, message);
            Assert.True(n1.IsConsumed);

            // Second attempt with same nonces MUST fail!
            Assert.Throws<InvalidOperationException>(() =>
                FrostEd25519.SignShare(pkg.KeyShares[0], n1, comms, message));

            var s2 = FrostEd25519.SignShare(pkg.KeyShares[1], n2, comms, message);

            // 2. Forged signature share MUST be rejected before aggregation
            var forgedBytes = s2.Share.ToArray();
            forgedBytes[0] ^= 0x01;
            var forgedS2 = new FrostSignatureShare(s2.Identifier, forgedBytes);

            Assert.False(FrostEd25519.VerifySignatureShare(
                pkg.VerificationShares[1], c2, forgedS2, comms, pkg.GroupPublicKey, message));
            Assert.Throws<CryptographicException>(() =>
                FrostEd25519.Aggregate(comms, [s1, forgedS2], pkg.GroupPublicKey, pkg.VerificationShares, message, minSigners: 2));

            // 3. Duplicate participant IDs in commitments MUST be rejected
            Assert.Throws<ArgumentException>(() =>
                FrostEd25519.Aggregate([c1, c1], [s1, s1], pkg.GroupPublicKey, pkg.VerificationShares, message, minSigners: 2));

            // 4. Fewer than threshold signers MUST be rejected
            Assert.Throws<ArgumentException>(() =>
                FrostEd25519.Aggregate([c1], [s1], pkg.GroupPublicKey, pkg.VerificationShares, message, minSigners: 2));
        }

        // 5. Fewer than threshold signers in SignShare & duplicate IDs in SignShare
        var (n3, c3) = FrostEd25519.Commit(pkg.KeyShares[2]);
        using (n3)
        {
            Assert.Throws<ArgumentException>(() =>
                FrostEd25519.SignShare(pkg.KeyShares[2], n3, [c3], message));
            Assert.Throws<ArgumentException>(() =>
                FrostEd25519.SignShare(pkg.KeyShares[2], n3, [c3, c3], message));

            // Out-of-range participant ID (> MaxParticipants)
            var outOfRangeComm = new FrostSigningCommitment(4, c3.HidingCommitment, c3.BindingCommitment);
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                FrostEd25519.SignShare(pkg.KeyShares[2], n3, [c3, outOfRangeComm], message));
        }

        // 6. Identity / invalid commitment point rejected
        var identity = new byte[32];
        identity[0] = 0x01;
        var badComm = new FrostSigningCommitment(2, identity, c1.BindingCommitment);
        var (nFresh, cFresh) = FrostEd25519.Commit(pkg.KeyShares[0]);
        using (nFresh)
        {
            Assert.Throws<ArgumentException>(() =>
                FrostEd25519.SignShare(pkg.KeyShares[0], nFresh, [cFresh, badComm], message));
        }

        // 7. Dispose zeroizes all secret shares
        pkg.Dispose();
        foreach (var share in pkg.KeyShares)
        {
            Assert.All(share.SecretShare, b => Assert.Equal((byte)0, b));
            Assert.Throws<ObjectDisposedException>(() => FrostEd25519.Commit(share));
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // 2. BIP32 Base58Check xprv/xpub Import/Export & Public-Parent CKDpub
    // ═══════════════════════════════════════════════════════════════════════════

    [Theory]
    // Official BIP32 Test Vector 1
    [InlineData("000102030405060708090a0b0c0d0e0f", "m",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8")]
    [InlineData("000102030405060708090a0b0c0d0e0f", "m/0'",
        "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw")]
    [InlineData("000102030405060708090a0b0c0d0e0f", "m/0'/1",
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ")]
    [InlineData("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'",
        "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5")]
    [InlineData("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2",
        "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV")]
    [InlineData("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2/1000000000",
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy")]
    // Official BIP32 Test Vector 2
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m",
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB")]
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0",
        "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH")]
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'",
        "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a")]
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1",
        "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
        "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon")]
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1/2147483646'",
        "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL")]
    [InlineData("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1/2147483646'/2",
        "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
        "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt")]
    // Official BIP32 Test Vector 3 (leading zero retention)
    [InlineData("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m",
        "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
        "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13")]
    [InlineData("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m/0'",
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
        "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y")]
    // Official BIP32 Test Vector 4 (leading zero retention)
    [InlineData("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m",
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
        "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa")]
    [InlineData("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m/0'",
        "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
        "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m")]
    [InlineData("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m/0'/1'",
        "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
        "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt")]
    public void Bip32_OfficialTestVectors1To4_SerializeAndParseExactXprvAndXpub(
        string seedHex,
        string path,
        string expectedXprv,
        string expectedXpub)
    {
        var wallet = new Bip32HdWallet();
        using var master = wallet.GenerateMasterKey(Convert.FromHexString(seedHex));
        using var derived = wallet.DerivePath(master, path);

        var actualXprv = wallet.SerializePrivateKey(derived);
        var actualXpub = wallet.SerializePublicKey(derived);

        Assert.Equal(expectedXprv, actualXprv);
        Assert.Equal(expectedXpub, actualXpub);

        // Round-trip parse xprv
        using var parsedPrv = wallet.ParseExtendedKey(expectedXprv, out var prvNetwork);
        Assert.Equal(Bip32HdWallet.ExtendedKeyNetwork.Mainnet, prvNetwork);
        Assert.True(parsedPrv.IsPrivate);
        Assert.Equal(derived.Key, parsedPrv.Key);
        Assert.Equal(derived.ChainCode, parsedPrv.ChainCode);
        Assert.Equal(derived.Depth, parsedPrv.Depth);
        Assert.Equal(derived.ParentFingerprint, parsedPrv.ParentFingerprint);
        Assert.Equal(derived.ChildIndex, parsedPrv.ChildIndex);
        Assert.Equal(expectedXprv, wallet.SerializeExtendedKey(parsedPrv));

        // Round-trip parse xpub
        using var parsedPub = wallet.ParseExtendedKey(expectedXpub, out var pubNetwork);
        using var neutered = wallet.Neuter(derived);
        Assert.Equal(Bip32HdWallet.ExtendedKeyNetwork.Mainnet, pubNetwork);
        Assert.False(parsedPub.IsPrivate);
        Assert.Equal(neutered.Key, parsedPub.Key);
        Assert.Equal(neutered.ChainCode, parsedPub.ChainCode);
        Assert.Equal(neutered.Depth, parsedPub.Depth);
        Assert.Equal(neutered.ParentFingerprint, parsedPub.ParentFingerprint);
        Assert.Equal(neutered.ChildIndex, parsedPub.ChildIndex);
        Assert.Equal(expectedXpub, wallet.SerializeExtendedKey(parsedPub));
    }

    [Theory]
    // Vector 1 public-parent normal derivations
    [InlineData(
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
        "1",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ")]
    [InlineData(
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
        "2/1000000000",
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy")]
    // Vector 2 public-parent normal derivations
    [InlineData(
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
        "0",
        "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH")]
    [InlineData(
        "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
        "1",
        "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon")]
    [InlineData(
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        "2",
        "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt")]
    public void Bip32_CkdPub_MatchesOfficialXpubVectorsAndBuilder(
        string parentXpub,
        string relativePath,
        string expectedChildXpub)
    {
        var wallet = new Bip32HdWallet();
        using var parent = wallet.ParseExtendedKey(parentXpub);
        Assert.False(parent.IsPrivate);

        using var derived = wallet.DerivePath(parent, relativePath);
        Assert.False(derived.IsPrivate);
        Assert.Equal(expectedChildXpub, wallet.SerializeExtendedKey(derived));

        // Builder FromExtendedKey parity
        var builderResult = Crypto.HdWallet()
            .FromExtendedKey(parentXpub)
            .WithPath(relativePath)
            .Derive();
        using (builderResult.Key)
        {
            Assert.Equal(expectedChildXpub, builderResult.ToPublicExtendedKey());
        }
    }

    [Fact]
    public void Bip32_TestnetTprvTpubAndErrorCases_WorkAsExpected()
    {
        var wallet = new Bip32HdWallet();
        using var master = wallet.GenerateMasterKey(Convert.FromHexString("000102030405060708090a0b0c0d0e0f"));

        var tprv = wallet.SerializePrivateKey(master, Bip32HdWallet.ExtendedKeyNetwork.Testnet);
        var tpub = wallet.SerializePublicKey(master, Bip32HdWallet.ExtendedKeyNetwork.Testnet);
        Assert.StartsWith("tprv", tprv, StringComparison.Ordinal);
        Assert.StartsWith("tpub", tpub, StringComparison.Ordinal);

        using var parsedTprv = wallet.ParseExtendedKey(tprv, out var net1);
        using var parsedTpub = wallet.ParseExtendedKey(tpub, out var net2);
        Assert.Equal(Bip32HdWallet.ExtendedKeyNetwork.Testnet, net1);
        Assert.Equal(Bip32HdWallet.ExtendedKeyNetwork.Testnet, net2);
        Assert.True(parsedTprv.IsPrivate);
        Assert.False(parsedTpub.IsPrivate);

        // Hardened derivation from public key must throw NotSupportedException
        Assert.Throws<NotSupportedException>(() => wallet.DeriveChild(parsedTpub, Bip32HdWallet.HardenedOffset));
        Assert.Throws<NotSupportedException>(() => wallet.DerivePath(parsedTpub, "0'"));

        // Serializing a public key as private throws InvalidOperationException
        Assert.Throws<InvalidOperationException>(() => wallet.SerializePrivateKey(parsedTpub));

        // Tampered Base58Check checksum must throw FormatException
        var badChars = tprv.ToCharArray();
        badChars[^1] = badChars[^1] == '1' ? '2' : '1';
        Assert.Throws<FormatException>(() => wallet.ParseExtendedKey(new string(badChars)));

        // Invalid Base58 characters (0, O, I, l) must throw FormatException
        Assert.Throws<FormatException>(() => wallet.ParseExtendedKey("xprv0OIl" + tprv[8..]));
        Assert.Throws<FormatException>(() => wallet.ParseExtendedKey("short"));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // 3. Streaming Chunked AEAD (AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305)
    // ═══════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 0, 256)]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 1, 256)]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 255, 256)]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 256, 256)]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 257, 256)]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm, 1024, 256)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305, 0, 128)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305, 127, 128)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305, 128, 128)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305, 129, 128)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305, 777, 128)]
    [InlineData(StreamingAeadAlgorithm.XChaCha20Poly1305, 0, 192)]
    [InlineData(StreamingAeadAlgorithm.XChaCha20Poly1305, 192, 192)]
    [InlineData(StreamingAeadAlgorithm.XChaCha20Poly1305, 193, 192)]
    [InlineData(StreamingAeadAlgorithm.XChaCha20Poly1305, 1000, 192)]
    public async Task StreamingAead_SyncAndAsyncRoundTrip_AllAlgorithmsAndChunkBoundariesAsync(
        StreamingAeadAlgorithm algorithm,
        int payloadLength,
        int chunkSize)
    {
        var key = Crypto.RandomBytes(StreamingAead.KeySize);
        var aad = Encoding.UTF8.GetBytes($"aad-{algorithm}-{payloadLength}");
        var plaintext = CreateDeterministicBytes(payloadLength);

        // Sync via Crypto facade
        using var syncPlainIn = new FragmentedReadStream(plaintext, maxReadBytes: 17);
        using var syncCipher = new MemoryStream();
        Crypto.EncryptStream(syncPlainIn, syncCipher, key, algorithm, aad, chunkSize);

        syncCipher.Position = 0;
        using var syncCipherFrag = new FragmentedReadStream(syncCipher.ToArray(), maxReadBytes: 13);
        using var syncPlainOut = new MemoryStream();
        Crypto.DecryptStream(syncCipherFrag, syncPlainOut, key, aad);
        Assert.Equal(plaintext, syncPlainOut.ToArray());

        // Async via Crypto facade
        using var asyncPlainIn = new FragmentedReadStream(plaintext, maxReadBytes: 19);
        using var asyncCipher = new MemoryStream();
        await Crypto.EncryptStreamAsync(asyncPlainIn, asyncCipher, key, algorithm, aad, chunkSize, TestContext.Current.CancellationToken);

        using var asyncCipherFrag = new FragmentedReadStream(asyncCipher.ToArray(), maxReadBytes: 11);
        using var asyncPlainOut = new MemoryStream();
        await Crypto.DecryptStreamAsync(asyncCipherFrag, asyncPlainOut, key, aad, TestContext.Current.CancellationToken);
        Assert.Equal(plaintext, asyncPlainOut.ToArray());
    }

    [Fact]
    public async Task StreamingAead_LargeMultiMegabyteStream_RoundTripsWithAllAlgorithmsAsync()
    {
        var key = Crypto.RandomBytes(StreamingAead.KeySize);
        var plaintext = CreateDeterministicBytes((2 * 1024 * 1024) + 12345); // > 2 MiB (~33 chunks at 64 KiB)
        var aad = "large-file-metadata-v1"u8.ToArray();

        StreamingAeadAlgorithm[] algorithms =
        [
            StreamingAeadAlgorithm.Aes256Gcm,
            StreamingAeadAlgorithm.ChaCha20Poly1305,
            StreamingAeadAlgorithm.XChaCha20Poly1305
        ];

        foreach (var alg in algorithms)
        {
            using var input = new MemoryStream(plaintext, writable: false);
            using var encrypted = new MemoryStream();
            await Crypto.EncryptStreamAsync(input, encrypted, key, alg, aad, cancellationToken: TestContext.Current.CancellationToken);

            encrypted.Position = 0;
            using var decrypted = new MemoryStream();
            await Crypto.DecryptStreamAsync(encrypted, decrypted, key, aad, TestContext.Current.CancellationToken);

            Assert.Equal(plaintext, decrypted.ToArray());
        }
    }

    [Theory]
    [InlineData(StreamingAeadAlgorithm.Aes256Gcm)]
    [InlineData(StreamingAeadAlgorithm.ChaCha20Poly1305)]
    [InlineData(StreamingAeadAlgorithm.XChaCha20Poly1305)]
    public void StreamingAead_RejectsReorderingDroppingDuplicationTruncationExtensionHeaderAndAadTampering(
        StreamingAeadAlgorithm algorithm)
    {
        const int chunkSize = 128;
        var headerSize = algorithm == StreamingAeadAlgorithm.XChaCha20Poly1305 ? 34 : 22;
        var frameSize = chunkSize + StreamingAead.TagSize; // 144 bytes per full chunk

        var key = Crypto.RandomBytes(StreamingAead.KeySize);
        var wrongKey = Crypto.RandomBytes(StreamingAead.KeySize);
        var aad = "stream-aad"u8.ToArray();
        var plaintext = CreateDeterministicBytes(chunkSize * 3); // Exactly 3 full chunks

        using var cipherMs = new MemoryStream();
        Crypto.EncryptStream(new MemoryStream(plaintext), cipherMs, key, algorithm, aad, chunkSize);
        var validCiphertext = cipherMs.ToArray();
        Assert.Equal(headerSize + (3 * frameSize), validCiphertext.Length);

        // 1. Wrong key
        Assert.Throws<CryptographicException>(() => DecryptBytes(validCiphertext, wrongKey, aad));

        // 2. Wrong AAD
        Assert.Throws<CryptographicException>(() => DecryptBytes(validCiphertext, key, "wrong-aad"u8));

        // 3. Header bit flip (nonce byte)
        var tamperedHeader = validCiphertext.ToArray();
        tamperedHeader[headerSize - 1] ^= 0x01;
        Assert.Throws<CryptographicException>(() => DecryptBytes(tamperedHeader, key, aad));

        // 4. Chunk reordering (swap chunk 0 and chunk 1)
        var reordered = validCiphertext.ToArray();
        Buffer.BlockCopy(validCiphertext, headerSize + frameSize, reordered, headerSize, frameSize);
        Buffer.BlockCopy(validCiphertext, headerSize, reordered, headerSize + frameSize, frameSize);
        Assert.Throws<CryptographicException>(() => DecryptBytes(reordered, key, aad));

        // 5. Chunk dropping (drop middle chunk 1, keep chunk 0 and chunk 2)
        var dropped = new byte[headerSize + (2 * frameSize)];
        Buffer.BlockCopy(validCiphertext, 0, dropped, 0, headerSize + frameSize);
        Buffer.BlockCopy(validCiphertext, headerSize + (2 * frameSize), dropped, headerSize + frameSize, frameSize);
        Assert.Throws<CryptographicException>(() => DecryptBytes(dropped, key, aad));

        // 6. Chunk duplication (duplicate chunk 0 before chunk 1)
        var duplicated = new byte[validCiphertext.Length + frameSize];
        Buffer.BlockCopy(validCiphertext, 0, duplicated, 0, headerSize + frameSize);
        Buffer.BlockCopy(validCiphertext, headerSize, duplicated, headerSize + frameSize, frameSize);
        Buffer.BlockCopy(validCiphertext, headerSize + frameSize, duplicated, headerSize + (2 * frameSize), 2 * frameSize);
        Assert.Throws<CryptographicException>(() => DecryptBytes(duplicated, key, aad));

        // 7. Stream truncation at exact chunk boundary (drop final chunk 2 — isFinal flag catches this!)
        var truncatedBoundary = validCiphertext.AsSpan(0, headerSize + (2 * frameSize)).ToArray();
        Assert.Throws<CryptographicException>(() => DecryptBytes(truncatedBoundary, key, aad));

        // 8. Stream truncation mid-chunk
        var truncatedMid = validCiphertext.AsSpan(0, validCiphertext.Length - 5).ToArray();
        Assert.Throws<CryptographicException>(() => DecryptBytes(truncatedMid, key, aad));

        // 9. Appended trailing bytes after exact-multiple final chunk
        var extended = new byte[validCiphertext.Length + 1];
        Buffer.BlockCopy(validCiphertext, 0, extended, 0, validCiphertext.Length);
        Assert.Throws<CryptographicException>(() => DecryptBytes(extended, key, aad));

        // 10. Truncated header / empty ciphertext
        Assert.Throws<CryptographicException>(() => DecryptBytes([], key, aad));
        Assert.Throws<CryptographicException>(() => DecryptBytes(validCiphertext.AsSpan(0, headerSize).ToArray(), key, aad));
    }

    private static void DecryptBytes(byte[] ciphertext, byte[] key, ReadOnlySpan<byte> aad)
    {
        using var input = new MemoryStream(ciphertext, writable: false);
        using var output = new MemoryStream();
        Crypto.DecryptStream(input, output, key, aad);
    }

    private static byte[] CreateDeterministicBytes(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 37 + 13) & 0xFF);
        }

        return data;
    }

    private sealed class FragmentedReadStream(byte[] data, int maxReadBytes) : Stream
    {
        private int position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position
        {
            get => position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var remaining = data.Length - position;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(Math.Min(count, maxReadBytes), remaining);
            Buffer.BlockCopy(data, position, buffer, offset, toCopy);
            position += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var remaining = data.Length - position;
            if (remaining <= 0)
            {
                return ValueTask.FromResult(0);
            }

            var toCopy = Math.Min(Math.Min(buffer.Length, maxReadBytes), remaining);
            data.AsSpan(position, toCopy).CopyTo(buffer.Span);
            position += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
