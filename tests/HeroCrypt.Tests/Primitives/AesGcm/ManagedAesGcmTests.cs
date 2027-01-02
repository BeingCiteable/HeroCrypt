using System.Security.Cryptography;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.AesGcm;

/// <summary>
/// Comprehensive tests for the pure-managed constant-time <see cref="ManagedAesGcm"/> implementation
/// (NIST SP 800-38D Known Answer Tests, BCL cross-checks, tamper rejection) and
/// <see cref="NistCurveMath"/> constant-time P-256 / P-384 projective scalar multiplication and ECDH.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class ManagedAesGcmTests
{
    // ─────────────────────────────────────────────────────────────────────────
    // 1. Official NIST SP 800-38D / McGrew-Viega AES-GCM Test Cases (128/192/256)
    // ─────────────────────────────────────────────────────────────────────────

    public static TheoryData<string, string, string, string, string, string, string> NistSp80038DVectors => new()
    {
        // Test Case 1: AES-128, empty PT, empty AAD, 12B IV
        {
            "TC1-AES128-Empty",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a"
        },
        // Test Case 2: AES-128, 16B zero PT, empty AAD, 12B IV
        {
            "TC2-AES128-OneBlock",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf"
        },
        // Test Case 3: AES-128, 64B PT, empty AAD, 12B IV
        {
            "TC3-AES128-MultiBlock-NoAad",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
            "4d5c2af327cd64a62cf35abd2ba6fab4"
        },
        // Test Case 4: AES-128, 60B partial-block PT, 20B AAD, 12B IV
        {
            "TC4-AES128-PartialBlock-WithAad",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47"
        },
        // Test Case 5: AES-128, 60B PT, 20B AAD, 8B non-standard IV (SP 800-38D Section 5.2.1.1)
        {
            "TC5-AES128-NonStandard8ByteIv",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbad",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb"
        },
        // Test Case 6: AES-128, 60B PT, 20B AAD, 60B non-standard IV (SP 800-38D Section 5.2.1.1)
        {
            "TC6-AES128-NonStandard60ByteIv",
            "feffe9928665731c6d6a8f9467308308",
            "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
            "619cc5aefffe0bfa462af43c1699d050"
        },
        // Test Case 7: AES-192, empty PT, empty AAD, 12B IV
        {
            "TC7-AES192-Empty",
            "000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "cd33b28ac773f74ba00ed1f312572435"
        },
        // Test Case 9: AES-192, 64B PT, empty AAD, 12B IV
        {
            "TC9-AES192-MultiBlock-NoAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256",
            "9924a7c8587336bfb118024db8674a14"
        },
        // Test Case 10: AES-192, 60B partial-block PT, 20B AAD, 12B IV
        {
            "TC10-AES192-PartialBlock-WithAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
            "2519498e80f1478f37ba55bd6d27618c"
        },
        // Test Case 13: AES-256, empty PT, empty AAD, 12B IV
        {
            "TC13-AES256-Empty",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b"
        },
        // Test Case 15: AES-256, 64B PT, empty AAD, 12B IV
        {
            "TC15-AES256-MultiBlock-NoAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c"
        },
        // Test Case 16: AES-256, 60B partial-block PT, 20B AAD, 12B IV
        {
            "TC16-AES256-PartialBlock-WithAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b"
        }
    };

    [Theory]
    [MemberData(nameof(NistSp80038DVectors))]
    public void ManagedAesGcm_NistSp80038D_KnownAnswerVectors_MatchExactCiphertextAndTag(
        string caseName,
        string keyHex,
        string ivHex,
        string ptHex,
        string aadHex,
        string expectedCtHex,
        string expectedTagHex)
    {
        _ = caseName;
        var key = Convert.FromHexString(keyHex);
        var iv = Convert.FromHexString(ivHex);
        var pt = Convert.FromHexString(ptHex);
        var aad = Convert.FromHexString(aadHex);
        var expectedCt = Convert.FromHexString(expectedCtHex);
        var expectedTag = Convert.FromHexString(expectedTagHex);

        var actualCt = new byte[pt.Length];
        var actualTag = new byte[16];
        ManagedAesGcm.Encrypt(key, iv, pt, actualCt, actualTag, aad);

        CryptoAssertions.AssertBytesEqual(expectedCt, actualCt);
        CryptoAssertions.AssertBytesEqual(expectedTag, actualTag);

        var decrypted = new byte[pt.Length];
        var ok = ManagedAesGcm.TryDecrypt(key, iv, actualCt, actualTag, decrypted, aad);
        Assert.True(ok);
        CryptoAssertions.AssertBytesEqual(pt, decrypted);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. Byte-for-Byte Cross-Checks vs BCL System.Security.Cryptography.AesGcm
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void ManagedAesGcm_MatchesBclAesGcm_AcrossLengthsAadsAndTagSizes(int keySize)
    {
        var lengths = new[] { 0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 127, 128, 255, 513, 1024 };
        var aadLengths = new[] { 0, 1, 15, 16, 17, 65 };
        var tagSizes = new[] { 12, 13, 14, 15, 16 };

        var key = TestHelpers.RandomBytes(keySize);
        var nonce = TestHelpers.RandomBytes(12);

        var supportedSizes = System.Security.Cryptography.AesGcm.TagByteSizes;

        foreach (var tagSize in tagSizes)
        {
            var bclSupportsTagSize = tagSize >= supportedSizes.MinSize
                && tagSize <= supportedSizes.MaxSize
                && (supportedSizes.SkipSize == 0 || (tagSize - supportedSizes.MinSize) % supportedSizes.SkipSize == 0);

            using var bcl = bclSupportsTagSize
                ? new System.Security.Cryptography.AesGcm(key, tagSize)
                : new System.Security.Cryptography.AesGcm(key, 16);

            foreach (var ptLen in lengths)
            {
                var aadLen = aadLengths[ptLen % aadLengths.Length];
                var pt = TestHelpers.RandomBytes(ptLen);
                var aad = TestHelpers.RandomBytes(aadLen);

                var bclCt = new byte[ptLen];
                var bclTag = new byte[bclSupportsTagSize ? tagSize : 16];
                bcl.Encrypt(nonce, pt, bclCt, bclTag, aad);

                var managedCt = new byte[ptLen];
                var managedTag = new byte[tagSize];
                ManagedAesGcm.Encrypt(key, nonce, pt, managedCt, managedTag, aad);

                CryptoAssertions.AssertBytesEqual(bclCt, managedCt);
                if (bclSupportsTagSize)
                {
                    CryptoAssertions.AssertBytesEqual(bclTag, managedTag);

                    // Cross-decrypt: Managed decrypts BCL ciphertext
                    var decryptedByManaged = new byte[ptLen];
                    Assert.True(ManagedAesGcm.TryDecrypt(key, nonce, bclCt, bclTag, decryptedByManaged, aad));
                    CryptoAssertions.AssertBytesEqual(pt, decryptedByManaged);

                    // Cross-decrypt: BCL decrypts Managed ciphertext
                    var decryptedByBcl = new byte[ptLen];
                    bcl.Decrypt(nonce, managedCt, managedTag, decryptedByBcl, aad);
                    CryptoAssertions.AssertBytesEqual(pt, decryptedByBcl);
                }
                else
                {
                    // macOS Apple CryptoKit only accepts 16-byte tags; verify NIST SP 800-38D §5.2.1.2 truncated tag.
                    CryptoAssertions.AssertBytesEqual(bclTag[..tagSize], managedTag);

                    var decryptedByManaged = new byte[ptLen];
                    Assert.True(ManagedAesGcm.TryDecrypt(key, nonce, managedCt, managedTag, decryptedByManaged, aad));
                    CryptoAssertions.AssertBytesEqual(pt, decryptedByManaged);
                }
            }
        }
    }

    [Fact]
    public void ManagedAesGcm_InPlaceEncryptAndDecrypt_RoundTrips()
    {
        var key = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(12);
        var aad = TestHelpers.RandomBytes(29);
        var original = TestHelpers.RandomBytes(197);
        var buffer = (byte[])original.Clone();
        var tag = new byte[16];

        ManagedAesGcm.Encrypt(key, nonce, buffer, buffer, tag, aad);
        Assert.False(buffer.AsSpan().SequenceEqual(original));

        Assert.True(ManagedAesGcm.TryDecrypt(key, nonce, buffer, tag, buffer, aad));
        CryptoAssertions.AssertBytesEqual(original, buffer);
    }

    [Fact]
    public void ManagedAesGcm_GHashHardware_MatchesScalar_AcrossFourBlockBoundaries()
    {
        var lengths = new[] { 0, 1, 15, 16, 48, 63, 64, 65, 127, 128, 256, 1024, 4096 };
        var hBlock = TestHelpers.RandomBytes(16);
        var aad = TestHelpers.RandomBytes(73);
        var expected = new byte[16];
        var actual = new byte[16];

        foreach (var len in lengths)
        {
            var data = TestHelpers.RandomBytes(len);
            ManagedAesGcm.ComputeGHashScalar(hBlock, aad, data, expected);
            ManagedAesGcm.ComputeGHash(hBlock, aad, data, actual);
            CryptoAssertions.AssertBytesEqual(expected, actual);

            ManagedAesGcm.ComputeGHashScalar(hBlock, data, [], expected);
            ManagedAesGcm.ComputeGHash(hBlock, data, [], actual);
            CryptoAssertions.AssertBytesEqual(expected, actual);
        }
    }

#if NET8_0_OR_GREATER
    [Fact]
    public void Crypto_TryEncryptAndDecryptAesGcm_HardwareOneShot_MatchesBclAndZeroAlloc()
    {
        var key = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(12);
        var aad = TestHelpers.RandomBytes(16);
        var pt = TestHelpers.RandomBytes(1024);
        var ct = new byte[pt.Length];
        var outPt = new byte[pt.Length];
        var tag = new byte[16];
        var bclCt = new byte[pt.Length];
        var bclTag = new byte[16];

        using var bcl = new System.Security.Cryptography.AesGcm(key, 16);
        bcl.Encrypt(nonce, pt, bclCt, bclTag, aad);

        Assert.True(Crypto.TryEncryptAesGcm(ct, tag, pt, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(bclCt, ct);
        CryptoAssertions.AssertBytesEqual(bclTag, tag);
        Assert.True(Crypto.TryDecryptAesGcm(outPt, ct, tag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(pt, outPt);

        if (HardwareAes.IsSupported && ManagedAesGcm.IsHardwareGHashSupported)
        {
            // Warm up
            for (var i = 0; i < 8; i++)
            {
                _ = Crypto.TryEncryptAesGcm(ct, tag, pt, key, nonce, aad);
                _ = Crypto.TryDecryptAesGcm(outPt, ct, tag, key, nonce, aad);
            }

            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 64; i++)
            {
                Assert.True(Crypto.TryEncryptAesGcm(ct, tag, pt, key, nonce, aad));
            }
            var encAlloc = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 64; i++)
            {
                Assert.True(Crypto.TryDecryptAesGcm(outPt, ct, tag, key, nonce, aad));
            }
            var decAlloc = GC.GetAllocatedBytesForCurrentThread() - beforeDec;

            Assert.Equal(0, encAlloc);
            Assert.Equal(0, decAlloc);
        }
    }
#endif

    // ─────────────────────────────────────────────────────────────────────────
    // 3. Tamper Rejection & Zero Plaintext Leakage on Authentication Failure
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ManagedAesGcm_TamperedCiphertextTagAadOrNonce_ReturnsFalseAndClearsPlaintext()
    {
        var key = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(12);
        var aad = TestHelpers.RandomBytes(33);
        var plaintext = TestHelpers.RandomBytes(129);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];

        ManagedAesGcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);

        // 1) Tampered ciphertext byte
        var badCt = (byte[])ciphertext.Clone();
        badCt[42] ^= 0x01;
        AssertTamperRejectedWithZeroedOutput(key, nonce, badCt, tag, aad, plaintext);

        // 2) Tampered tag byte
        var badTag = (byte[])tag.Clone();
        badTag[15] ^= 0x80;
        AssertTamperRejectedWithZeroedOutput(key, nonce, ciphertext, badTag, aad, plaintext);

        // 3) Tampered AAD byte
        var badAad = (byte[])aad.Clone();
        badAad[0] ^= 0x04;
        AssertTamperRejectedWithZeroedOutput(key, nonce, ciphertext, tag, badAad, plaintext);

        // 4) Tampered nonce byte
        var badNonce = (byte[])nonce.Clone();
        badNonce[11] ^= 0x02;
        AssertTamperRejectedWithZeroedOutput(key, badNonce, ciphertext, tag, aad, plaintext);

        // 5) Wrong key
        var wrongKey = (byte[])key.Clone();
        wrongKey[0] ^= 0xFF;
        AssertTamperRejectedWithZeroedOutput(wrongKey, nonce, ciphertext, tag, aad, plaintext);

        // 6) Invalid tag sizes (< 12 or > 16)
        AssertTamperRejectedWithZeroedOutput(key, nonce, ciphertext, new byte[11], aad, plaintext);
        AssertTamperRejectedWithZeroedOutput(key, nonce, ciphertext, new byte[17], aad, plaintext);
    }

    [Fact]
    public void ManagedAesGcm_InvalidParameters_Throws()
    {
        var ct = new byte[16];
        var tag = new byte[16];
        var pt = new byte[16];

        Assert.Throws<ArgumentException>(() => ManagedAesGcm.Encrypt(new byte[15], new byte[12], pt, ct, tag));
        Assert.Throws<ArgumentException>(() => ManagedAesGcm.Encrypt(new byte[16], [], pt, ct, tag));
        Assert.Throws<ArgumentOutOfRangeException>(() => ManagedAesGcm.Encrypt(new byte[16], new byte[12], pt, ct, new byte[11]));
        Assert.Throws<ArgumentOutOfRangeException>(() => ManagedAesGcm.Encrypt(new byte[16], new byte[12], pt, ct, new byte[17]));
        Assert.Throws<ArgumentException>(() => ManagedAesGcm.Encrypt(new byte[16], new byte[12], pt, new byte[15], tag));
        Assert.Throws<ArgumentException>(() => ManagedAesGcm.TryDecrypt(new byte[16], new byte[12], ct, tag, new byte[15]));
    }

    private static void AssertTamperRejectedWithZeroedOutput(
        byte[] key,
        byte[] nonce,
        byte[] ciphertext,
        byte[] tag,
        byte[] aad,
        byte[] originalPlaintext)
    {
        // Fill destination with sentinel 0xCC to confirm no decrypted plaintext leaks and buffer is cleared.
        var output = new byte[ciphertext.Length];
        Array.Fill(output, (byte)0xCC);

        var ok = ManagedAesGcm.TryDecrypt(key, nonce, ciphertext, tag, output, aad);

        Assert.False(ok);
        Assert.All(output, b => Assert.Equal((byte)0, b));
        Assert.False(output.AsSpan().SequenceEqual(originalPlaintext));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. NistCurveMath Constant-Time P-256 & P-384 ECDH Cross-Checks vs BCL
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(256, 32)]
    [InlineData(384, 48)]
    public void NistCurveMath_PublicKeyAndEcdh_MatchesBclECDiffieHellmanByteForByte(int curveBits, int coordLen)
    {
        var curve = curveBits == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;

        for (var trial = 0; trial < 5; trial++)
        {
            using var alice = ECDiffieHellman.Create(curve);
            using var bob = ECDiffieHellman.Create(curve);

            var aliceParams = alice.ExportParameters(includePrivateParameters: true);
            var bobParams = bob.ExportParameters(includePrivateParameters: true);

            var dA = LeftPad(aliceParams.D!, coordLen);
            var dB = LeftPad(bobParams.D!, coordLen);
            var expectedPubA = BuildUncompressedPoint(aliceParams.Q.X!, aliceParams.Q.Y!, coordLen);
            var expectedPubB = BuildUncompressedPoint(bobParams.Q.X!, bobParams.Q.Y!, coordLen);

            // 1) Public key derivation matches BCL
            var actualPubA = new byte[1 + (2 * coordLen)];
            var actualPubB = new byte[1 + (2 * coordLen)];
            Assert.True(NistCurveMath.TryDerivePublicKey(dA, actualPubA, curveBits));
            Assert.True(NistCurveMath.TryDerivePublicKey(dB, actualPubB, curveBits));
            CryptoAssertions.AssertBytesEqual(expectedPubA, actualPubA);
            CryptoAssertions.AssertBytesEqual(expectedPubB, actualPubB);

            // 2) ECDH shared secret matches BCL and is symmetric (dA * Q_B == dB * Q_A)
            var expectedSecret = alice.DeriveRawSecretAgreement(bob.PublicKey);
            var actualSecretAB = new byte[coordLen];
            var actualSecretBA = new byte[coordLen];

            Assert.True(NistCurveMath.TryComputeSharedSecret(dA, actualPubB, actualSecretAB, curveBits));
            Assert.True(NistCurveMath.TryComputeSharedSecret(dB, actualPubA, actualSecretBA, curveBits));

            CryptoAssertions.AssertBytesEqual(expectedSecret, actualSecretAB);
            CryptoAssertions.AssertBytesEqual(expectedSecret, actualSecretBA);
        }
    }

    [Fact]
    public void NistCurveMath_P256_MatchesRfc9180AppendixA31KeysAndSharedSecret()
    {
        var skEm = Convert.FromHexString("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb");
        var expectedPkEm = Convert.FromHexString(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a" +
            "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4");
        var skRm = Convert.FromHexString("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2");
        var expectedPkRm = Convert.FromHexString(
            "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a" +
            "826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0");

        var actualPkEm = new byte[65];
        var actualPkRm = new byte[65];
        Assert.True(NistCurveMath.TryDerivePublicKey(skEm, actualPkEm, 256));
        Assert.True(NistCurveMath.TryDerivePublicKey(skRm, actualPkRm, 256));
        CryptoAssertions.AssertBytesEqual(expectedPkEm, actualPkEm);
        CryptoAssertions.AssertBytesEqual(expectedPkRm, actualPkRm);

        var dhSender = new byte[32];
        var dhRecipient = new byte[32];
        Assert.True(NistCurveMath.TryComputeSharedSecret(skEm, expectedPkRm, dhSender, 256));
        Assert.True(NistCurveMath.TryComputeSharedSecret(skRm, expectedPkEm, dhRecipient, 256));
        CryptoAssertions.AssertBytesEqual(dhSender, dhRecipient);
    }

    [Theory]
    [InlineData(256, 32, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF")]
    [InlineData(384, 48, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF")]
    public void NistCurveMath_BoundaryScalarsAndInvalidPoints_HandledCorrectly(
        int curveBits,
        int coordLen,
        string orderHex,
        string primeHex)
    {
        var order = Convert.FromHexString(orderHex);
        var prime = Convert.FromHexString(primeHex);
        var pubBuf = new byte[1 + (2 * coordLen)];
        var secretBuf = new byte[coordLen];

        // Scalar = 1 -> valid generator G
        var scalarOne = new byte[coordLen];
        scalarOne[coordLen - 1] = 1;
        Assert.True(NistCurveMath.IsValidPrivateScalar(scalarOne, curveBits));
        Assert.True(NistCurveMath.TryDerivePublicKey(scalarOne, pubBuf, curveBits));
        var generator = (byte[])pubBuf.Clone();

        // Scalar = n - 1 -> valid -G = (Gx, p - Gy)
        var scalarNMinus1 = (byte[])order.Clone();
        scalarNMinus1[coordLen - 1] -= 1;
        Assert.True(NistCurveMath.IsValidPrivateScalar(scalarNMinus1, curveBits));
        var negG = new byte[1 + (2 * coordLen)];
        Assert.True(NistCurveMath.TryDerivePublicKey(scalarNMinus1, negG, curveBits));
        CryptoAssertions.AssertBytesEqual(generator.AsSpan(1, coordLen).ToArray(), negG.AsSpan(1, coordLen).ToArray());

        // Verify Gy + (-Gy) == p
        Assert.Equal(prime, AddBigEndian(generator.AsSpan(1 + coordLen, coordLen), negG.AsSpan(1 + coordLen, coordLen)));

        // Invalid scalar = 0
        var zeroScalar = new byte[coordLen];
        Assert.False(NistCurveMath.IsValidPrivateScalar(zeroScalar, curveBits));
        Assert.False(NistCurveMath.TryDerivePublicKey(zeroScalar, pubBuf, curveBits));
        Assert.False(NistCurveMath.TryComputeSharedSecret(zeroScalar, generator, secretBuf, curveBits));

        // Invalid scalar = n (curve order)
        Assert.False(NistCurveMath.IsValidPrivateScalar(order, curveBits));
        Assert.False(NistCurveMath.TryDerivePublicKey(order, pubBuf, curveBits));
        Assert.False(NistCurveMath.TryComputeSharedSecret(order, generator, secretBuf, curveBits));

        // Invalid scalar = n + 1
        var orderPlus1 = (byte[])order.Clone();
        orderPlus1[coordLen - 1] += 1;
        Assert.False(NistCurveMath.IsValidPrivateScalar(orderPlus1, curveBits));
        Assert.False(NistCurveMath.TryDerivePublicKey(orderPlus1, pubBuf, curveBits));

        // Invalid scalar = all 0xFF
        var allOnes = Enumerable.Repeat((byte)0xFF, coordLen).ToArray();
        Assert.False(NistCurveMath.IsValidPrivateScalar(allOnes, curveBits));
        Assert.False(NistCurveMath.TryComputeSharedSecret(allOnes, generator, secretBuf, curveBits));

        // Invalid peer point: off-curve (flip last bit of Y)
        var offCurve = (byte[])generator.Clone();
        offCurve[^1] ^= 0x01;
        Assert.False(NistCurveMath.TryComputeSharedSecret(scalarOne, offCurve, secretBuf, curveBits));

        // Invalid peer point: wrong prefix (0x02 instead of 0x04)
        var compressedPrefix = (byte[])generator.Clone();
        compressedPrefix[0] = 0x02;
        Assert.False(NistCurveMath.TryComputeSharedSecret(scalarOne, compressedPrefix, secretBuf, curveBits));

        // Invalid peer point: (0, 0)
        var zeroPoint = new byte[1 + (2 * coordLen)];
        zeroPoint[0] = 0x04;
        Assert.False(NistCurveMath.TryComputeSharedSecret(scalarOne, zeroPoint, secretBuf, curveBits));

        // Invalid peer point: coordinate == p
        var coordEqPrime = (byte[])generator.Clone();
        prime.CopyTo(coordEqPrime, 1);
        Assert.False(NistCurveMath.TryComputeSharedSecret(scalarOne, coordEqPrime, secretBuf, curveBits));
    }

    private static byte[] LeftPad(byte[] source, int length)
    {
        var result = new byte[length];
        source.CopyTo(result, length - source.Length);
        return result;
    }

    private static byte[] BuildUncompressedPoint(byte[] x, byte[] y, int coordLen)
    {
        var result = new byte[1 + (2 * coordLen)];
        result[0] = 0x04;
        LeftPad(x, coordLen).CopyTo(result, 1);
        LeftPad(y, coordLen).CopyTo(result, 1 + coordLen);
        return result;
    }

    private static byte[] AddBigEndian(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        var result = new byte[a.Length];
        var carry = 0;
        for (var i = a.Length - 1; i >= 0; i--)
        {
            var sum = a[i] + b[i] + carry;
            result[i] = (byte)sum;
            carry = sum >> 8;
        }

        return result;
    }
}
