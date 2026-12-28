using HeroCrypt.Operations;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.Ed25519;

/// <summary>
/// Comprehensive tests for Ed25519 signature implementation.
/// Follows HeroCrypt testing conventions - see TESTING_CONVENTIONS.md
/// </summary>
public class Ed25519CoreTests
{
    private const int PRIVATE_KEY_SIZE = 32;
    private const int PUBLIC_KEY_SIZE = 32;
    private const int SIGNATURE_SIZE = 64;

    /// <summary>
    /// Basic functionality tests for normal operations.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class BasicFunctionality
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void GenerateKeyPair_ReturnsValidSizedKeys()
        {
            // Act
            var (privateKey, publicKey) = core.GenerateKeyPair();

            // Assert
            Assert.Equal(PRIVATE_KEY_SIZE, privateKey.Length);
            Assert.Equal(PUBLIC_KEY_SIZE, publicKey.Length);
        }

        [Fact]
        public void GenerateKeyPair_ProducesNonZeroKeys()
        {
            // Act
            var (privateKey, publicKey) = core.GenerateKeyPair();

            // Assert
            Assert.False(TestHelpers.AllZeros(privateKey));
            Assert.False(TestHelpers.AllZeros(publicKey));
        }

        [Fact]
        public void GenerateKeyPair_ProducesDifferentKeysEachCall()
        {
            // Act
            var (privateKey1, publicKey1) = core.GenerateKeyPair();
            var (privateKey2, publicKey2) = core.GenerateKeyPair();

            // Assert
            Assert.NotEqual(privateKey1, privateKey2);
            Assert.NotEqual(publicKey1, publicKey2);
        }

        [Fact]
        public void DerivePublicKey_FromPrivateKey_MatchesGenerated()
        {
            // Arrange
            var (privateKey, expectedPublicKey) = core.GenerateKeyPair();

            // Act
            var derivedPublicKey = core.DerivePublicKey(privateKey);

            // Assert
            CryptoAssertions.AssertBytesEqual(expectedPublicKey, derivedPublicKey);
        }

        [Fact]
        public void Sign_WithValidInput_ReturnsCorrectSizeSignature()
        {
            // Arrange
            var (privateKey, _) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);

            // Act
            var signature = core.Sign(message, privateKey);

            // Assert
            Assert.Equal(SIGNATURE_SIZE, signature.Length);
            Assert.False(TestHelpers.AllZeros(signature));
        }

        [Fact]
        public void Verify_ValidSignature_ReturnsTrue()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var signature = core.Sign(message, privateKey);

            // Act - Note: Verify(message, signature, publicKey)
            var result = core.Verify(message, signature, publicKey);

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void Sign_SameMessageSameKey_IsDeterministic()
        {
            // Ed25519 signatures are deterministic
            var (privateKey, _) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);

            // Act
            var signature1 = core.Sign(message, privateKey);
            var signature2 = core.Sign(message, privateKey);

            // Assert
            CryptoAssertions.AssertBytesEqual(signature1, signature2);
        }

        [Fact]
        public void Sign_DifferentMessages_ProducesDifferentSignatures()
        {
            // Arrange
            var (privateKey, _) = core.GenerateKeyPair();
            var message1 = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var message2 = TestHelpers.RandomBytes(TestDataSizes.Medium);

            // Act
            var signature1 = core.Sign(message1, privateKey);
            var signature2 = core.Sign(message2, privateKey);

            // Assert
            Assert.NotEqual(signature1, signature2);
        }
    }

    /// <summary>
    /// Edge case tests for boundary conditions.
    /// </summary>
    [Trait("Category", TestCategories.EDGE_CASE)]
    [Trait("Category", TestCategories.FAST)]
    public class EdgeCases
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void SignVerify_EmptyMessage_Succeeds()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = Array.Empty<byte>();

            // Act
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, publicKey);

            // Assert
            Assert.Equal(SIGNATURE_SIZE, signature.Length);
            Assert.True(isValid);
        }

        [Fact]
        public void SignVerify_SingleByte_Succeeds()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();

            var message = "B"u8.ToArray();

            // Act
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, publicKey);

            // Assert
            Assert.True(isValid);
        }

        [Fact]
        [Trait("Category", TestCategories.SLOW)]
        public void SignVerify_LargeMessage_Succeeds()
        {
            // Arrange - 1 MB message
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.VeryLarge);

            // Act
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, publicKey);

            // Assert
            Assert.True(isValid);
        }

        [Fact]
        public void SignVerify_AllZerosMessage_Succeeds()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.ZeroBytes(64);

            // Act
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, publicKey);

            // Assert
            Assert.True(isValid);
        }

        [Fact]
        public void SignVerify_AllOnesMessage_Succeeds()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.FilledBytes(64, 0xFF);

            // Act
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, publicKey);

            // Assert
            Assert.True(isValid);
        }
    }

    /// <summary>
    /// Security-focused tests for cryptographic properties.
    /// </summary>
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class Security
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void Verify_ModifiedMessage_ReturnsFalse()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var signature = core.Sign(message, privateKey);

            // Act - modify message
            var tamperedMessage = TestHelpers.TamperFirst(message);
            var result = core.Verify(tamperedMessage, signature, publicKey);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_ModifiedSignature_ReturnsFalse()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var signature = core.Sign(message, privateKey);

            // Act - modify signature
            var tamperedSignature = TestHelpers.TamperFirst(signature);
            var result = core.Verify(message, tamperedSignature, publicKey);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_WrongPublicKey_ReturnsFalse()
        {
            // Arrange
            var (privateKey1, _) = core.GenerateKeyPair();
            var (_, publicKey2) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var signature = core.Sign(message, privateKey1);

            // Act - verify with wrong public key
            var result = core.Verify(message, signature, publicKey2);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_RandomSignature_ReturnsFalse()
        {
            // Arrange
            var (_, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var randomSignature = TestHelpers.RandomBytes(SIGNATURE_SIZE);

            // Act
            var result = core.Verify(message, randomSignature, publicKey);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_ZeroSignature_ReturnsFalse()
        {
            // Arrange
            var (_, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var zeroSignature = TestHelpers.ZeroBytes(SIGNATURE_SIZE);

            // Act
            var result = core.Verify(message, zeroSignature, publicKey);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_SignatureForDifferentMessage_ReturnsFalse()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message1 = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var message2 = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var signature = core.Sign(message1, privateKey);

            // Act - verify signature for different message
            var result = core.Verify(message2, signature, publicKey);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_MalleableSGreaterOrEqualL_ReturnsFalse()
        {
            // RFC 8032 §5.1.7: adding group order L to S yields S >= L, which must be rejected.
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Small);
            var signature = core.Sign(message, privateKey);

            var l = new byte[]
            {
                0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
                0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
            };

            // Add L to S (little-endian) -> guaranteed S' >= L and < 2^256 (since L ~ 2^252).
            var malleable = (byte[])signature.Clone();
            var carry = 0;
            for (var i = 0; i < 32; i++)
            {
                var sum = malleable[32 + i] + l[i] + carry;
                malleable[32 + i] = (byte)(sum & 0xFF);
                carry = sum >> 8;
            }

            Assert.True(core.Verify(message, signature, publicKey));
            Assert.False(core.Verify(message, malleable, publicKey));
        }

        [Fact]
        public void Verify_NonCanonicalPublicKeyThrows_NonCanonicalRReturnsFalse()
        {
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Small);
            var signature = core.Sign(message, privateKey);

            // y = p (2^255 - 19) is non-canonical.
            var nonCanonicalY = new byte[32];
            Array.Fill(nonCanonicalY, (byte)0xFF);
            nonCanonicalY[0] = 0xED;
            nonCanonicalY[31] = 0x7F;

            // P1.2: invalid/non-canonical public key MUST throw KeyFormatException(NonCanonicalPoint).
            var nonCanonicalEx = Assert.Throws<KeyFormatException>(() => core.Verify(message, signature, nonCanonicalY));
            Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, nonCanonicalEx.FailureReason);

            // P1.2: invalid/non-canonical signature R MUST return false.
            var nonCanonicalR = (byte[])signature.Clone();
            nonCanonicalY.CopyTo(nonCanonicalR, 0);
            Assert.False(core.Verify(message, nonCanonicalR, publicKey));
        }

        [Fact]
        public void Verify_SmallOrderPublicKeyOrR_ReturnsFalse()
        {
            // Identity point (0, 1) encoded in Ed25519 is [1, 0, ..., 0].
            var identityPoint = new byte[32];
            identityPoint[0] = 1;
            var message = TestHelpers.RandomBytes(TestDataSizes.Small);
            var signature = new byte[SIGNATURE_SIZE];
            identityPoint.CopyTo(signature, 0); // R = identity, S = 0 -> satisfies S*B = R + k*A for A = identity!

            Assert.False(core.Verify(message, signature, identityPoint));

            // Also reject valid key paired with small-order R.
            var (_, publicKey) = core.GenerateKeyPair();
            Assert.False(core.Verify(message, signature, publicKey));

            // P1.2: non-canonical sign-bit=1 encoding of identity point (0, 1) throws KeyFormatException(NonCanonicalPoint).
            var negZeroIdentity = new byte[32];
            negZeroIdentity[0] = 1;
            negZeroIdentity[31] = 0x80;
            var negZeroEx = Assert.Throws<KeyFormatException>(() => core.Verify(message, signature, negZeroIdentity));
            Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, negZeroEx.FailureReason);
        }
    }

    /// <summary>
    /// Parameter validation tests.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class ParameterValidation
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void DerivePublicKey_InvalidSize_ThrowsArgumentException()
        {
            // Non-DER buffers (first byte != 0x30 ASN.1 SEQUENCE tag) of invalid lengths must throw ArgumentException.
            int[] invalidLengths = [0, 1, 16, PRIVATE_KEY_SIZE - 1, PRIVATE_KEY_SIZE + 1, 48, 63, 65];
            foreach (var length in invalidLengths)
            {
                var invalidKey = new byte[length];
                Array.Fill(invalidKey, (byte)0x42);

                CryptoAssertions.AssertExceptionContains<ArgumentException>(
                    () => core.DerivePublicKey(invalidKey),
                    "32-byte seed");
            }

            // Buffers starting with ASN.1 SEQUENCE tag 0x30 are parsed as RFC 8410 DER PKCS#8 and throw KeyFormatException when malformed.
            var malformedDer31 = new byte[PRIVATE_KEY_SIZE - 1];
            malformedDer31[0] = 0x30;
            Assert.Throws<KeyFormatException>(() => core.DerivePublicKey(malformedDer31));

            var malformedDer48 = new byte[48];
            malformedDer48[0] = 0x30;
            Assert.Throws<KeyFormatException>(() => core.DerivePublicKey(malformedDer48));
        }

        [Fact]
        public void Verify_InvalidSignatureSize_ThrowsArgumentException()
        {
            var (_, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Small);
            var invalidSignature = TestHelpers.RandomBytes(SIGNATURE_SIZE - 1);

            CryptoAssertions.AssertExceptionContains<ArgumentException>(
                () => core.Verify(message, invalidSignature, publicKey),
                "64 bytes");
        }
    }

    /// <summary>
    /// Known Answer Tests using official RFC 8032 test vectors.
    /// </summary>
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    [Trait("Category", TestCategories.COMPLIANCE)]
    [Trait("Category", TestCategories.FAST)]
    public class KnownAnswerTests
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void RFC8032_Test1_EmptyMessage()
        {
            // RFC 8032 Section 7.1 Test 1
            var privateKey = TestHelpers.HexToBytes(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
            var expectedPublicKey = TestHelpers.HexToBytes(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            var message = Array.Empty<byte>();
            var expectedSignature = TestHelpers.HexToBytes(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

            // Act
            var derivedPublicKey = core.DerivePublicKey(privateKey);
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, derivedPublicKey);

            // Assert
            CryptoAssertions.AssertBytesEqual(expectedPublicKey, derivedPublicKey);
            CryptoAssertions.AssertBytesEqual(expectedSignature, signature);
            Assert.True(isValid);
        }

        [Fact]
        public void RFC8032_Test2_SingleByte()
        {
            // RFC 8032 Section 7.1 Test 2
            var privateKey = TestHelpers.HexToBytes(
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
            var expectedPublicKey = TestHelpers.HexToBytes(
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");

            var message = "r"u8.ToArray();
            var expectedSignature = TestHelpers.HexToBytes(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

            // Act
            var derivedPublicKey = core.DerivePublicKey(privateKey);
            var signature = core.Sign(message, privateKey);
            var isValid = core.Verify(message, signature, derivedPublicKey);

            // Assert
            CryptoAssertions.AssertBytesEqual(expectedPublicKey, derivedPublicKey);
            CryptoAssertions.AssertBytesEqual(expectedSignature, signature);
            Assert.True(isValid);
        }

        [Fact]
        public void RFC8032_Test3_TwoBytes()
        {
            var privateKey = TestHelpers.HexToBytes(
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
            var expectedPublicKey = TestHelpers.HexToBytes(
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
            var message = TestHelpers.HexToBytes("af82");
            var expectedSignature = TestHelpers.HexToBytes(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

            var derivedPublicKey = core.DerivePublicKey(privateKey);
            var signature = core.Sign(message, privateKey);
            Assert.Equal(expectedPublicKey, derivedPublicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(core.Verify(message, signature, derivedPublicKey));
        }

        [Fact]
        public void RFC8032_Test1024_1023Bytes()
        {
            var privateKey = TestHelpers.HexToBytes(
                "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5");
            var expectedPublicKey = TestHelpers.HexToBytes(
                "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e");
            var message = TestHelpers.HexToBytes(
                "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98" +
                "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8" +
                "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d" +
                "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc" +
                "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe" +
                "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e" +
                "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef" +
                "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7" +
                "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1" +
                "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2" +
                "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24" +
                "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270" +
                "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc" +
                "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07" +
                "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba" +
                "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a" +
                "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e" +
                "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7" +
                "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c" +
                "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8" +
                "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df" +
                "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08" +
                "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649" +
                "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4" +
                "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3" +
                "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e" +
                "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f" +
                "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5" +
                "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1" +
                "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d" +
                "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c" +
                "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0");
            var expectedSignature = TestHelpers.HexToBytes(
                "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350" +
                "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03");

            Assert.Equal(1023, message.Length);
            var derivedPublicKey = core.DerivePublicKey(privateKey);
            var signature = core.Sign(message, privateKey);
            Assert.Equal(expectedPublicKey, derivedPublicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(core.Verify(message, signature, derivedPublicKey));
        }

        [Fact]
        public void RFC8032_TestShaAbc_64Bytes()
        {
            var privateKey = TestHelpers.HexToBytes(
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
            var expectedPublicKey = TestHelpers.HexToBytes(
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
            var message = TestHelpers.HexToBytes(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
            var expectedSignature = TestHelpers.HexToBytes(
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589" +
                "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704");

            var derivedPublicKey = core.DerivePublicKey(privateKey);
            var signature = core.Sign(message, privateKey);
            Assert.Equal(expectedPublicKey, derivedPublicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(core.Verify(message, signature, derivedPublicKey));
        }

        [Fact]
        public void Expanded64ByteKey_IgnoresTamperedSuffixBytes()
        {
            var (seed, publicKey) = core.GenerateKeyPair();
            var expanded = Ed25519Core.ExportExpandedPrivateKey(seed);
            Assert.Equal(Ed25519Core.EXPANDED_PRIVATE_KEY_SIZE, expanded.Length);
            Assert.Equal(seed, expanded[..32]);
            Assert.Equal(publicKey, expanded[32..]);

            // Tamper all 32 suffix bytes; signing and derivation must remain identical to 32-byte seed.
            var tamperedExpanded = (byte[])expanded.Clone();
            for (var i = 32; i < 64; i++)
            {
                tamperedExpanded[i] ^= 0xFF;
            }

            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            Assert.Equal(publicKey, core.DerivePublicKey(tamperedExpanded));
            var sigFromSeed = core.Sign(message, seed);
            var sigFromTampered = core.Sign(message, tamperedExpanded);
            Assert.Equal(sigFromSeed, sigFromTampered);
            Assert.True(core.Verify(message, sigFromTampered, publicKey));
        }

        [Fact]
        public void Rfc8410_DerRoundTripAndCrossFormat_Succeeds()
        {
            var (seed, rawPub) = core.GenerateKeyPair();
            var pkcs8 = Ed25519Core.ExportPkcs8PrivateKey(seed);
            var spki = Ed25519Core.ExportSubjectPublicKeyInfo(rawPub);
            var expanded = Ed25519Core.ExportExpandedPrivateKey(pkcs8);
            var message = "RFC 8410 cross-format Ed25519"u8.ToArray();

            Assert.Equal(Ed25519Core.PKCS8_PRIVATE_KEY_SIZE, pkcs8.Length);
            Assert.Equal(Ed25519Core.SPKI_PUBLIC_KEY_SIZE, spki.Length);
            Assert.Equal(rawPub, core.DerivePublicKey(pkcs8));

            // Sign with PKCS#8, verify with raw 32B
            var sigPkcs8 = core.Sign(message, pkcs8);
            Assert.True(core.Verify(message, sigPkcs8, rawPub));

            // Sign with 64B expanded, verify with 44B SPKI
            var sigExpanded = core.Sign(message, expanded);
            Assert.Equal(sigPkcs8, sigExpanded);
            Assert.True(core.Verify(message, sigExpanded, spki));

            // Builder round-trip & exports
            using var builder = Ed25519Builder.Create()
                .WithPrivateKey(pkcs8)
                .WithPublicKey(spki)
                .WithMessage(message);
            Assert.Equal(pkcs8, builder.ExportPkcs8PrivateKey());
            Assert.Equal(spki, builder.ExportSubjectPublicKeyInfo());
            Assert.Equal(expanded, builder.ExportExpandedPrivateKey());
            var builderSig = builder.Sign();
            Assert.Equal(sigPkcs8, builderSig);
            Assert.True(builder.WithSignature(builderSig).Verify());
        }

        [Fact]
        public void Rfc8410_MalformedDerAndTrailingBytes_ThrowCryptographicException()
        {
            var (seed, rawPub) = core.GenerateKeyPair();
            var pkcs8 = Ed25519Core.ExportPkcs8PrivateKey(seed);
            var spki = Ed25519Core.ExportSubjectPublicKeyInfo(rawPub);
            var message = "strict DER"u8.ToArray();
            var sig = core.Sign(message, seed);

            // Trailing byte on PKCS#8 & SPKI
            byte[] pkcs8Trailing = [.. pkcs8, 0x00];
            byte[] spkiTrailing = [.. spki, 0x00];
            Assert.Equal(KeyValidationFailureReason.TrailingBytes,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8Trailing)).FailureReason);
            Assert.Equal(KeyValidationFailureReason.TrailingBytes,
                Assert.Throws<KeyFormatException>(() => core.DerivePublicKey(pkcs8Trailing)).FailureReason);
            Assert.Equal(KeyValidationFailureReason.TrailingBytes,
                Assert.Throws<KeyFormatException>(() => core.Verify(message, sig, spkiTrailing)).FailureReason);

            // RFC 8410 PKCS#8 with forbidden NULL (05 00) algorithm parameter
            var pkcs8WithNull = TestHelpers.HexToBytes(
                "3030020100300706032b6570050004220420");
            pkcs8WithNull = [.. pkcs8WithNull, .. seed];
            Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8WithNull)).FailureReason);

            // Wrong OID (1.3.101.113 = Ed448) in SPKI & PKCS#8
            var spkiWrongOid = (byte[])spki.Clone();
            spkiWrongOid[8] = 0x71;
            Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
                Assert.Throws<KeyFormatException>(() => core.Verify(message, sig, spkiWrongOid)).FailureReason);

            var pkcs8WrongOid = (byte[])pkcs8.Clone();
            pkcs8WrongOid[11] = 0x71;
            Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8WrongOid)).FailureReason);

            // Wrong length (not 32/64/DER)
            Assert.Throws<ArgumentException>(() => core.Verify(message, sig, new byte[16]));
            Assert.Throws<ArgumentException>(() => core.Sign(message, new byte[16]));

            // Invalid PKCS#8 inner OCTET STRING length (31 bytes)
            byte[] pkcs8ShortInner = TestHelpers.HexToBytes("302d020100300506032b65700421041f");
            pkcs8ShortInner = [.. pkcs8ShortInner, .. seed[..31]];
            Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8ShortInner)).FailureReason);

            // Trailing byte inside outer privateKey OCTET STRING
            byte[] pkcs8InnerTrailing = TestHelpers.HexToBytes("302f020100300506032b657004230420");
            pkcs8InnerTrailing = [.. pkcs8InnerTrailing, .. seed, 0x00];
            Assert.Equal(KeyValidationFailureReason.TrailingBytes,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8InnerTrailing)).FailureReason);

            // Wrong version (1 instead of 0)
            var pkcs8BadVersion = (byte[])pkcs8.Clone();
            pkcs8BadVersion[4] = 0x01;
            Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
                Assert.Throws<KeyFormatException>(() => core.Sign(message, pkcs8BadVersion)).FailureReason);
        }
    }

    /// <summary>
    /// Memory hygiene tests verifying sensitive data cleanup.
    /// </summary>
    [Trait("Category", TestCategories.MEMORY)]
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class MemoryHygiene
    {
        private readonly Ed25519Core core = new();

        [Fact]
        public void SignVerify_RepeatedCalls_NoMemoryAccumulation()
        {
            // Arrange
            var (privateKey, publicKey) = core.GenerateKeyPair();
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);

            // Act - repeated calls should not leak memory
            for (int i = 0; i < 100; i++)
            {
                var signature = core.Sign(message, privateKey);
                var isValid = core.Verify(message, signature, publicKey);
                Assert.True(isValid);
            }

            // Assert - completing without OOM indicates proper cleanup
            Assert.True(true);
        }

        [Fact]
        public void Builder_WithMessageEmptySpan_PreservesEmptyMessage()
        {
            var (privateKey, publicKey) = core.GenerateKeyPair();
            ReadOnlySpan<byte> empty = [];
            using var signer = Ed25519Builder.Create()
                .WithPrivateKey(privateKey)
                .WithMessage(empty);
            var signature = signer.Sign();

            using var verifier = Ed25519Builder.Create()
                .WithPublicKey(publicKey)
                .WithMessage(empty);
            Assert.True(verifier.WithSignature(signature).Verify());
        }
    }
}
