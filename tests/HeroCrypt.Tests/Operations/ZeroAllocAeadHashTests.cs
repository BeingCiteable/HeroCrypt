using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Primitives.ChaCha20;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Poly1305;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Correctness, negative-case, policy, and hard zero-allocation regression tests for
/// <see cref="CryptoAead"/>, zero-alloc AEAD cores, <see cref="Poly1305Accumulator"/>,
/// <see cref="ChaCha20Core"/>, and <see cref="Blake2bCore"/> / <see cref="Blake2bBuilder"/>.
/// </summary>
public class ZeroAllocAeadHashTests
{
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    [Trait("Category", TestCategories.FAST)]
    public class KnownAnswerTests
    {
        [Fact]
        public void ChaCha20Poly1305_Rfc8439Section282_MatchesExactVector()
        {
            // RFC 8439 Section 2.8.2 AEAD test vector
            var key = Convert.FromHexString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
            var nonce = Convert.FromHexString("070000004041424344454647");
            var aad = Convert.FromHexString("50515253c0c1c2c3c4c5c6c7");
            var plaintext = Encoding.ASCII.GetBytes(
                "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");

            var expectedCiphertext = Convert.FromHexString(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
                "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
                "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
                "3ff4def08e4b7a9de576d26586cec64b6116");
            var expectedTag = Convert.FromHexString("1ae10b594f09e26a7e902ecbd0600691");

            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[CryptoAead.TagSize];
            var decrypted = new byte[plaintext.Length];

            Assert.True(CryptoAead.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(expectedCiphertext, ciphertext);
            CryptoAssertions.AssertBytesEqual(expectedTag, tag);

            Assert.True(CryptoAead.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

            // Cross-check against ChaCha20Poly1305Core allocating API
            var coreResult = new ChaCha20Poly1305Core().Encrypt(plaintext, key, nonce, aad);
            CryptoAssertions.AssertBytesEqual(expectedCiphertext, coreResult.Ciphertext.AsSpan(0, plaintext.Length).ToArray());
            CryptoAssertions.AssertBytesEqual(expectedTag, coreResult.Ciphertext.AsSpan(plaintext.Length, CryptoAead.TagSize).ToArray());
        }

        [Fact]
        public void XChaCha20Poly1305_DraftIrtfSectionA31_MatchesExactVector()
        {
            // draft-irtf-cfrg-xchacha Section A.3.1 test vector
            var key = Convert.FromHexString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
            var nonce = Convert.FromHexString("404142434445464748494a4b4c4d4e4f5051525354555657");
            var aad = Convert.FromHexString("50515253c0c1c2c3c4c5c6c7");
            var plaintext = Encoding.ASCII.GetBytes(
                "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");

            var expectedCiphertext = Convert.FromHexString(
                "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
                "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
                "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
                "21f9664c97637da9768812f615c68b13b52e");
            var expectedTag = Convert.FromHexString("c0875924c1c7987947deafd8780acf49");

            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[CryptoAead.TagSize];
            var decrypted = new byte[plaintext.Length];

            Assert.True(CryptoAead.TryEncryptXChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(expectedCiphertext, ciphertext);
            CryptoAssertions.AssertBytesEqual(expectedTag, tag);

            Assert.True(CryptoAead.TryDecryptXChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

            // Cross-check against XChaCha20Poly1305Core allocating API
            var coreResult = new XChaCha20Poly1305Core().Encrypt(plaintext, key, nonce, aad);
            CryptoAssertions.AssertBytesEqual(expectedCiphertext, coreResult.Ciphertext.AsSpan(0, plaintext.Length).ToArray());
            CryptoAssertions.AssertBytesEqual(expectedTag, coreResult.Ciphertext.AsSpan(plaintext.Length, CryptoAead.TagSize).ToArray());
        }

        [Fact]
        public void AesGcm_NistSp80038D_Aes128AndAes256_MatchesExactVectors()
        {
            // NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD)
            var key128 = Convert.FromHexString("feffe9928665731c6d6a8f9467308308");
            var nonce128 = Convert.FromHexString("cafebabefacedbaddecaf888");
            var aad128 = Convert.FromHexString("feedfacedeadbeeffeedfacedeadbeefabaddad2");
            var plaintext128 = Convert.FromHexString(
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
            var expectedCt128 = Convert.FromHexString(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" +
                "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091");
            var expectedTag128 = Convert.FromHexString("5bc94fbc3221a5db94fae95ae7121a47");

            var ct128 = new byte[plaintext128.Length];
            var tag128 = new byte[CryptoAead.TagSize];
            var pt128 = new byte[plaintext128.Length];

            Assert.True(CryptoAead.TryEncryptAesGcm(ct128, tag128, plaintext128, key128, nonce128, aad128));
            CryptoAssertions.AssertBytesEqual(expectedCt128, ct128);
            CryptoAssertions.AssertBytesEqual(expectedTag128, tag128);
            Assert.True(CryptoAead.TryDecryptAesGcm(pt128, ct128, tag128, key128, nonce128, aad128));
            CryptoAssertions.AssertBytesEqual(plaintext128, pt128);

            // NIST SP 800-38D Test Case 16 (AES-256-GCM with AAD)
            var key256 = Convert.FromHexString("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
            var nonce256 = Convert.FromHexString("cafebabefacedbaddecaf888");
            var aad256 = Convert.FromHexString("feedfacedeadbeeffeedfacedeadbeefabaddad2");
            var expectedCt256 = Convert.FromHexString(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
            var expectedTag256 = Convert.FromHexString("76fc6ece0f4e1768cddf8853bb2d551b");

            var ct256 = new byte[plaintext128.Length];
            var tag256 = new byte[CryptoAead.TagSize];
            var pt256 = new byte[plaintext128.Length];

            Assert.True(CryptoAead.TryEncryptAesGcm(ct256, tag256, plaintext128, key256, nonce256, aad256));
            CryptoAssertions.AssertBytesEqual(expectedCt256, ct256);
            CryptoAssertions.AssertBytesEqual(expectedTag256, tag256);
            Assert.True(CryptoAead.TryDecryptAesGcm(pt256, ct256, tag256, key256, nonce256, aad256));
            CryptoAssertions.AssertBytesEqual(plaintext128, pt256);

            // Cross-check against AesGcmCore allocating API
            var coreResult = new AesGcmCore().Encrypt(plaintext128, key256, nonce256, aad256);
            CryptoAssertions.AssertBytesEqual(expectedCt256, coreResult.Ciphertext.AsSpan(0, plaintext128.Length).ToArray());
            CryptoAssertions.AssertBytesEqual(expectedTag256, coreResult.Ciphertext.AsSpan(plaintext128.Length, CryptoAead.TagSize).ToArray());
        }

        [Fact]
        public void Blake2b_Rfc7693AndKeyedVectors_MatchesAcrossFacadeBuilderAndCore()
        {
            // RFC 7693 Appendix A: BLAKE2b-512("abc")
            var abc = Encoding.ASCII.GetBytes("abc");
            const string expectedAbcHex =
                "BA80A53F981C4D0D6A2797B69F12F6E94C212F14685AC4B74B12BB6FDBFFA2D1" +
                "7D87C5392AAB792DC252D5DE4533CC9518D38AA8DBF1925AB92386EDD4009923";

            var dest64 = new byte[64];
            Assert.True(CryptoAead.TryComputeBlake2b(abc, dest64, out int written));
            Assert.Equal(64, written);
            Assert.Equal(expectedAbcHex, Convert.ToHexString(dest64));

            // Empty input
            const string expectedEmptyHex =
                "786A02F742015903C6C6FD852552D272912F4740E15847618A86E217F71F5419" +
                "D25E1031AFEE585313896444934EB04B903A685B1448B755D56F701AFE9BE2CE";
            Assert.True(CryptoAead.TryComputeBlake2b([], dest64, out written));
            Assert.Equal(64, written);
            Assert.Equal(expectedEmptyHex, Convert.ToHexString(dest64));

            // Keyed + salted + personalized 129-byte slice (cross-checked against Python hashlib.blake2b)
            var backing = new byte[129 + 19];
            for (int i = 0; i < backing.Length; i++)
            {
                backing[i] = (byte)(i % 251);
            }
            var slice = backing.AsSpan(7, 129);
            var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
            var salt = "0123456789ABCDEF"u8;
            var person = "HeroCrypt-Tests!"u8;
            const string expectedKeyedHex = "C6102B809A9527A908F69F4B8DC60E8A59AD72395E251F5F9E74F62FA2F63027";

            var dest32 = new byte[32];
            Assert.True(CryptoAead.TryComputeBlake2b(slice, dest32, out written, outputLength: 32, key: key, salt: salt, personalization: person));
            Assert.Equal(32, written);
            Assert.Equal(expectedKeyedHex, Convert.ToHexString(dest32));

            // Blake2bBuilder.TryComputeHash parity
            var builderDest = new byte[32];
            using var builder = Blake2bBuilder.Create()
                .WithOutputLength(32)
                .WithKey(key)
                .WithSalt(salt)
                .WithPersonalization(person);
            Assert.True(builder.TryComputeHash(slice, builderDest, out int builderWritten));
            Assert.Equal(32, builderWritten);
            Assert.Equal(expectedKeyedHex, Convert.ToHexString(builderDest));

            // Blake2bCore.ComputeHash(data, destination) parity (including non-multiple-of-8 length 19)
            var core = new Blake2bCore();
            var expected19 = core.ComputeHash(slice, 19, key, salt, person);
            var actual19 = new byte[19];
            core.ComputeHash(slice, actual19, key, salt, person);
            CryptoAssertions.AssertBytesEqual(expected19, actual19);
        }

        [Fact]
        public void Poly1305Accumulator_Rfc8439Section252_ChunkedUpdatesMatchExactVector()
        {
            // RFC 8439 Section 2.5.2 Poly1305 test vector
            var key = Convert.FromHexString("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
            var message = Encoding.ASCII.GetBytes("Cryptographic Forum Research Group");
            var expectedTag = Convert.FromHexString("a8061dc1305136c6c22b8baf0c0127a9");

            foreach (int chunkSize in new[] { 1, 3, 7, 16, 17, message.Length })
            {
                var tag = new byte[Poly1305Core.TAG_SIZE];
                var acc = new Poly1305Accumulator(key);
                try
                {
                    for (int offset = 0; offset < message.Length; offset += chunkSize)
                    {
                        int len = Math.Min(chunkSize, message.Length - offset);
                        acc.Update(message.AsSpan(offset, len));
                    }

                    acc.Finish(tag);
                }
                finally
                {
                    acc.Clear();
                }

                CryptoAssertions.AssertBytesEqual(expectedTag, tag);
            }
        }
    }

    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.EDGE_CASE)]
    [Trait("Category", TestCategories.FAST)]
    public class NegativeAndEdgeCaseTests
    {
        [Theory]
        [InlineData("ChaCha20Poly1305")]
        [InlineData("XChaCha20Poly1305")]
        [InlineData("AesGcm")]
        public void TryDecrypt_TamperedCiphertextTagOrAad_ReturnsFalseAndClearsPlaintext(string algorithm)
        {
            var key = TestHelpers.RandomBytes(32);
            var nonce = TestHelpers.RandomBytes(algorithm == "XChaCha20Poly1305" ? 24 : 12);
            var aad = Encoding.UTF8.GetBytes("header-aad-v1");
            var plaintext = Encoding.UTF8.GetBytes("Sensitive payload that must not leak on failure!");
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[CryptoAead.TagSize];

            Assert.True(EncryptByName(algorithm, ciphertext, tag, plaintext, key, nonce, aad));

            // 1. Tampered tag
            var badTag = (byte[])tag.Clone();
            badTag[0] ^= 0x01;
            var outBuf = Enumerable.Repeat((byte)0xAA, plaintext.Length).ToArray();
            Assert.False(DecryptByName(algorithm, outBuf, ciphertext, badTag, key, nonce, aad));
            Assert.All(outBuf, b => Assert.Equal(0, b));

            // 2. Tampered ciphertext
            var badCt = (byte[])ciphertext.Clone();
            badCt[plaintext.Length / 2] ^= 0x80;
            Array.Fill(outBuf, (byte)0xBB);
            Assert.False(DecryptByName(algorithm, outBuf, badCt, tag, key, nonce, aad));
            Assert.All(outBuf, b => Assert.Equal(0, b));

            // 3. Tampered AAD
            var badAad = (byte[])aad.Clone();
            badAad[^1] ^= 0xFF;
            Array.Fill(outBuf, (byte)0xCC);
            Assert.False(DecryptByName(algorithm, outBuf, ciphertext, tag, key, nonce, badAad));
            Assert.All(outBuf, b => Assert.Equal(0, b));

            // 4. Wrong tag length
            Array.Fill(outBuf, (byte)0xDD);
            Assert.False(DecryptByName(algorithm, outBuf, ciphertext, tag.AsSpan(0, 15), key, nonce, aad));
            Assert.All(outBuf, b => Assert.Equal(0, b));
        }

        [Theory]
        [InlineData("ChaCha20Poly1305")]
        [InlineData("XChaCha20Poly1305")]
        [InlineData("AesGcm")]
        public void TryEncryptDecrypt_EmptyPlaintextAndOversizedBuffers_Succeeds(string algorithm)
        {
            var key = TestHelpers.RandomBytes(32);
            var nonce = TestHelpers.RandomBytes(algorithm == "XChaCha20Poly1305" ? 24 : 12);
            var aad = Encoding.UTF8.GetBytes("aad-only-message");
            var tag = new byte[CryptoAead.TagSize];

            // Empty plaintext with AAD
            Assert.True(EncryptByName(algorithm, [], tag, [], key, nonce, aad));
            Assert.True(DecryptByName(algorithm, [], [], tag, key, nonce, aad));

            // Empty plaintext without AAD
            Assert.True(EncryptByName(algorithm, [], tag, [], key, nonce, []));
            Assert.True(DecryptByName(algorithm, [], [], tag, key, nonce, []));

            // Oversized destination buffers preserve trailing sentinel bytes
            var plaintext = Encoding.UTF8.GetBytes("Hello oversized span!");
            var ctBuf = Enumerable.Repeat((byte)0xEE, plaintext.Length + 8).ToArray();
            var tagBuf = Enumerable.Repeat((byte)0xEE, CryptoAead.TagSize + 4).ToArray();
            var ptBuf = Enumerable.Repeat((byte)0xEE, plaintext.Length + 8).ToArray();

            Assert.True(EncryptByName(algorithm, ctBuf, tagBuf, plaintext, key, nonce, aad));
            Assert.All(ctBuf.AsSpan(plaintext.Length).ToArray(), b => Assert.Equal(0xEE, b));
            Assert.All(tagBuf.AsSpan(CryptoAead.TagSize).ToArray(), b => Assert.Equal(0xEE, b));

            Assert.True(DecryptByName(algorithm, ptBuf, ctBuf.AsSpan(0, plaintext.Length), tagBuf.AsSpan(0, CryptoAead.TagSize), key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(plaintext, ptBuf.AsSpan(0, plaintext.Length).ToArray());
            Assert.All(ptBuf.AsSpan(plaintext.Length).ToArray(), b => Assert.Equal(0xEE, b));
        }

        [Theory]
        [InlineData("ChaCha20Poly1305")]
        [InlineData("XChaCha20Poly1305")]
        [InlineData("AesGcm")]
        public void TryEncryptDecrypt_ShortDestinations_ReturnsFalse(string algorithm)
        {
            var key = TestHelpers.RandomBytes(32);
            var nonce = TestHelpers.RandomBytes(algorithm == "XChaCha20Poly1305" ? 24 : 12);
            var plaintext = TestHelpers.RandomBytes(32);
            var ciphertext = new byte[32];
            var tag = new byte[CryptoAead.TagSize];

            // Short ciphertext buffer
            Assert.False(EncryptByName(algorithm, new byte[31], tag, plaintext, key, nonce, default));
            // Short tag buffer
            Assert.False(EncryptByName(algorithm, ciphertext, new byte[15], plaintext, key, nonce, default));
            // Valid encrypt then short plaintext buffer on decrypt
            Assert.True(EncryptByName(algorithm, ciphertext, tag, plaintext, key, nonce, default));
            Assert.False(DecryptByName(algorithm, new byte[31], ciphertext, tag, key, nonce, default));
        }

        [Theory]
        [InlineData("ChaCha20Poly1305")]
        [InlineData("XChaCha20Poly1305")]
        [InlineData("AesGcm")]
        public void TryEncryptDecrypt_InPlace_RoundTrips(string algorithm)
        {
            var key = TestHelpers.RandomBytes(32);
            var nonce = TestHelpers.RandomBytes(algorithm == "XChaCha20Poly1305" ? 24 : 12);
            var aad = TestHelpers.RandomBytes(23);
            var original = TestHelpers.RandomBytes(257);
            var buffer = (byte[])original.Clone();
            var tag = new byte[CryptoAead.TagSize];

            Assert.True(EncryptByName(algorithm, buffer, tag, buffer, key, nonce, aad));
            Assert.False(buffer.AsSpan().SequenceEqual(original));

            Assert.True(DecryptByName(algorithm, buffer, buffer, tag, key, nonce, aad));
            CryptoAssertions.AssertBytesEqual(original, buffer);
        }

        [Fact]
        public void TryComputeBlake2b_ShortDestination_ReturnsFalseWithZeroBytesWritten()
        {
            var data = Encoding.UTF8.GetBytes("short-dest-test");
            var smallDest = new byte[31];

            Assert.False(CryptoAead.TryComputeBlake2b(data, smallDest, out int written, outputLength: 32));
            Assert.Equal(0, written);

            using var builder = Blake2bBuilder.Create().WithOutputLength(32);
            Assert.False(builder.TryComputeHash(data, smallDest, out written));
            Assert.Equal(0, written);
        }

        [Fact]
        public void CryptoAead_InvalidKeyAndNonceLengths_ThrowArgumentException()
        {
            var buf = new byte[16];
            var tag = new byte[16];

            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryEncryptChaCha20Poly1305(buf, tag, buf, new byte[16], new byte[12]));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryEncryptChaCha20Poly1305(buf, tag, buf, new byte[32], new byte[11]));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryEncryptXChaCha20Poly1305(buf, tag, buf, new byte[32], new byte[12]));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryEncryptAesGcm(buf, tag, buf, new byte[20], new byte[12]));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryEncryptAesGcm(buf, tag, buf, new byte[32], new byte[16]));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryComputeBlake2b(buf, new byte[64], out _, outputLength: 0));
            Assert.Throws<ArgumentException>(() =>
                CryptoAead.TryComputeBlake2b(buf, new byte[64], out _, outputLength: 65));
        }

        [Fact]
        public void CryptoAead_EnforcesSecurityPolicy()
        {
            var key32 = TestHelpers.RandomBytes(32);
            var key16 = TestHelpers.RandomBytes(16);
            var nonce12 = TestHelpers.RandomBytes(12);
            var nonce24 = TestHelpers.RandomBytes(24);
            var pt = TestHelpers.RandomBytes(32);
            var ct = new byte[32];
            var tag = new byte[16];
            var hash = new byte[32];

            using (SecurityPolicy.ComplianceScope())
            {
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryEncryptChaCha20Poly1305(ct, tag, pt, key32, nonce12));
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryDecryptChaCha20Poly1305(ct, pt, tag, key32, nonce12));
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryEncryptXChaCha20Poly1305(ct, tag, pt, key32, nonce24));
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryDecryptXChaCha20Poly1305(ct, pt, tag, key32, nonce24));
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryComputeBlake2b(pt, hash, out _, outputLength: 32));

                // AES-GCM is FIPS-approved and succeeds under Compliance
                Assert.True(CryptoAead.TryEncryptAesGcm(ct, tag, pt, key32, nonce12));
                Assert.True(CryptoAead.TryDecryptAesGcm(pt, ct, tag, key32, nonce12));
            }

            using (SecurityPolicy.Override(SecurityLevel.Strict))
            {
                // Strict requires >= 256-bit symmetric keys
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryEncryptAesGcm(ct, tag, pt, key16, nonce12));
                Assert.Throws<SecurityPolicyException>(() =>
                    CryptoAead.TryDecryptAesGcm(ct, pt, tag, key16, nonce12));

                // AES-256-GCM succeeds under Strict
                Assert.True(CryptoAead.TryEncryptAesGcm(ct, tag, pt, key32, nonce12));
            }
        }

        private static bool EncryptByName(
            string algorithm,
            Span<byte> ciphertext,
            Span<byte> tag,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> aad)
        {
            return algorithm switch
            {
                "ChaCha20Poly1305" => CryptoAead.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad),
                "XChaCha20Poly1305" => CryptoAead.TryEncryptXChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad),
                "AesGcm" => CryptoAead.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce, aad),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };
        }

        private static bool DecryptByName(
            string algorithm,
            Span<byte> plaintext,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> aad)
        {
            return algorithm switch
            {
                "ChaCha20Poly1305" => CryptoAead.TryDecryptChaCha20Poly1305(plaintext, ciphertext, tag, key, nonce, aad),
                "XChaCha20Poly1305" => CryptoAead.TryDecryptXChaCha20Poly1305(plaintext, ciphertext, tag, key, nonce, aad),
                "AesGcm" => CryptoAead.TryDecryptAesGcm(plaintext, ciphertext, tag, key, nonce, aad),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };
        }
    }

    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.MEMORY)]
    [Trait("Category", TestCategories.FAST)]
    public class AllocationRegressionTests
    {
        private const int WarmupIterations = 64;
        private const int MeasuredIterations = 64;
        private const int SampleCount = 25;

        [Theory]
        [InlineData(64, false)]
        [InlineData(64, true)]
        [InlineData(16384, false)]
        [InlineData(16384, true)]
        public void TryComputeBlake2b_ZeroBytesAllocated(int dataLength, bool keyed)
        {
            var data = TestHelpers.RandomBytes(dataLength);
            byte[] key = keyed ? TestHelpers.RandomBytes(32) : [];
            var destination = new byte[64];

            // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold (>= 30 calls)
            for (int i = 0; i < WarmupIterations; i++)
            {
                Assert.True(CryptoAead.TryComputeBlake2b(data, destination, out _, 64, key));
            }

            Span<long> samples = stackalloc long[SampleCount];
            var allOk = true;
            var totalWritten = 0;
            for (int i = 0; i < SampleCount; i++)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                allOk &= CryptoAead.TryComputeBlake2b(data, destination, out int written, 64, key);
                samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
                totalWritten += written;
            }

            Assert.True(allOk);
            Assert.Equal(SampleCount * 64, totalWritten);
            AssertZeroAllocSamples(samples);
        }

        private static void AssertZeroAllocSamples(Span<long> samples)
        {
            samples.Sort();
            var zeroCount = 0;
            for (var i = 0; i < samples.Length; i++)
            {
                if (samples[i] == 0L)
                {
                    zeroCount++;
                }
            }

            Assert.Equal(0L, samples[0]);
            Assert.Equal(0L, samples[samples.Length / 2]);
            Assert.True(
                zeroCount >= samples.Length - 2,
                $"Expected steady-state 0 B/op across samples, but only {zeroCount}/{samples.Length} samples allocated 0 bytes (median={samples[samples.Length / 2]}, max={samples[^1]}).");
        }

        [Theory]
        [InlineData(64, false)]
        [InlineData(16384, true)]
        public void Blake2bBuilder_TryComputeHash_ZeroBytesAllocated(int dataLength, bool keyed)
        {
            var data = TestHelpers.RandomBytes(dataLength);
            var destination = new byte[32];
            using var builder = Blake2bBuilder.Create().WithOutputLength(32);
            if (keyed)
            {
                builder.WithKey(TestHelpers.RandomBytes(32));
            }

            for (int i = 0; i < WarmupIterations; i++)
            {
                Assert.True(builder.TryComputeHash(data, destination, out _));
            }

            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!builder.TryComputeHash(data, destination, out int written) || written != 32)
                {
                    throw new InvalidOperationException("Blake2bBuilder.TryComputeHash unexpectedly failed.");
                }
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0L, allocated);
        }

        [Fact]
        public void ChaCha20Core_Transform_16KiB_ZeroBytesAllocated()
        {
            var core = new ChaCha20Core();
            var key = TestHelpers.RandomBytes(ChaCha20Core.KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(ChaCha20Core.NONCE_SIZE);
            var input = TestHelpers.RandomBytes(16384);
            var output = new byte[16384];

            for (int i = 0; i < WarmupIterations; i++)
            {
                core.Transform(output, input, key, nonce, counter: 1);
            }

            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                core.Transform(output, input, key, nonce, counter: 1);
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0L, allocated);
        }

        [Fact]
        public void TryEncryptDecryptChaCha20Poly1305_1KiBWith64BAad_ZeroBytesAllocated()
        {
            var key = TestHelpers.RandomBytes(CryptoAead.ChaChaKeySize);
            var nonce = TestHelpers.RandomBytes(CryptoAead.NonceSize);
            var aad = TestHelpers.RandomBytes(64);
            var plaintext = TestHelpers.RandomBytes(1024);
            var ciphertext = new byte[1024];
            var decrypted = new byte[1024];
            var tag = new byte[CryptoAead.TagSize];

            for (int i = 0; i < WarmupIterations; i++)
            {
                Assert.True(CryptoAead.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad));
                Assert.True(CryptoAead.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad));
            }

            long beforeEncrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryEncryptChaCha20Poly1305 unexpectedly failed.");
                }
            }
            long encryptAllocated = GC.GetAllocatedBytesForCurrentThread() - beforeEncrypt;

            long beforeDecrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryDecryptChaCha20Poly1305 unexpectedly failed.");
                }
            }
            long decryptAllocated = GC.GetAllocatedBytesForCurrentThread() - beforeDecrypt;

            Assert.Equal(0L, encryptAllocated);
            Assert.Equal(0L, decryptAllocated);
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void TryEncryptDecryptXChaCha20Poly1305_1KiBWith64BAad_ZeroBytesAllocated()
        {
            var key = TestHelpers.RandomBytes(CryptoAead.ChaChaKeySize);
            var nonce = TestHelpers.RandomBytes(CryptoAead.XChaChaNonceSize);
            var aad = TestHelpers.RandomBytes(64);
            var plaintext = TestHelpers.RandomBytes(1024);
            var ciphertext = new byte[1024];
            var decrypted = new byte[1024];
            var tag = new byte[CryptoAead.TagSize];

            for (int i = 0; i < WarmupIterations; i++)
            {
                Assert.True(CryptoAead.TryEncryptXChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad));
                Assert.True(CryptoAead.TryDecryptXChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad));
            }

            long beforeEncrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryEncryptXChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryEncryptXChaCha20Poly1305 unexpectedly failed.");
                }
            }
            long encryptAllocated = GC.GetAllocatedBytesForCurrentThread() - beforeEncrypt;

            long beforeDecrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryDecryptXChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryDecryptXChaCha20Poly1305 unexpectedly failed.");
                }
            }
            long decryptAllocated = GC.GetAllocatedBytesForCurrentThread() - beforeDecrypt;

            Assert.Equal(0L, encryptAllocated);
            Assert.Equal(0L, decryptAllocated);
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void TryEncryptDecryptAesGcm_1KiBWith64BAad_MinimalBclHandleAllocationOnly()
        {
            const long maxBytesPerOp = 128;

            var key = TestHelpers.RandomBytes(32);
            var nonce = TestHelpers.RandomBytes(CryptoAead.NonceSize);
            var aad = TestHelpers.RandomBytes(64);
            var plaintext = TestHelpers.RandomBytes(1024);
            var ciphertext = new byte[1024];
            var decrypted = new byte[1024];
            var tag = new byte[CryptoAead.TagSize];

            for (int i = 0; i < WarmupIterations; i++)
            {
                Assert.True(CryptoAead.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce, aad));
                Assert.True(CryptoAead.TryDecryptAesGcm(decrypted, ciphertext, tag, key, nonce, aad));
            }

            long beforeEncrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryEncryptAesGcm unexpectedly failed.");
                }
            }
            long encryptBytesPerOp = (GC.GetAllocatedBytesForCurrentThread() - beforeEncrypt) / MeasuredIterations;

            long beforeDecrypt = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < MeasuredIterations; i++)
            {
                if (!CryptoAead.TryDecryptAesGcm(decrypted, ciphertext, tag, key, nonce, aad))
                {
                    throw new InvalidOperationException("TryDecryptAesGcm unexpectedly failed.");
                }
            }
            long decryptBytesPerOp = (GC.GetAllocatedBytesForCurrentThread() - beforeDecrypt) / MeasuredIterations;

            Assert.True(encryptBytesPerOp <= maxBytesPerOp,
                $"Expected <= {maxBytesPerOp} B/op for AES-GCM encrypt; observed {encryptBytesPerOp} B/op.");
            Assert.True(decryptBytesPerOp <= maxBytesPerOp,
                $"Expected <= {maxBytesPerOp} B/op for AES-GCM decrypt; observed {decryptBytesPerOp} B/op.");
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }
    }
}
