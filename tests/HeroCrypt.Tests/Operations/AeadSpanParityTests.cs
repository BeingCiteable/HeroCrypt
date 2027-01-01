using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesCcm;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Parity, RFC KAT, zeroization-on-failure, buffer-sizing, policy, and steady-state allocation tests
/// for Span-based <c>TryEncrypt</c>/<c>TryDecrypt</c> APIs on AES-OCB, AES-CCM, and AES-SIV across
/// <see cref="AesOcbCore"/>, <see cref="AesCcmCore"/>, <see cref="AesSivCore"/>, <see cref="CryptoAead"/>, and <see cref="Crypto"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class AeadSpanParityTests(ITestOutputHelper output)
{
    private const int WarmupIterations = 64;
    private const int SampleCount = 25;

    [Theory]
    // RFC 7253 Appendix A (AES-128-OCB, 128-bit tag)
    [InlineData("00", "", "", "785407BFFFC8AD9EDCC5520AC9111EE6")]
    [InlineData("01", "0001020304050607", "0001020304050607", "6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009")]
    [InlineData("02", "0001020304050607", "", "81017F8203F081277152FADE694A0A00")]
    [InlineData("03", "", "0001020304050607", "45DD69F8F5AAE72414054CD1F35D82760B2CD00D2F99BFA9")]
    [InlineData("04", "000102030405060708090A0B0C0D0E0F", "000102030405060708090A0B0C0D0E0F", "571D535B60B277188BE5147170A9A22C3AD7A4FF3835B8C5701C1CCEC8FC3358")]
    [InlineData("05", "000102030405060708090A0B0C0D0E0F", "", "8CF761B6902EF764462AD86498CA6B97")]
    [InlineData("06", "", "000102030405060708090A0B0C0D0E0F", "5CE88EC2E0692706A915C00AEB8B2396F40E1C743F52436BDF06D8FA1ECA343D")]
    [InlineData("07", "000102030405060708090A0B0C0D0E0F1011121314151617", "000102030405060708090A0B0C0D0E0F1011121314151617", "1CA2207308C87C010756104D8840CE1952F09673A448A122C92C62241051F57356D7F3C90BB0E07F")]
    [InlineData("0D", "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627", "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627", "D5CA91748410C1751FF8A2F618255B68A0A12E093FF454606E59F9C1D0DDC54B65E8628E568BAD7AED07BA06A4A69483A7035490C5769E60")]
    [InlineData("0E", "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627", "", "C5CD9D1850C141E358649994EE701B68")]
    [InlineData("0F", "", "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627", "4412923493C57D5DE0D700F753CCE0D1D2D95060122E9F15A5DDBFC5787E50B5CC55EE507BCB084E479AD363AC366B95A98CA5F3000B1479")]
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    public void AesOcb_Rfc7253Vectors_MatchAcrossCoreCryptoAeadAndCrypto(
        string nonceSuffix, string aadHex, string plaintextHex, string expectedCombinedHex)
    {
        var key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        var nonce = Convert.FromHexString("BBAA998877665544332211" + nonceSuffix);
        var aad = Convert.FromHexString(aadHex);
        var plaintext = Convert.FromHexString(plaintextHex);
        var expected = Convert.FromHexString(expectedCombinedHex);
        var expectedCt = expected[..plaintext.Length];
        var expectedTag = expected[plaintext.Length..];

        var core = new AesOcbCore();
        var legacy = core.Encrypt(plaintext, key, nonce, aad);
        CryptoAssertions.AssertBytesEqual(expected, legacy.Ciphertext);

        var ctCore = new byte[plaintext.Length];
        var tagCore = new byte[CryptoAead.TagSize];
        Assert.True(core.TryEncrypt(ctCore, tagCore, plaintext, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctCore);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagCore);

        var ctAead = new byte[plaintext.Length];
        var tagAead = new byte[CryptoAead.TagSize];
        Assert.True(CryptoAead.TryEncryptAesOcb(ctAead, tagAead, plaintext, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctAead);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagAead);

        var ctFacade = new byte[plaintext.Length];
        var tagFacade = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesOcb(ctFacade, tagFacade, plaintext, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctFacade);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagFacade);

        var decCore = new byte[plaintext.Length];
        var decAead = new byte[plaintext.Length];
        var decFacade = new byte[plaintext.Length];
        Assert.True(core.TryDecrypt(decCore, expectedCt, expectedTag, key, nonce, aad));
        Assert.True(CryptoAead.TryDecryptAesOcb(decAead, expectedCt, expectedTag, key, nonce, aad));
        Assert.True(Crypto.TryDecryptAesOcb(decFacade, expectedCt, expectedTag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decCore);
        CryptoAssertions.AssertBytesEqual(plaintext, decAead);
        CryptoAssertions.AssertBytesEqual(plaintext, decFacade);
    }

    [Theory]
    // RFC 3610 Test Vector 1 + independent PyCA AES-128/192/256 vectors across tag sizes and nonce lengths
    [InlineData("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF", "00000003020100A0A1A2A3A4A5", "0001020304050607", "08090A0B0C0D0E0F101112131415161718191A1B1C1D1E", 8, "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0")]
    [InlineData("000102030405060708090A0B0C0D0E0F", "00010203040506", "010203", "42", 8, "150D713F03056422E8")]
    [InlineData("000102030405060708090A0B0C0D0E0F1011121314151617", "01020304050607", "05121F2C394653606D7A8794A1AEBB", "", 12, "798CEA25155C2414C23383F9")]
    [InlineData("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "0102030405060708090A0B0C0D", "05121F2C394653606D7A8794A1AEBB", "031425364758697A8B9CADBECFE0F10213", 16, "D7F6BAA933C68B9F47AABDCF0383B615AA4E20ACA144D7D36583734EEC5EE5B3F4")]
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    public void AesCcm_Rfc3610AndIndependentVectors_MatchAcrossCoreCryptoAeadAndCrypto(
        string keyHex, string nonceHex, string aadHex, string plaintextHex, int tagSize, string expectedCombinedHex)
    {
        var key = Convert.FromHexString(keyHex);
        var nonce = Convert.FromHexString(nonceHex);
        var aad = Convert.FromHexString(aadHex);
        var plaintext = Convert.FromHexString(plaintextHex);
        var expected = Convert.FromHexString(expectedCombinedHex);
        var expectedCt = expected[..plaintext.Length];
        var expectedTag = expected[plaintext.Length..];

        var core = new AesCcmCore();
        var legacy = core.Encrypt(plaintext, key, nonce, aad, tagSize);
        CryptoAssertions.AssertBytesEqual(expected, legacy.Ciphertext);

        var ctCore = new byte[plaintext.Length];
        var tagCore = new byte[tagSize];
        Assert.True(core.TryEncrypt(ctCore, tagCore, plaintext, key, nonce, aad, tagSize));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctCore);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagCore);

        var ctAead = new byte[plaintext.Length];
        var tagAead = new byte[tagSize];
        Assert.True(CryptoAead.TryEncryptAesCcm(ctAead, tagAead, plaintext, key, nonce, aad, tagSize));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctAead);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagAead);

        var ctFacade = new byte[plaintext.Length];
        var tagFacade = new byte[tagSize];
        Assert.True(Crypto.TryEncryptAesCcm(ctFacade, tagFacade, plaintext, key, nonce, aad, tagSize));
        CryptoAssertions.AssertBytesEqual(expectedCt, ctFacade);
        CryptoAssertions.AssertBytesEqual(expectedTag, tagFacade);

        var decCore = new byte[plaintext.Length];
        var decAead = new byte[plaintext.Length];
        var decFacade = new byte[plaintext.Length];
        Assert.True(core.TryDecrypt(decCore, expectedCt, expectedTag, key, nonce, aad));
        Assert.True(CryptoAead.TryDecryptAesCcm(decAead, expectedCt, expectedTag, key, nonce, aad));
        Assert.True(Crypto.TryDecryptAesCcm(decFacade, expectedCt, expectedTag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decCore);
        CryptoAssertions.AssertBytesEqual(plaintext, decAead);
        CryptoAssertions.AssertBytesEqual(plaintext, decFacade);
    }

    [Fact]
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    public void AesSiv_Rfc5297AppendixA1_MatchesAcrossCoreCryptoAeadAndCrypto()
    {
        // RFC 5297 Appendix A.1 Deterministic Authenticated Encryption Example (AES-SIV-128)
        var key = Convert.FromHexString("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        var aad = Convert.FromHexString("101112131415161718191a1b1c1d1e1f2021222324252627");
        var plaintext = Convert.FromHexString("112233445566778899aabbccddee");
        var expectedSiv = Convert.FromHexString("85632d07c6e8f37f950acd320a2ecc93");
        var expectedCt = Convert.FromHexString("40c02b9690c4dc04daef7f6afe5c");

        var core = new AesSivCore();
        var legacy = core.Encrypt(plaintext, key, default, aad, deterministicMode: true);
        CryptoAssertions.AssertBytesEqual(expectedSiv, legacy.Ciphertext[..16]);
        CryptoAssertions.AssertBytesEqual(expectedCt, legacy.Ciphertext[16..]);

        var ctCore = new byte[plaintext.Length];
        var sivCore = new byte[CryptoAead.TagSize];
        Assert.True(core.TryEncrypt(ctCore, sivCore, plaintext, key, default, aad));
        CryptoAssertions.AssertBytesEqual(expectedSiv, sivCore);
        CryptoAssertions.AssertBytesEqual(expectedCt, ctCore);

        var ctAead = new byte[plaintext.Length];
        var sivAead = new byte[CryptoAead.TagSize];
        Assert.True(CryptoAead.TryEncryptAesSiv(ctAead, sivAead, plaintext, key, associatedData: aad));
        CryptoAssertions.AssertBytesEqual(expectedSiv, sivAead);
        CryptoAssertions.AssertBytesEqual(expectedCt, ctAead);

        var ctFacade = new byte[plaintext.Length];
        var sivFacade = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesSiv(ctFacade, sivFacade, plaintext, key, associatedData: aad));
        CryptoAssertions.AssertBytesEqual(expectedSiv, sivFacade);
        CryptoAssertions.AssertBytesEqual(expectedCt, ctFacade);

        var decCore = new byte[plaintext.Length];
        var decAead = new byte[plaintext.Length];
        var decFacade = new byte[plaintext.Length];
        Assert.True(core.TryDecrypt(decCore, expectedCt, expectedSiv, key, default, aad));
        Assert.True(CryptoAead.TryDecryptAesSiv(decAead, expectedCt, expectedSiv, key, associatedData: aad));
        Assert.True(Crypto.TryDecryptAesSiv(decFacade, expectedCt, expectedSiv, key, associatedData: aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decCore);
        CryptoAssertions.AssertBytesEqual(plaintext, decAead);
        CryptoAssertions.AssertBytesEqual(plaintext, decFacade);
    }

    [Theory]
    [InlineData(16, 1, 0, 0)]
    [InlineData(16, 12, 15, 7)]
    [InlineData(24, 7, 16, 16)]
    [InlineData(24, 15, 33, 31)]
    [InlineData(32, 12, 65, 48)]
    public void AesOcb_SpanAndLegacyParity_AcrossKeyNonceAndBlockBoundaries(
        int keySize, int nonceSize, int plaintextLen, int aadLen)
    {
        var key = DeterministicBytes(keySize, 0x10);
        var nonce = DeterministicBytes(nonceSize, 0x20);
        var plaintext = DeterministicBytes(plaintextLen, 0x30);
        var aad = DeterministicBytes(aadLen, 0x40);

        var core = new AesOcbCore();
        var legacy = core.Encrypt(plaintext, key, nonce, aad);

        var ct = new byte[plaintextLen];
        var tag = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesOcb(ct, tag, plaintext, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[..plaintextLen], ct);
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[plaintextLen..], tag);

        var decrypted = new byte[plaintextLen];
        Assert.True(Crypto.TryDecryptAesOcb(decrypted, ct, tag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

        // In-place round-trip (including partial final block)
        var inPlace = (byte[])plaintext.Clone();
        var inPlaceTag = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesOcb(inPlace, inPlaceTag, inPlace, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(ct, inPlace);
        CryptoAssertions.AssertBytesEqual(tag, inPlaceTag);
        Assert.True(Crypto.TryDecryptAesOcb(inPlace, inPlace, inPlaceTag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, inPlace);
    }

    [Theory]
    [InlineData(16, 7, 4, 0, 0)]
    [InlineData(16, 13, 6, 15, 14)]
    [InlineData(24, 9, 10, 16, 15)]
    [InlineData(24, 11, 12, 33, 32)]
    [InlineData(32, 12, 14, 48, 0)]
    [InlineData(32, 13, 16, 65, 50)]
    public void AesCcm_SpanAndLegacyParity_AcrossKeyNonceTagAndBlockBoundaries(
        int keySize, int nonceSize, int tagSize, int plaintextLen, int aadLen)
    {
        var key = DeterministicBytes(keySize, 0x15);
        var nonce = DeterministicBytes(nonceSize, 0x25);
        var plaintext = DeterministicBytes(plaintextLen, 0x35);
        var aad = DeterministicBytes(aadLen, 0x45);

        var core = new AesCcmCore();
        var legacy = core.Encrypt(plaintext, key, nonce, aad, tagSize);

        var ct = new byte[plaintextLen];
        var tag = new byte[tagSize];
        Assert.True(Crypto.TryEncryptAesCcm(ct, tag, plaintext, key, nonce, aad, tagSize));
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[..plaintextLen], ct);
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[plaintextLen..], tag);

        var decrypted = new byte[plaintextLen];
        Assert.True(Crypto.TryDecryptAesCcm(decrypted, ct, tag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

        // In-place round-trip
        var inPlace = (byte[])plaintext.Clone();
        var inPlaceTag = new byte[tagSize];
        Assert.True(Crypto.TryEncryptAesCcm(inPlace, inPlaceTag, inPlace, key, nonce, aad, tagSize));
        CryptoAssertions.AssertBytesEqual(ct, inPlace);
        CryptoAssertions.AssertBytesEqual(tag, inPlaceTag);
        Assert.True(Crypto.TryDecryptAesCcm(inPlace, inPlace, inPlaceTag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, inPlace);
    }

    [Theory]
    [InlineData(32, 0, 0, 0)]
    [InlineData(32, 0, 15, 7)]
    [InlineData(32, 16, 16, 16)]
    [InlineData(48, 12, 17, 15)]
    [InlineData(48, 0, 31, 0)]
    [InlineData(48, 24, 32, 32)]
    [InlineData(64, 16, 33, 48)]
    [InlineData(64, 0, 48, 19)]
    [InlineData(64, 16, 100, 64)]
    public void AesSiv_SpanAndLegacyParity_AcrossKeyNonceAndS2VBlockBoundaries(
        int keySize, int nonceSize, int plaintextLen, int aadLen)
    {
        var key = DeterministicBytes(keySize, 0x1A);
        var nonce = DeterministicBytes(nonceSize, 0x2A);
        var plaintext = DeterministicBytes(plaintextLen, 0x3A);
        var aad = DeterministicBytes(aadLen, 0x4A);

        var core = new AesSivCore();
        var legacy = core.Encrypt(plaintext, key, nonce, aad, deterministicMode: nonceSize == 0);

        var ct = new byte[plaintextLen];
        var siv = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesSiv(ct, siv, plaintext, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[..16], siv);
        CryptoAssertions.AssertBytesEqual(legacy.Ciphertext[16..], ct);

        // Legacy Decrypt accepts SIV || ciphertext
        var combined = new byte[16 + plaintextLen];
        siv.CopyTo(combined, 0);
        ct.CopyTo(combined, 16);
        CryptoAssertions.AssertBytesEqual(plaintext, core.Decrypt(combined, key, nonce, aad));

        var decrypted = new byte[plaintextLen];
        Assert.True(Crypto.TryDecryptAesSiv(decrypted, ct, siv, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

        // In-place round-trip
        var inPlace = (byte[])plaintext.Clone();
        var inPlaceSiv = new byte[CryptoAead.TagSize];
        Assert.True(Crypto.TryEncryptAesSiv(inPlace, inPlaceSiv, inPlace, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(ct, inPlace);
        CryptoAssertions.AssertBytesEqual(siv, inPlaceSiv);
        Assert.True(Crypto.TryDecryptAesSiv(inPlace, inPlace, inPlaceSiv, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, inPlace);
    }

    [Theory]
    [InlineData("AES-OCB")]
    [InlineData("AES-CCM")]
    [InlineData("AES-SIV")]
    [Trait("Category", TestCategories.SECURITY)]
    public void TryDecrypt_ZeroesDestinationFrom0xA5To0x00_OnTamperedCiphertextTagNonceAadOrTagLen(string algorithm)
    {
        var key = DeterministicBytes(algorithm == "AES-SIV" ? 64 : 32, 0x51);
        var nonce = DeterministicBytes(algorithm switch
        {
            "AES-OCB" => CryptoAead.AesOcbDefaultNonceSize,
            "AES-CCM" => CryptoAead.AesCcmDefaultNonceSize,
            _ => CryptoAead.AesSivDefaultNonceSize
        }, 0x52);
        var aad = DeterministicBytes(29, 0x53);
        var plaintext = DeterministicBytes(73, 0x54);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[CryptoAead.TagSize];

        Assert.True(EncryptByAlgorithm(algorithm, ciphertext, tag, plaintext, key, nonce, aad));

        // 1. Tampered ciphertext
        var badCt = (byte[])ciphertext.Clone();
        badCt[plaintext.Length / 2] ^= 0x01;
        AssertZeroizedOnFailure(algorithm, badCt, tag, key, nonce, aad);

        // 2. Tampered tag / SIV
        var badTag = (byte[])tag.Clone();
        badTag[^1] ^= 0x80;
        AssertZeroizedOnFailure(algorithm, ciphertext, badTag, key, nonce, aad);

        // 3. Tampered nonce
        var badNonce = (byte[])nonce.Clone();
        badNonce[0] ^= 0x04;
        AssertZeroizedOnFailure(algorithm, ciphertext, tag, key, badNonce, aad);

        // 4. Tampered AAD
        var badAad = (byte[])aad.Clone();
        badAad[^1] ^= 0xFF;
        AssertZeroizedOnFailure(algorithm, ciphertext, tag, key, nonce, badAad);

        // 5. Invalid tag length (15 bytes is invalid for OCB, CCM, and SIV)
        AssertZeroizedOnFailure(algorithm, ciphertext, tag.AsSpan(0, 15), key, nonce, aad);

        // 6. Empty tag
        AssertZeroizedOnFailure(algorithm, ciphertext, [], key, nonce, aad);
    }

    [Theory]
    [InlineData("AES-OCB")]
    [InlineData("AES-CCM")]
    [InlineData("AES-SIV")]
    [Trait("Category", TestCategories.EDGE_CASE)]
    public void TryEncryptDecrypt_BufferTooSmall_ReturnsFalseWithoutThrowing(string algorithm)
    {
        var key = DeterministicBytes(algorithm == "AES-SIV" ? 64 : 32, 0x61);
        var nonce = DeterministicBytes(algorithm switch
        {
            "AES-OCB" => CryptoAead.AesOcbDefaultNonceSize,
            "AES-CCM" => CryptoAead.AesCcmDefaultNonceSize,
            _ => CryptoAead.AesSivDefaultNonceSize
        }, 0x62);
        var aad = DeterministicBytes(16, 0x63);
        var plaintext = DeterministicBytes(48, 0x64);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[CryptoAead.TagSize];

        // Short ciphertext buffer
        Assert.False(EncryptByAlgorithm(algorithm, new byte[plaintext.Length - 1], tag, plaintext, key, nonce, aad));
        // Short tag buffer
        Assert.False(EncryptByAlgorithm(algorithm, ciphertext, new byte[CryptoAead.TagSize - 1], plaintext, key, nonce, aad));

        // Valid encrypt then short plaintext buffer on decrypt
        Assert.True(EncryptByAlgorithm(algorithm, ciphertext, tag, plaintext, key, nonce, aad));
        Assert.False(DecryptByAlgorithm(algorithm, new byte[plaintext.Length - 1], ciphertext, tag, key, nonce, aad));

        // Oversized buffers preserve trailing sentinel bytes
        var ctOversized = Enumerable.Repeat((byte)0xEE, plaintext.Length + 7).ToArray();
        var tagOversized = Enumerable.Repeat((byte)0xEE, CryptoAead.TagSize + 5).ToArray();
        var ptOversized = Enumerable.Repeat((byte)0xEE, plaintext.Length + 7).ToArray();

        Assert.True(EncryptByAlgorithm(algorithm, ctOversized, tagOversized, plaintext, key, nonce, aad));
        Assert.All(ctOversized.AsSpan(plaintext.Length).ToArray(), b => Assert.Equal((byte)0xEE, b));
        Assert.All(tagOversized.AsSpan(CryptoAead.TagSize).ToArray(), b => Assert.Equal((byte)0xEE, b));

        Assert.True(DecryptByAlgorithm(
            algorithm,
            ptOversized,
            ctOversized.AsSpan(0, plaintext.Length),
            tagOversized.AsSpan(0, CryptoAead.TagSize),
            key,
            nonce,
            aad));
        CryptoAssertions.AssertBytesEqual(plaintext, ptOversized[..plaintext.Length]);
        Assert.All(ptOversized.AsSpan(plaintext.Length).ToArray(), b => Assert.Equal((byte)0xEE, b));
    }

    [Fact]
    [Trait("Category", TestCategories.EDGE_CASE)]
    public void AesCcm_ShortTagDestinationForCustomTagSize_ReturnsFalseWithoutThrowing()
    {
        var key = DeterministicBytes(16, 0x71);
        var nonce = DeterministicBytes(13, 0x72);
        var plaintext = DeterministicBytes(20, 0x73);
        var ct = new byte[plaintext.Length];

        Assert.False(Crypto.TryEncryptAesCcm(ct, new byte[7], plaintext, key, nonce, tagSize: 8));
        Assert.True(Crypto.TryEncryptAesCcm(ct, new byte[8], plaintext, key, nonce, tagSize: 8));
    }

    [Fact]
    [Trait("Category", TestCategories.SECURITY)]
    public void TryEncryptDecrypt_InvalidParametersAndSecurityPolicies_EnforcedConsistently()
    {
        var buf = new byte[16];
        var tag = new byte[16];

        // Invalid key / nonce / tagSize arguments
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesOcb(buf, tag, buf, new byte[15], new byte[12]));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesOcb(buf, tag, buf, new byte[16], []));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesOcb(buf, tag, buf, new byte[16], new byte[16]));

        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesCcm(buf, tag, buf, new byte[15], new byte[13]));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesCcm(buf, tag, buf, new byte[16], new byte[6]));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesCcm(buf, tag, buf, new byte[16], new byte[14]));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesCcm(buf, tag, buf, new byte[16], new byte[13], tagSize: 7));
        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesCcm(new byte[0x10000], tag, new byte[0x10000], new byte[16], new byte[13]));

        Assert.Throws<ArgumentException>(() => Crypto.TryEncryptAesSiv(buf, tag, buf, new byte[16], new byte[16]));

        var key16 = DeterministicBytes(16, 0x81);
        var key32 = DeterministicBytes(32, 0x82);
        var key64 = DeterministicBytes(64, 0x83);
        var nonce12 = DeterministicBytes(12, 0x84);
        var nonce13 = DeterministicBytes(13, 0x85);
        var nonce16 = DeterministicBytes(16, 0x86);
        var pt = DeterministicBytes(32, 0x87);
        var ct = new byte[32];
        var dec = new byte[32];

        // Compliance (FIPS): blocks non-FIPS AES-OCB and AES-SIV; allows FIPS-approved AES-CCM
        using (SecurityPolicy.ComplianceScope())
        {
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryEncryptAesOcb(ct, tag, pt, key32, nonce12));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryDecryptAesOcb(dec, ct, tag, key32, nonce12));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryEncryptAesSiv(ct, tag, pt, key64, nonce16));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryDecryptAesSiv(dec, ct, tag, key64, nonce16));

            Assert.True(Crypto.TryEncryptAesCcm(ct, tag, pt, key32, nonce13));
            Assert.True(Crypto.TryDecryptAesCcm(dec, ct, tag, key32, nonce13));
            CryptoAssertions.AssertBytesEqual(pt, dec);
        }

        // Strict: requires >= 256-bit effective symmetric key (32 bytes for OCB/CCM, 64 bytes for SIV)
        using (SecurityPolicy.Override(SecurityLevel.Strict))
        {
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryEncryptAesOcb(ct, tag, pt, key16, nonce12));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryDecryptAesOcb(dec, ct, tag, key16, nonce12));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryEncryptAesCcm(ct, tag, pt, key16, nonce13));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryDecryptAesCcm(dec, ct, tag, key16, nonce13));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryEncryptAesSiv(ct, tag, pt, key32, nonce16));
            Assert.Throws<SecurityPolicyException>(() => Crypto.TryDecryptAesSiv(dec, ct, tag, key32, nonce16));

            Assert.True(Crypto.TryEncryptAesOcb(ct, tag, pt, key32, nonce12));
            Assert.True(Crypto.TryDecryptAesOcb(dec, ct, tag, key32, nonce12));
            Assert.True(Crypto.TryEncryptAesCcm(ct, tag, pt, key32, nonce13));
            Assert.True(Crypto.TryDecryptAesCcm(dec, ct, tag, key32, nonce13));
            Assert.True(Crypto.TryEncryptAesSiv(ct, tag, pt, key64, nonce16));
            Assert.True(Crypto.TryDecryptAesSiv(dec, ct, tag, key64, nonce16));
        }
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    [Trait("Category", TestCategories.MEMORY)]
    public void AesOcb_SteadyStateAllocations_StayWithinBclHandleBudget(int keySize)
    {
        var key = DeterministicBytes(keySize, 0x91);
        var nonce = DeterministicBytes(CryptoAead.AesOcbDefaultNonceSize, 0x92);
        var aad = DeterministicBytes(64, 0x93);
        var plaintext = DeterministicBytes(1024, 0x94);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[CryptoAead.TagSize];
        var decrypted = new byte[plaintext.Length];

        var core = new AesOcbCore();

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesOcb(ciphertext, tag, plaintext, key, nonce, aad));
            Assert.True(Crypto.TryDecryptAesOcb(decrypted, ciphertext, tag, key, nonce, aad));
            _ = core.Encrypt(plaintext, key, nonce, aad);
        }

        Span<long> encSamples = stackalloc long[SampleCount];
        Span<long> decSamples = stackalloc long[SampleCount];
        Span<long> legacySamples = stackalloc long[SampleCount];
        for (var i = 0; i < SampleCount; i++)
        {
            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryEncryptAesOcb(ciphertext, tag, plaintext, key, nonce, aad));
            encSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryDecryptAesOcb(decrypted, ciphertext, tag, key, nonce, aad));
            decSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDec;

            var beforeLegacy = GC.GetAllocatedBytesForCurrentThread();
            _ = core.Encrypt(plaintext, key, nonce, aad);
            legacySamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeLegacy;
        }

        encSamples.Sort();
        decSamples.Sort();
        legacySamples.Sort();
        var encMedian = encSamples[SampleCount / 2];
        var decMedian = decSamples[SampleCount / 2];
        var legacyMedian = legacySamples[SampleCount / 2];
        output.WriteLine(
            $"AES-{keySize * 8}-OCB (1KiB + 64B AAD): TryEncrypt median={encMedian} B/op (min={encSamples[0]}), " +
            $"TryDecrypt median={decMedian} B/op (min={decSamples[0]}), Legacy Encrypt median={legacyMedian} B/op");

        // Encrypt uses 1x Aes + 1x ICryptoTransform; Decrypt uses 1x Aes + 2x ICryptoTransform (encryptor + decryptor).
        Assert.True(encMedian <= 640, $"AES-{keySize * 8}-OCB TryEncrypt median {encMedian} B/op exceeded 640 B/op.");
        Assert.True(decMedian <= 1024, $"AES-{keySize * 8}-OCB TryDecrypt median {decMedian} B/op exceeded 1024 B/op.");
        Assert.True(encMedian < legacyMedian, $"Expected TryEncrypt ({encMedian} B/op) < legacy Encrypt ({legacyMedian} B/op).");
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    [Trait("Category", TestCategories.MEMORY)]
    public void AesCcm_SteadyStateAllocations_StayWithinBclHandleBudget(int keySize)
    {
        var key = DeterministicBytes(keySize, 0xA1);
        var nonce = DeterministicBytes(CryptoAead.AesCcmDefaultNonceSize, 0xA2);
        var aad = DeterministicBytes(64, 0xA3);
        var plaintext = DeterministicBytes(1024, 0xA4);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[CryptoAead.TagSize];
        var decrypted = new byte[plaintext.Length];

        var core = new AesCcmCore();

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesCcm(ciphertext, tag, plaintext, key, nonce, aad));
            Assert.True(Crypto.TryDecryptAesCcm(decrypted, ciphertext, tag, key, nonce, aad));
            _ = core.Encrypt(plaintext, key, nonce, aad);
        }

        Span<long> encSamples = stackalloc long[SampleCount];
        Span<long> decSamples = stackalloc long[SampleCount];
        Span<long> legacySamples = stackalloc long[SampleCount];
        for (var i = 0; i < SampleCount; i++)
        {
            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryEncryptAesCcm(ciphertext, tag, plaintext, key, nonce, aad));
            encSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryDecryptAesCcm(decrypted, ciphertext, tag, key, nonce, aad));
            decSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDec;

            var beforeLegacy = GC.GetAllocatedBytesForCurrentThread();
            _ = core.Encrypt(plaintext, key, nonce, aad);
            legacySamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeLegacy;
        }

        encSamples.Sort();
        decSamples.Sort();
        legacySamples.Sort();
        var encMedian = encSamples[SampleCount / 2];
        var decMedian = decSamples[SampleCount / 2];
        var legacyMedian = legacySamples[SampleCount / 2];
        output.WriteLine(
            $"AES-{keySize * 8}-CCM (1KiB + 64B AAD): TryEncrypt median={encMedian} B/op (min={encSamples[0]}), " +
            $"TryDecrypt median={decMedian} B/op (min={decSamples[0]}), Legacy Encrypt median={legacyMedian} B/op");

        // Both Encrypt and Decrypt use 1x Aes + 1x ICryptoTransform with pooled key & scratch buffers.
        Assert.True(encMedian <= 640, $"AES-{keySize * 8}-CCM TryEncrypt median {encMedian} B/op exceeded 640 B/op.");
        Assert.True(decMedian <= 640, $"AES-{keySize * 8}-CCM TryDecrypt median {decMedian} B/op exceeded 640 B/op.");
        Assert.True(encMedian < legacyMedian, $"Expected TryEncrypt ({encMedian} B/op) < legacy Encrypt ({legacyMedian} B/op).");
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Theory]
    [InlineData(32)]
    [InlineData(48)]
    [InlineData(64)]
    [Trait("Category", TestCategories.MEMORY)]
    public void AesSiv_SteadyStateAllocations_StayWithinBclHandleBudget(int keySize)
    {
        var key = DeterministicBytes(keySize, 0xB1);
        var nonce = DeterministicBytes(CryptoAead.AesSivDefaultNonceSize, 0xB2);
        var aad = DeterministicBytes(64, 0xB3);
        var plaintext = DeterministicBytes(1024, 0xB4);
        var ciphertext = new byte[plaintext.Length];
        var siv = new byte[CryptoAead.TagSize];
        var decrypted = new byte[plaintext.Length];

        var core = new AesSivCore();

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesSiv(ciphertext, siv, plaintext, key, nonce, aad));
            Assert.True(Crypto.TryDecryptAesSiv(decrypted, ciphertext, siv, key, nonce, aad));
            _ = core.Encrypt(plaintext, key, nonce, aad);
        }

        Span<long> encSamples = stackalloc long[SampleCount];
        Span<long> decSamples = stackalloc long[SampleCount];
        Span<long> legacySamples = stackalloc long[SampleCount];
        for (var i = 0; i < SampleCount; i++)
        {
            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryEncryptAesSiv(ciphertext, siv, plaintext, key, nonce, aad));
            encSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryDecryptAesSiv(decrypted, ciphertext, siv, key, nonce, aad));
            decSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDec;

            var beforeLegacy = GC.GetAllocatedBytesForCurrentThread();
            _ = core.Encrypt(plaintext, key, nonce, aad);
            legacySamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeLegacy;
        }

        encSamples.Sort();
        decSamples.Sort();
        legacySamples.Sort();
        var encMedian = encSamples[SampleCount / 2];
        var decMedian = decSamples[SampleCount / 2];
        var legacyMedian = legacySamples[SampleCount / 2];
        output.WriteLine(
            $"AES-{keySize * 4}-SIV (1KiB + 64B AAD): TryEncrypt median={encMedian} B/op (min={encSamples[0]}), " +
            $"TryDecrypt median={decMedian} B/op (min={decSamples[0]}), Legacy Encrypt median={legacyMedian} B/op");

        // Both Encrypt and Decrypt share 1x Aes + 2x ICryptoTransform (K1 S2V + K2 CTR) with streaming S2V (zero payload copy).
        Assert.True(encMedian <= 1024, $"AES-{keySize * 4}-SIV TryEncrypt median {encMedian} B/op exceeded 1024 B/op.");
        Assert.True(decMedian <= 1024, $"AES-{keySize * 4}-SIV TryDecrypt median {decMedian} B/op exceeded 1024 B/op.");
        Assert.True(encMedian < legacyMedian, $"Expected TryEncrypt ({encMedian} B/op) < legacy Encrypt ({legacyMedian} B/op).");
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    private static void AssertZeroizedOnFailure(
        string algorithm,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad)
    {
        var destination = new byte[ciphertext.Length];
        Array.Fill(destination, (byte)0xA5);

        Assert.False(DecryptByAlgorithm(algorithm, destination, ciphertext, tag, key, nonce, aad));
        Assert.All(destination, b => Assert.Equal((byte)0x00, b));
    }

    private static bool EncryptByAlgorithm(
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
            "AES-OCB" => Crypto.TryEncryptAesOcb(ciphertext, tag, plaintext, key, nonce, aad),
            "AES-CCM" => Crypto.TryEncryptAesCcm(ciphertext, tag, plaintext, key, nonce, aad),
            "AES-SIV" => Crypto.TryEncryptAesSiv(ciphertext, tag, plaintext, key, nonce, aad),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };
    }

    private static bool DecryptByAlgorithm(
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
            "AES-OCB" => Crypto.TryDecryptAesOcb(plaintext, ciphertext, tag, key, nonce, aad),
            "AES-CCM" => Crypto.TryDecryptAesCcm(plaintext, ciphertext, tag, key, nonce, aad),
            "AES-SIV" => Crypto.TryDecryptAesSiv(plaintext, ciphertext, tag, key, nonce, aad),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };
    }

    private static byte[] DeterministicBytes(int length, byte seed)
    {
        var buffer = new byte[length];
        for (var i = 0; i < length; i++)
        {
            buffer[i] = unchecked((byte)(seed + (i * 31)));
        }
        return buffer;
    }
}
