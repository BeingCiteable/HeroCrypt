using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcmSiv;
using HeroCrypt.Primitives.Ascon;
using HeroCrypt.Security;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive Wave A AEAD test suite covering AES-GCM-SIV (RFC 8452),
/// Ascon-128 &amp; Ascon-128a (Ascon v1.2), AES-CBC + HMAC-SHA256 (RFC 7518 §5.2.2),
/// and AES-EAX (Bellare-Rogaway-Wagner).
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class WaveAAeadTests
{
    // ─────────────────────────────────────────────────────────────────────────
    // 0. NotImplementedAttribute Completion Verification
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void NotImplementedAttributes_AllWaveAAeadItems_AreRemoved()
    {
        // AeadAlgorithm must have ZERO [NotImplemented] members remaining
        foreach (var name in Enum.GetNames<AeadAlgorithm>())
        {
            var field = typeof(AeadAlgorithm).GetField(name);
            Assert.NotNull(field);
            Assert.Null(field.GetCustomAttribute<NotImplementedAttribute>());
        }

        // All 4 Wave A EncryptionAlgorithm members must have [NotImplemented] removed
        EncryptionAlgorithm[] implementedAlgorithms =
        [
            EncryptionAlgorithm.AesGcmSiv,
            EncryptionAlgorithm.Ascon128,
            EncryptionAlgorithm.Ascon128a,
            EncryptionAlgorithm.AesCbcHmacSha256
        ];

        foreach (var alg in implementedAlgorithms)
        {
            var field = typeof(EncryptionAlgorithm).GetField(alg.ToString());
            Assert.NotNull(field);
            Assert.Null(field.GetCustomAttribute<NotImplementedAttribute>());
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 1. AES-GCM-SIV (RFC 8452)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void AesGcmSiv_Polyval_MatchesRfc8452AppendixA()
    {
        var h = Convert.FromHexString("25629347589242761d31f826ba4b757b");
        var blocks = Convert.FromHexString(
            "4f4f95668c83dfb6401762bb2d01a262" +
            "d1a24ddd2721d006bbe45f20d3c9f362");
        var expected = Convert.FromHexString("f7a3b47b846119fae5b7866cf5e5b77e");

        Span<byte> actual = stackalloc byte[16];
        AesGcmSivCore.ComputePolyval(actual, h, blocks);

        Assert.Equal(expected, actual.ToArray());
    }

    [Theory]
    // RFC 8452 Appendix C.1 (AEAD_AES_128_GCM_SIV)
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "",
        "dc20e2d83f25705bb49e439eca56de25")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "0100000000000000",
        "b5d839330ac7b786578782fff6013b815b287c22493a364c")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "010000000000000000000000",
        "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "01000000000000000000000000000000",
        "743f7c8077ab25f8624e2e948579cf77303aaf90f6fe21199c6068577437a0c4")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "0100000000000000000000000000000002000000000000000000000000000000",
        "84e07e62ba83a6585417245d7ec413a9fe427d6315c09b57ce45f2e3936a94451a8e45dcd4578c667cd86847bf6155ff")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "01",
        "0200000000000000",
        "1e6daba35669f4273b0a1a2560969cdf790d99759abd1508")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "010000000000000000000000",
        "02000000",
        "a8fe3e8707eb1f84fb28f8cb73de8e99e2f48a14")]
    [InlineData(
        "01000000000000000000000000000000",
        "030000000000000000000000",
        "010000000000000000000000000000000200",
        "0300000000000000000000000000000004000000",
        "6bb0fecf5ded9b77f902c7d5da236a4391dd029724afc9805e976f451e6d87f6fe106514")]
    // RFC 8452 Appendix C.2 (AEAD_AES_256_GCM_SIV)
    [InlineData(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "",
        "07f5f4169bbf55a8400cd47ea6fd400f")]
    [InlineData(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "0100000000000000",
        "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28")]
    [InlineData(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000",
        "",
        "01000000000000000000000000000000",
        "85a01b63025ba19b7fd3ddfc033b3e76c9eac6fa700942702e90862383c6c366")]
    [InlineData(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000",
        "01",
        "0200000000000000",
        "1de22967237a813291213f267e3b452f02d01ae33e4ec854")]
    [InlineData(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000",
        "010000000000000000000000000000000200",
        "0300000000000000000000000000000004000000",
        "43dd0163cdb48f9fe3212bf61b201976067f342bb879ad976d8242acc188ab59cabfe307")]
    public void AesGcmSiv_OfficialRfc8452Vectors_MatchExactly(
        string keyHex, string nonceHex, string aadHex, string ptHex, string expectedCtTagHex)
    {
        var key = Convert.FromHexString(keyHex);
        var nonce = Convert.FromHexString(nonceHex);
        var aad = Convert.FromHexString(aadHex);
        var pt = Convert.FromHexString(ptHex);
        var expected = Convert.FromHexString(expectedCtTagHex);

        // Verify via BouncyCastle GcmSivBlockCipher as secondary oracle
        var bcOutput = EncryptWithBouncyCastleGcmSiv(key, nonce, aad, pt);
        Assert.Equal(expected, bcOutput);

        // Verify via Crypto.TryEncryptAesGcmSiv / TryDecryptAesGcmSiv
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        Assert.True(Crypto.TryEncryptAesGcmSiv(ct, tag, pt, key, nonce, aad));
        Assert.Equal(expected[..pt.Length], ct);
        Assert.Equal(expected[pt.Length..], tag);

        var recovered = new byte[pt.Length];
        Assert.True(Crypto.TryDecryptAesGcmSiv(recovered, ct, tag, key, nonce, aad));
        Assert.Equal(pt, recovered);

        // Verify via HeroCryptBuilder.AesGcmSiv()
        using var builder = HeroCryptBuilder.AesGcmSiv()
            .WithKey(key)
            .WithNonce(nonce)
            .WithAssociatedData(aad);
        var combined = builder.Encrypt(pt);
        Assert.Equal(expected, combined);
        Assert.Equal(pt, builder.Decrypt(combined));
    }

    [Theory]
    [InlineData(16, 0, 0)]
    [InlineData(16, 1, 15)]
    [InlineData(16, 17, 65)]
    [InlineData(32, 0, 128)]
    [InlineData(32, 33, 257)]
    public void AesGcmSiv_CrossCheckWithBouncyCastle_MatchesAcrossSizes(int keySize, int aadLen, int ptLen)
    {
        var key = DeterministicBytes(keySize, 0x11);
        var nonce = DeterministicBytes(12, 0x22);
        var aad = DeterministicBytes(aadLen, 0x33);
        var pt = DeterministicBytes(ptLen, 0x44);

        var bcCombined = EncryptWithBouncyCastleGcmSiv(key, nonce, aad, pt);

        var result = HeroCryptBuilder.Encrypt()
            .WithAesGcmSiv()
            .WithKey(key)
            .WithNonce(nonce)
            .WithAssociatedData(aad)
            .Encrypt(pt);

        Assert.Equal(bcCombined, result.Ciphertext);
        Assert.Equal(nonce, result.Nonce);

        var decrypted = HeroCryptBuilder.Decrypt()
            .WithAesGcmSiv()
            .WithKey(key)
            .WithNonce(result.Nonce)
            .WithAssociatedData(aad)
            .Decrypt(result.Ciphertext);

        Assert.Equal(pt, decrypted);
    }

    [Fact]
    public void AesGcmSiv_NonceReuse_IsDeterministicAndIsolatesDistinctPlaintexts()
    {
        var key = DeterministicBytes(32, 0x55);
        var nonce = DeterministicBytes(12, 0x66);
        var aad = "shared-aad"u8.ToArray();
        var pt1 = "message one"u8.ToArray();
        var pt2 = "message two"u8.ToArray();

        using var builder = HeroCryptBuilder.AesGcmSiv().WithKey(key).WithNonce(nonce).WithAssociatedData(aad);
        var c1a = builder.Encrypt(pt1);
        var c1b = builder.Encrypt(pt1);
        var c2 = builder.Encrypt(pt2);

        Assert.Equal(c1a, c1b);
        Assert.NotEqual(c1a, c2);
        Assert.Equal(pt1, builder.Decrypt(c1a));
        Assert.Equal(pt2, builder.Decrypt(c2));
    }

    [Fact]
    public void AesGcmSiv_Tampering_RejectsAndClearsDestination()
    {
        var key = DeterministicBytes(32, 0x71);
        var nonce = DeterministicBytes(12, 0x72);
        var aad = "aad-context"u8.ToArray();
        var pt = "sensitive payload for gcm-siv"u8.ToArray();

        var ct = new byte[pt.Length];
        var tag = new byte[16];
        Assert.True(Crypto.TryEncryptAesGcmSiv(ct, tag, pt, key, nonce, aad));

        // Tamper ciphertext
        var badCt = (byte[])ct.Clone();
        badCt[0] ^= 0x01;
        var dst = new byte[pt.Length];
        Array.Fill(dst, (byte)0xAA);
        Assert.False(Crypto.TryDecryptAesGcmSiv(dst, badCt, tag, key, nonce, aad));
        Assert.All(dst, b => Assert.Equal(0, b));

        // Tamper tag
        var badTag = (byte[])tag.Clone();
        badTag[^1] ^= 0x80;
        Array.Fill(dst, (byte)0xBB);
        Assert.False(Crypto.TryDecryptAesGcmSiv(dst, ct, badTag, key, nonce, aad));
        Assert.All(dst, b => Assert.Equal(0, b));

        // Tamper AAD
        var badAad = (byte[])aad.Clone();
        badAad[0] ^= 0x02;
        Assert.False(Crypto.TryDecryptAesGcmSiv(dst, ct, tag, key, nonce, badAad));

        // Reject invalid 24-byte key (RFC 8452 supports only 128 and 256 bits)
        Assert.Throws<ArgumentException>(() =>
            Crypto.TryEncryptAesGcmSiv(ct, tag, pt, new byte[24], nonce, aad));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. Ascon-128 & Ascon-128a (Ascon v1.2)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    // Official Ascon-128 v1.2 KAT vectors (NIST LWC LWC_AEAD_KAT_128_128.txt)
    [InlineData(
        AsconVariant.Ascon128,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "",
        "",
        "E355159F292911F794CB1432A0103A8A")]
    [InlineData(
        AsconVariant.Ascon128,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "00",
        "",
        "944DF887CD4901614C5DEDBC42FC0DA0")]
    [InlineData(
        AsconVariant.Ascon128,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "",
        "00",
        "BC18C3F4E39ECA7222490D967C79BFFC92")]
    [InlineData(
        AsconVariant.Ascon128,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "0001020304050607",
        "000102030405060708",
        "69FFEE6F5505A4897ECF5BDD353828B5C3B397863CE8BFD719")]
    // Official Ascon-128a v1.2 KAT vectors (NIST LWC LWC_AEAD_KAT_128_128.txt)
    [InlineData(
        AsconVariant.Ascon128a,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "",
        "",
        "7A834E6F09210957067B10FD831F0078")]
    [InlineData(
        AsconVariant.Ascon128a,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "00",
        "",
        "AF3031B07B129EC84153373DDCABA528")]
    [InlineData(
        AsconVariant.Ascon128a,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "",
        "00",
        "6E652B55BFDC8CAD2EC43815B1666B1A3A")]
    [InlineData(
        AsconVariant.Ascon128a,
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F10",
        "52499AC9C84323A4AE24EAECCF45C1379BE1FB14B90AA907A8475A667367CD277D")]
    public void Ascon_OfficialV12KatVectors_MatchBouncyCastleAndSpec(
        AsconVariant variant, string keyHex, string nonceHex, string adHex, string ptHex, string expectedHex)
    {
        var key = Convert.FromHexString(keyHex);
        var nonce = Convert.FromHexString(nonceHex);
        var ad = Convert.FromHexString(adHex);
        var pt = Convert.FromHexString(ptHex);

        // Cross-check with BouncyCastle AsconEngine v1.2
        var bcCombined = EncryptWithBouncyCastleAscon(variant, key, nonce, ad, pt);
        var expected = Convert.FromHexString(expectedHex);
        Assert.Equal(expected, bcCombined);

        // Verify HeroCrypt TryEncrypt / TryDecrypt
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        var ok = variant == AsconVariant.Ascon128
            ? Crypto.TryEncryptAscon128(ct, tag, pt, key, nonce, ad)
            : Crypto.TryEncryptAscon128a(ct, tag, pt, key, nonce, ad);
        Assert.True(ok);
        Assert.Equal(expected[..pt.Length], ct);
        Assert.Equal(expected[pt.Length..], tag);

        var recovered = new byte[pt.Length];
        var decOk = variant == AsconVariant.Ascon128
            ? Crypto.TryDecryptAscon128(recovered, ct, tag, key, nonce, ad)
            : Crypto.TryDecryptAscon128a(recovered, ct, tag, key, nonce, ad);
        Assert.True(decOk);
        Assert.Equal(pt, recovered);
    }

    [Theory]
    [InlineData(AsconVariant.Ascon128)]
    [InlineData(AsconVariant.Ascon128a)]
    public void Ascon_BlockBoundariesAndMultiBlock_MatchesBouncyCastle(AsconVariant variant)
    {
        var key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        var nonce = Convert.FromHexString("101112131415161718191A1B1C1D1E1F");

        int[] lengths = [0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 64, 100];
        foreach (var adLen in lengths)
        {
            foreach (var ptLen in lengths)
            {
                var ad = DeterministicBytes(adLen, 0xA0);
                var pt = DeterministicBytes(ptLen, 0xB0);
                var expected = EncryptWithBouncyCastleAscon(variant, key, nonce, ad, pt);

                using var builder = HeroCryptBuilder.Ascon()
                    .WithVariant(variant)
                    .WithKey(key)
                    .WithNonce(nonce)
                    .WithAssociatedData(ad);
                var combined = builder.Encrypt(pt);

                Assert.Equal(expected, combined);
                Assert.Equal(pt, builder.Decrypt(combined));
            }
        }
    }

    [Fact]
    public void Ascon128_And_Ascon128a_TryEncryptTryDecrypt_ZeroHeapAllocations()
    {
        var key = DeterministicBytes(16, 0x01);
        var nonce = DeterministicBytes(16, 0x02);
        var ad = DeterministicBytes(25, 0x03);
        var pt = DeterministicBytes(129, 0x04);
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        var dec = new byte[pt.Length];

        const int warmupIterations = 64;
        const int sampleCount = 25;

        // Warm up past Tier-0 -> Tier-1 / DynamicPGO compilation threshold for both variants
        for (var i = 0; i < warmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAscon128(ct, tag, pt, key, nonce, ad));
            Assert.True(Crypto.TryDecryptAscon128(dec, ct, tag, key, nonce, ad));
            Assert.True(Crypto.TryEncryptAscon128a(ct, tag, pt, key, nonce, ad));
            Assert.True(Crypto.TryDecryptAscon128a(dec, ct, tag, key, nonce, ad));
        }

        // Measure Ascon-128 & Ascon-128a TryEncrypt + TryDecrypt (steady-state 0 B/op assertion)
        Span<long> samples128 = stackalloc long[sampleCount];
        Span<long> samples128a = stackalloc long[sampleCount];
        var ok128 = true;
        var ok128a = true;
        for (var i = 0; i < sampleCount; i++)
        {
            var before128 = GC.GetAllocatedBytesForCurrentThread();
            ok128 &= Crypto.TryEncryptAscon128(ct, tag, pt, key, nonce, ad);
            ok128 &= Crypto.TryDecryptAscon128(dec, ct, tag, key, nonce, ad);
            samples128[i] = GC.GetAllocatedBytesForCurrentThread() - before128;

            var before128a = GC.GetAllocatedBytesForCurrentThread();
            ok128a &= Crypto.TryEncryptAscon128a(ct, tag, pt, key, nonce, ad);
            ok128a &= Crypto.TryDecryptAscon128a(dec, ct, tag, key, nonce, ad);
            samples128a[i] = GC.GetAllocatedBytesForCurrentThread() - before128a;
        }

        Assert.True(ok128);
        Assert.True(ok128a);
        AssertZeroAllocSamples(samples128);
        AssertZeroAllocSamples(samples128a);
        Assert.Equal(pt, dec);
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
    [InlineData(EncryptionAlgorithm.Ascon128)]
    [InlineData(EncryptionAlgorithm.Ascon128a)]
    public void Ascon_OperationsBuildersAndTamperRejection_WorkCorrectly(EncryptionAlgorithm algorithm)
    {
        var pt = "IoT telemetry payload for Ascon v1.2"u8.ToArray();
        var aad = "sensor-42"u8.ToArray();

        using var encBuilder = HeroCryptBuilder.Encrypt()
            .WithAlgorithm(algorithm)
            .WithRandomKey()
            .WithAssociatedData(aad);
        var key = encBuilder.GetKey();
        Assert.Equal(16, key.Length);

        var result = encBuilder.Encrypt(pt);
        Assert.Equal(16, result.Nonce.Length);
        Assert.Equal(pt.Length + 16, result.Ciphertext.Length);

        using var decBuilder = HeroCryptBuilder.Decrypt()
            .WithAlgorithm(algorithm)
            .WithKey(key)
            .WithNonce(result.Nonce)
            .WithAssociatedData(aad);
        Assert.Equal(pt, decBuilder.Decrypt(result.Ciphertext));

        // Tamper tag
        var tampered = (byte[])result.Ciphertext.Clone();
        tampered[^1] ^= 0x01;
        Assert.Throws<CryptographicException>(() => decBuilder.Decrypt(tampered));

        // Tamper ciphertext
        var tamperedCt = (byte[])result.Ciphertext.Clone();
        tamperedCt[0] ^= 0x80;
        Assert.Throws<CryptographicException>(() => decBuilder.Decrypt(tamperedCt));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. AES-CBC + HMAC-SHA256 (RFC 7518 §5.2.2)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 0)]
    [InlineData(15, 7)]
    [InlineData(16, 16)]
    [InlineData(17, 32)]
    [InlineData(64, 48)]
    public void AesCbcHmacSha256_MatchesRfc7518Section522Reference(int ptLen, int aadLen)
    {
        var key = DeterministicBytes(64, 0xC0);
        var iv = DeterministicBytes(16, 0xD0);
        var aad = DeterministicBytes(aadLen, 0xE0);
        var pt = DeterministicBytes(ptLen, 0xF0);

        // Independent RFC 7518 §5.2.2 reference computation
        var macKey = key[..32];
        var encKey = key[32..64];
        byte[] expectedCbc;
        using (var aes = Aes.Create())
        {
            aes.Key = encKey;
            expectedCbc = aes.EncryptCbc(pt, iv, PaddingMode.PKCS7);
        }

        var al = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(al, (ulong)aad.Length * 8UL);
        byte[] expectedTag;
        using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey))
        {
            hmac.AppendData(aad);
            hmac.AppendData(iv);
            hmac.AppendData(expectedCbc);
            hmac.AppendData(al);
            expectedTag = hmac.GetHashAndReset();
        }

        var expectedCombined = new byte[expectedCbc.Length + expectedTag.Length];
        expectedCbc.CopyTo(expectedCombined, 0);
        expectedTag.CopyTo(expectedCombined, expectedCbc.Length);

        // Encrypt via HeroCryptBuilder.Encrypt().WithAesCbcHmacSha256()
        using var enc = HeroCryptBuilder.Encrypt()
            .WithAesCbcHmacSha256()
            .WithKey(key)
            .WithNonce(iv)
            .WithAssociatedData(aad);
        var result = enc.Encrypt(pt);

        Assert.Equal(iv, result.Nonce);
        Assert.Equal(expectedCombined, result.Ciphertext);

        // Decrypt via HeroCryptBuilder.Decrypt().WithAesCbcHmacSha256()
        using var dec = HeroCryptBuilder.Decrypt()
            .WithAesCbcHmacSha256()
            .WithKey(key)
            .WithNonce(result.Nonce)
            .WithAssociatedData(aad);
        Assert.Equal(pt, dec.Decrypt(result.Ciphertext));
    }

    [Fact]
    public void AesCbcHmacSha256_RandomKeyAndTamperRejection_VerifiesBeforeDecrypt()
    {
        var pt = "Legacy RFC 7518 A256CBC-HS256 message"u8.ToArray();
        var aad = "header-bytes"u8.ToArray();

        using var enc = HeroCryptBuilder.Encrypt()
            .WithAesCbcHmacSha256()
            .WithRandomKey()
            .WithAssociatedData(aad);
        var key = enc.GetKey();
        Assert.Equal(64, key.Length);

        var result = enc.Encrypt(pt);
        Assert.Equal(16, result.Nonce.Length);

        using var dec = HeroCryptBuilder.Decrypt()
            .WithAesCbcHmacSha256()
            .WithKey(key)
            .WithNonce(result.Nonce)
            .WithAssociatedData(aad);

        // Tamper ciphertext (even the last padding block) -> must reject via MAC before CBC padding check
        var badCt = (byte[])result.Ciphertext.Clone();
        badCt[result.Ciphertext.Length - 33] ^= 0x01;
        var ex = Assert.Throws<CryptographicException>(() => dec.Decrypt(badCt));
        Assert.Contains("authentication tag mismatch", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Tamper tag
        var badTag = (byte[])result.Ciphertext.Clone();
        badTag[^1] ^= 0x80;
        Assert.Throws<CryptographicException>(() => dec.Decrypt(badTag));

        // Tamper AAD
        using var wrongAadDec = HeroCryptBuilder.Decrypt()
            .WithAesCbcHmacSha256()
            .WithKey(key)
            .WithNonce(result.Nonce)
            .WithAssociatedData("wrong-header"u8.ToArray());
        Assert.Throws<CryptographicException>(() => wrongAadDec.Decrypt(result.Ciphertext));

        // Truncated or non-block-aligned ciphertext
        Assert.Throws<CryptographicException>(() => dec.Decrypt(new byte[40]));
        Assert.Throws<CryptographicException>(() => dec.Decrypt(new byte[49]));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. AES-EAX (Bellare-Rogaway-Wagner)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    // All 10 official Bellare-Rogaway-Wagner EAX paper Appendix G test vectors (AES-128-EAX)
    [InlineData(
        "233952DEE4D5ED5F9B9C6D6FF80FF478",
        "62EC67F9C3A4A407FCB2A8C49031A8B3",
        "6BFB914FD07EAE6B",
        "",
        "E037830E8389F27B025A2D6527E79D01")]
    [InlineData(
        "91945D3F4DCBEE0BF45EF52255F095A4",
        "BECAF043B0A23D843194BA972C66DEBD",
        "FA3BFD4806EB53FA",
        "F7FB",
        "19DD5C4C9331049D0BDAB0277408F67967E5")]
    [InlineData(
        "01F74AD64077F2E704C0F60ADA3DD523",
        "70C3DB4F0D26368400A10ED05D2BFF5E",
        "234A3463C1264AC6",
        "1A47CB4933",
        "D851D5BAE03A59F238A23E39199DC9266626C40F80")]
    [InlineData(
        "D07CF6CBB7F313BDDE66B727AFD3C5E8",
        "8408DFFF3C1A2B1292DC199E46B7D617",
        "33CCE2EABFF5A79D",
        "481C9E39B1",
        "632A9D131AD4C168A4225D8E1FF755939974A7BEDE")]
    [InlineData(
        "35B6D0580005BBC12B0587124557D2C2",
        "FDB6B06676EEDC5C61D74276E1F8E816",
        "AEB96EAEBE2970E9",
        "40D0C07DA5E4",
        "071DFE16C675CB0677E536F73AFE6A14B74EE49844DD")]
    [InlineData(
        "BD8E6E11475E60B268784C38C62FEB22",
        "6EAC5C93072D8E8513F750935E46DA1B",
        "D4482D1CA78DCE0F",
        "4DE3B35C3FC039245BD1FB7D",
        "835BB4F15D743E350E728414ABB8644FD6CCB86947C5E10590210A4F")]
    [InlineData(
        "7C77D6E813BED5AC98BAA417477A2E7D",
        "1A8C98DCD73D38393B2BF1569DEEFC19",
        "65D2017990D62528",
        "8B0A79306C9CE7ED99DAE4F87F8DD61636",
        "02083E3979DA014812F59F11D52630DA30137327D10649B0AA6E1C181DB617D7F2")]
    [InlineData(
        "5FFF20CAFAB119CA2FC73549E20F5B0D",
        "DDE59B97D722156D4D9AFF2BC7559826",
        "54B9F04E6A09189A",
        "1BDA122BCE8A8DBAF1877D962B8592DD2D56",
        "2EC47B2C4954A489AFC7BA4897EDCDAE8CC33B60450599BD02C96382902AEF7F832A")]
    [InlineData(
        "A4A4782BCFFD3EC5E7EF6D8C34A56123",
        "B781FCF2F75FA5A8DE97A9CA48E522EC",
        "899A175897561D7E",
        "6CF36720872B8513F6EAB1A8A44438D5EF11",
        "0DE18FD0FDD91E7AF19F1D8EE8733938B1E8E7F6D2231618102FDB7FE55FF1991700")]
    [InlineData(
        "8395FCF1E95BEBD697BD010BC766AAC3",
        "22E7ADD93CFC6393C57EC0B3C17D6B44",
        "126735FCC320D25A",
        "CA40D7446E545FFAED3BD12A740A659FFBBB3CEAB7",
        "CB8920F87A6C75CFF39627B56E3ED197C552D295A7CFC46AFC253B4652B1AF3795B124AB6E")]
    public void AesEax_OfficialPaperKatVectors_MatchExactly(
        string keyHex, string nonceHex, string headerHex, string msgHex, string expectedHex)
    {
        var key = Convert.FromHexString(keyHex);
        var nonce = Convert.FromHexString(nonceHex);
        var header = Convert.FromHexString(headerHex);
        var msg = Convert.FromHexString(msgHex);
        var expected = Convert.FromHexString(expectedHex);

        // Cross-check with BouncyCastle EaxBlockCipher
        var bcCombined = EncryptWithBouncyCastleEax(key, nonce, header, msg, 16);
        Assert.Equal(expected, bcCombined);

        // Verify via Crypto.TryEncryptAesEax / TryDecryptAesEax
        var ct = new byte[msg.Length];
        var tag = new byte[16];
        Assert.True(Crypto.TryEncryptAesEax(ct, tag, msg, key, nonce, header));
        Assert.Equal(expected[..msg.Length], ct);
        Assert.Equal(expected[msg.Length..], tag);

        var recovered = new byte[msg.Length];
        Assert.True(Crypto.TryDecryptAesEax(recovered, ct, tag, key, nonce, header));
        Assert.Equal(msg, recovered);

        // Verify via HeroCryptBuilder.AesEax()
        using var builder = HeroCryptBuilder.AesEax()
            .WithKey(key)
            .WithNonce(nonce)
            .WithAssociatedData(header);
        var combined = builder.Encrypt(msg);
        Assert.Equal(expected, combined);
        Assert.Equal(msg, builder.Decrypt(combined));
    }

    [Theory]
    [InlineData(16, 1, 16, 0, 0)]
    [InlineData(16, 12, 8, 16, 16)]
    [InlineData(24, 16, 12, 15, 33)]
    [InlineData(24, 32, 16, 32, 48)]
    [InlineData(32, 8, 4, 0, 65)]
    [InlineData(32, 16, 16, 50, 129)]
    public void AesEax_VariableKeysNoncesTags_MatchesBouncyCastle(
        int keySize, int nonceSize, int tagSize, int aadLen, int ptLen)
    {
        var key = DeterministicBytes(keySize, 0x21);
        var nonce = DeterministicBytes(nonceSize, 0x22);
        var aad = DeterministicBytes(aadLen, 0x23);
        var pt = DeterministicBytes(ptLen, 0x24);

        var expected = EncryptWithBouncyCastleEax(key, nonce, aad, pt, tagSize);

        using var builder = HeroCryptBuilder.AesEax()
            .WithKey(key)
            .WithNonce(nonce)
            .WithTagSize(tagSize)
            .WithAssociatedData(aad);
        var combined = builder.Encrypt(pt);
        Assert.Equal(expected, combined);
        Assert.Equal(pt, builder.Decrypt(combined));

        // Verify tampering fails and clears destination
        var badTag = (byte[])expected[ptLen..].Clone();
        badTag[0] ^= 0x01;
        var dst = new byte[ptLen];
        Array.Fill(dst, (byte)0xCC);
        Assert.False(Crypto.TryDecryptAesEax(dst, expected[..ptLen], badTag, key, nonce, aad));
        Assert.All(dst, b => Assert.Equal(0, b));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. SecurityPolicy Enforcement Across All New Algorithms
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void SecurityPolicy_EnforcesStandardStrictAndComplianceLevels()
    {
        var key16 = DeterministicBytes(16, 0x01);
        var key32 = DeterministicBytes(32, 0x02);
        var key64 = DeterministicBytes(64, 0x03);
        var nonce12 = DeterministicBytes(12, 0x04);
        var nonce16 = DeterministicBytes(16, 0x05);
        var pt = "policy test"u8.ToArray();

        // Standard allows all 4 algorithms
        using (SecurityPolicy.Override(SecurityLevel.Standard))
        {
            Assert.NotEmpty(HeroCryptBuilder.Encrypt().WithAesGcmSiv().WithKey(key16).Encrypt(pt).Ciphertext);
            Assert.NotEmpty(HeroCryptBuilder.Encrypt().WithAscon128().WithKey(key16).Encrypt(pt).Ciphertext);
            Assert.NotEmpty(HeroCryptBuilder.Encrypt().WithAscon128a().WithKey(key16).Encrypt(pt).Ciphertext);
            Assert.NotEmpty(HeroCryptBuilder.Encrypt().WithAesCbcHmacSha256().WithKey(key64).Encrypt(pt).Ciphertext);
            Assert.NotEmpty(HeroCryptBuilder.AesEax().WithKey(key16).WithRandomNonce().Encrypt(pt));
        }

        // Strict: allows 256-bit AES-GCM-SIV & AES-EAX, blocks 128-bit variants, Ascon-128/128a, and legacy AES-CBC-HMAC-SHA256
        using (SecurityPolicy.Override(SecurityLevel.Strict))
        {
            Assert.NotEmpty(HeroCryptBuilder.Encrypt().WithAesGcmSiv().WithKey(key32).Encrypt(pt).Ciphertext);
            Assert.NotEmpty(HeroCryptBuilder.AesEax().WithKey(key32).WithRandomNonce().Encrypt(pt));

            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAesGcmSiv().WithKey(key16).WithNonce(nonce12).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.AesEax().WithKey(key16).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAscon128().WithKey(key16).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAscon128a().WithKey(key16).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAesCbcHmacSha256().WithKey(key64).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                SecurityPolicyOptions.Strict.ValidateSymmetric("ASCON"));
        }

        // Compliance (FIPS): blocks all 4 non-FIPS algorithms
        using (SecurityPolicy.Override(SecurityLevel.Compliance))
        {
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAesGcmSiv().WithKey(key32).WithNonce(nonce12).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAscon128().WithKey(key16).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAscon128a().WithKey(key16).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.Encrypt().WithAesCbcHmacSha256().WithKey(key64).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                HeroCryptBuilder.AesEax().WithKey(key32).WithNonce(nonce16).Encrypt(pt));
            Assert.Throws<SecurityPolicyException>(() =>
                SecurityPolicyOptions.Compliance.ValidateSymmetric("ASCON"));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers (BouncyCastle Test Oracles)
    // ─────────────────────────────────────────────────────────────────────────

    private static byte[] EncryptWithBouncyCastleGcmSiv(byte[] key, byte[] nonce, byte[] aad, byte[] pt)
    {
        var cipher = new GcmSivBlockCipher(new AesEngine());
        cipher.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce, aad));
        var output = new byte[cipher.GetOutputSize(pt.Length)];
        var len = cipher.ProcessBytes(pt, 0, pt.Length, output, 0);
        len += cipher.DoFinal(output, len);
        return output[..len];
    }

    private static byte[] EncryptWithBouncyCastleAscon(AsconVariant variant, byte[] key, byte[] nonce, byte[] ad, byte[] pt)
    {
#pragma warning disable CS0618 // AsconEngine is BouncyCastle's Ascon v1.2 reference oracle
        var bcParam = variant == AsconVariant.Ascon128a
            ? AsconEngine.AsconParameters.ascon128a
            : AsconEngine.AsconParameters.ascon128;
        var engine = new AsconEngine(bcParam);
#pragma warning restore CS0618
        engine.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce, ad));
        var output = new byte[engine.GetOutputSize(pt.Length)];
        var len = engine.ProcessBytes(pt, 0, pt.Length, output, 0);
        len += engine.DoFinal(output, len);
        return output[..len];
    }

    private static byte[] EncryptWithBouncyCastleEax(byte[] key, byte[] nonce, byte[] aad, byte[] pt, int tagSize)
    {
        var cipher = new EaxBlockCipher(new AesEngine());
        cipher.Init(true, new AeadParameters(new KeyParameter(key), tagSize * 8, nonce, aad));
        var output = new byte[cipher.GetOutputSize(pt.Length)];
        var len = cipher.ProcessBytes(pt, 0, pt.Length, output, 0);
        len += cipher.DoFinal(output, len);
        return output[..len];
    }

    private static byte[] DeterministicBytes(int length, byte seed)
    {
        var result = new byte[length];
        for (var i = 0; i < length; i++)
        {
            result[i] = unchecked((byte)(seed + (i * 31)));
        }

        return result;
    }
}
