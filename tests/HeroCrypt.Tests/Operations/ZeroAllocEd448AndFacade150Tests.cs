using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesEax;
using HeroCrypt.Primitives.AesGcmSiv;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Hard zero-allocation regression tests (64-iteration Tier-1 warmup + 25 independent samples)
/// and parity tests for Ed448 signing/verification/key-derivation, <see cref="CryptoKeyConverter"/> /
/// <see cref="Crypto"/> Ed448 helpers, and <see cref="AesGcmSivCore"/> / <see cref="AesEaxCore"/>
/// allocation audits.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.MEMORY)]
[Trait("Category", TestCategories.FAST)]
public class ZeroAllocEd448AndFacade150Tests(ITestOutputHelper output)
{
    private const int WarmupIterations = 64;
    private const int SampleCount = 25;

    // RFC 8032 §7.4 official Ed448 test vector #2 / #3
    private const string Rfc8032SkHex =
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e";
    private const string Rfc8032PkHex =
        "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480";
    private const string Rfc8032MsgHex = "03";
    private const string Rfc8032CtxHex = "666f6f";
    private const string Rfc8032SigNoCtxHex =
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435" +
        "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb" +
        "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f" +
        "f3348ab21aa4adafd1d234441cf807c03a00";
    private const string Rfc8032SigWithCtxHex =
        "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2" +
        "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da" +
        "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d" +
        "5428407e85dcbc98a49155c13764e66c3c00";

    [Theory]
    [InlineData("seed", false)]
    [InlineData("seed", true)]
    [InlineData("expanded", false)]
    [InlineData("expanded", true)]
    [InlineData("pkcs8", false)]
    [InlineData("pkcs8", true)]
    public void TrySignEd448_AllKeyFormatsAndContext_ZeroBytesAllocated(string keyFormat, bool withContext)
    {
        var seed = Convert.FromHexString(Rfc8032SkHex);
        var expectedPk = Convert.FromHexString(Rfc8032PkHex);
        var message = Convert.FromHexString(Rfc8032MsgHex);
        var context = withContext ? Convert.FromHexString(Rfc8032CtxHex) : [];
        var expectedSig = Convert.FromHexString(withContext ? Rfc8032SigWithCtxHex : Rfc8032SigNoCtxHex);

        var privateKey = keyFormat switch
        {
            "seed" => seed,
            "expanded" => Crypto.ExportEd448ExpandedPrivateKey(seed),
            "pkcs8" => Crypto.ExportEd448Pkcs8PrivateKey(seed),
            _ => throw new ArgumentOutOfRangeException(nameof(keyFormat))
        };

        var sigBuffer = new byte[Ed448Core.SIGNATURE_SIZE];
        Assert.True(Crypto.TrySignEd448(privateKey, message, sigBuffer, out var initialWritten, context));
        Assert.Equal(Ed448Core.SIGNATURE_SIZE, initialWritten);
        CryptoAssertions.AssertBytesEqual(expectedSig, sigBuffer);
        Assert.True(Crypto.VerifyEd448(expectedPk, message, sigBuffer, context));

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TrySignEd448(privateKey, message, sigBuffer, out _, context));
        }

        Span<long> samples = stackalloc long[SampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < SampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TrySignEd448(privateKey, message, sigBuffer, out var written, context);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += written;
        }

        Assert.True(allOk);
        Assert.Equal(SampleCount * Ed448Core.SIGNATURE_SIZE, totalWritten);
        CryptoAssertions.AssertBytesEqual(expectedSig, sigBuffer);
        AssertZeroAllocSamples(samples, $"Crypto.TrySignEd448({keyFormat}, ctx={withContext})");
    }

    [Theory]
    [InlineData("raw", false)]
    [InlineData("raw", true)]
    [InlineData("spki", false)]
    [InlineData("spki", true)]
    public void VerifyEd448_RawAndSpkiWithAndWithoutContext_ZeroBytesAllocated(string keyFormat, bool withContext)
    {
        var rawPk = Convert.FromHexString(Rfc8032PkHex);
        var message = Convert.FromHexString(Rfc8032MsgHex);
        var context = withContext ? Convert.FromHexString(Rfc8032CtxHex) : [];
        var signature = Convert.FromHexString(withContext ? Rfc8032SigWithCtxHex : Rfc8032SigNoCtxHex);

        var publicKey = keyFormat switch
        {
            "raw" => rawPk,
            "spki" => Crypto.ExportEd448SubjectPublicKeyInfo(rawPk),
            _ => throw new ArgumentOutOfRangeException(nameof(keyFormat))
        };

        Assert.True(Crypto.VerifyEd448(publicKey, message, signature, context));

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.VerifyEd448(publicKey, message, signature, context));
        }

        Span<long> samples = stackalloc long[SampleCount];
        var allValid = true;
        for (var i = 0; i < SampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allValid &= Crypto.VerifyEd448(publicKey, message, signature, context);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
        }

        Assert.True(allValid);
        AssertZeroAllocSamples(samples, $"Crypto.VerifyEd448({keyFormat}, ctx={withContext})");
    }

    [Theory]
    [InlineData("seed")]
    [InlineData("expanded")]
    [InlineData("pkcs8")]
    public void TryDeriveEd448PublicKey_AllKeyFormats_ZeroBytesAllocated(string keyFormat)
    {
        var seed = Convert.FromHexString(Rfc8032SkHex);
        var expectedPk = Convert.FromHexString(Rfc8032PkHex);

        var privateKey = keyFormat switch
        {
            "seed" => seed,
            "expanded" => Crypto.ExportEd448ExpandedPrivateKey(seed),
            "pkcs8" => Crypto.ExportEd448Pkcs8PrivateKey(seed),
            _ => throw new ArgumentOutOfRangeException(nameof(keyFormat))
        };

        var derived = new byte[Ed448Core.PUBLIC_KEY_SIZE];
        Assert.True(Crypto.TryDeriveEd448PublicKey(privateKey, derived, out var initialWritten));
        Assert.Equal(Ed448Core.PUBLIC_KEY_SIZE, initialWritten);
        CryptoAssertions.AssertBytesEqual(expectedPk, derived);

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryDeriveEd448PublicKey(privateKey, derived, out _));
        }

        Span<long> samples = stackalloc long[SampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < SampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryDeriveEd448PublicKey(privateKey, derived, out var written);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += written;
        }

        Assert.True(allOk);
        Assert.Equal(SampleCount * Ed448Core.PUBLIC_KEY_SIZE, totalWritten);
        CryptoAssertions.AssertBytesEqual(expectedPk, derived);
        AssertZeroAllocSamples(samples, $"Crypto.TryDeriveEd448PublicKey({keyFormat})");
    }

    [Fact]
    public void Ed448KeyConverterAndCryptoFacade_FullParityAndNegativeChecks()
    {
        var seed = Convert.FromHexString(Rfc8032SkHex);
        var expectedPk = Convert.FromHexString(Rfc8032PkHex);

        // DeriveEd448PublicKey & TryDeriveEd448PublicKey parity across Crypto and CryptoKeyConverter
        var pkFromCrypto = Crypto.DeriveEd448PublicKey(seed);
        var pkFromConverter = CryptoKeyConverter.DeriveEd448PublicKey(seed);
        CryptoAssertions.AssertBytesEqual(expectedPk, pkFromCrypto);
        CryptoAssertions.AssertBytesEqual(expectedPk, pkFromConverter);

        // Export helpers produce canonical RFC 8410 DER & expanded keys
        var pkcs8Crypto = Crypto.ExportEd448Pkcs8PrivateKey(seed);
        var pkcs8Converter = CryptoKeyConverter.ExportEd448Pkcs8PrivateKey(seed);
        Assert.Equal(Ed448Core.PKCS8_PRIVATE_KEY_SIZE, pkcs8Crypto.Length);
        CryptoAssertions.AssertBytesEqual(pkcs8Crypto, pkcs8Converter);

        var expandedCrypto = Crypto.ExportEd448ExpandedPrivateKey(seed);
        var expandedConverter = CryptoKeyConverter.ExportEd448ExpandedPrivateKey(seed);
        Assert.Equal(Ed448Core.EXPANDED_PRIVATE_KEY_SIZE, expandedCrypto.Length);
        CryptoAssertions.AssertBytesEqual(expandedCrypto, expandedConverter);
        CryptoAssertions.AssertBytesEqual(seed, expandedCrypto[..57]);
        CryptoAssertions.AssertBytesEqual(expectedPk, expandedCrypto[57..]);

        var spkiCrypto = Crypto.ExportEd448SubjectPublicKeyInfo(expectedPk);
        var spkiConverter = CryptoKeyConverter.ExportEd448SubjectPublicKeyInfo(expectedPk);
        Assert.Equal(Ed448Core.SPKI_PUBLIC_KEY_SIZE, spkiCrypto.Length);
        CryptoAssertions.AssertBytesEqual(spkiCrypto, spkiConverter);

        // Round-trip from PKCS#8, expanded, and SPKI
        CryptoAssertions.AssertBytesEqual(pkcs8Crypto, Crypto.ExportEd448Pkcs8PrivateKey(pkcs8Crypto));
        CryptoAssertions.AssertBytesEqual(pkcs8Crypto, Crypto.ExportEd448Pkcs8PrivateKey(expandedCrypto));
        CryptoAssertions.AssertBytesEqual(expandedCrypto, Crypto.ExportEd448ExpandedPrivateKey(pkcs8Crypto));
        CryptoAssertions.AssertBytesEqual(spkiCrypto, Crypto.ExportEd448SubjectPublicKeyInfo(spkiCrypto));
        CryptoAssertions.AssertBytesEqual(expectedPk, Crypto.DeriveEd448PublicKey(pkcs8Crypto));

        // Tampered trailing half of 114-byte expanded key must be ignored (always derived from 57B seed)
        var tamperedExpanded = (byte[])expandedCrypto.Clone();
        tamperedExpanded[100] ^= 0xFF;
        CryptoAssertions.AssertBytesEqual(expectedPk, Crypto.DeriveEd448PublicKey(tamperedExpanded));
        CryptoAssertions.AssertBytesEqual(expandedCrypto, Crypto.ExportEd448ExpandedPrivateKey(tamperedExpanded));

        // Short destination returns false and sets bytesWritten = 0
        Span<byte> shortDest = stackalloc byte[Ed448Core.PUBLIC_KEY_SIZE - 1];
        Assert.False(Crypto.TryDeriveEd448PublicKey(seed, shortDest, out var written));
        Assert.Equal(0, written);
        Assert.False(CryptoKeyConverter.TryDeriveEd448PublicKey(pkcs8Crypto, shortDest, out written));
        Assert.Equal(0, written);

        // Oversized destination writes exact 57 bytes and preserves trailing sentinel
        var oversized = Enumerable.Repeat((byte)0xEE, Ed448Core.PUBLIC_KEY_SIZE + 8).ToArray();
        Assert.True(Crypto.TryDeriveEd448PublicKey(seed, oversized, out written));
        Assert.Equal(Ed448Core.PUBLIC_KEY_SIZE, written);
        CryptoAssertions.AssertBytesEqual(expectedPk, oversized[..Ed448Core.PUBLIC_KEY_SIZE]);
        Assert.All(oversized[Ed448Core.PUBLIC_KEY_SIZE..], b => Assert.Equal((byte)0xEE, b));

        // Invalid private/public keys throw expected exceptions even when destination is short
        Assert.Throws<ArgumentException>(() => Crypto.TryDeriveEd448PublicKey(new byte[16], new byte[57], out _));
        Assert.Throws<ArgumentException>(() => Crypto.TryDeriveEd448PublicKey(new byte[16], new byte[10], out _));
        var badPkcs8 = (byte[])pkcs8Crypto.Clone();
        badPkcs8[11] = 0x70; // Ed25519 OID instead of Ed448
        Assert.Throws<KeyFormatException>(() => Crypto.TryDeriveEd448PublicKey(badPkcs8, new byte[57], out _));
        Assert.Throws<KeyFormatException>(() => Crypto.ExportEd448Pkcs8PrivateKey(badPkcs8));

        var nonCanonicalPk = new byte[57];
        nonCanonicalPk[0] = 0x01;
        nonCanonicalPk[56] = 0x80; // x == 0 with sign bit 1
        Assert.Throws<KeyFormatException>(() => Crypto.ExportEd448SubjectPublicKeyInfo(nonCanonicalPk));

        // CryptoSignatures.TrySignEd448 parity with Crypto.TrySignEd448
        var msg = Encoding.UTF8.GetBytes("Ed448 facade parity message");
        var ctx = Encoding.UTF8.GetBytes("ctx-150");
        var sig1 = new byte[Ed448Core.SIGNATURE_SIZE];
        var sig2 = new byte[Ed448Core.SIGNATURE_SIZE];
        Assert.True(CryptoSignatures.TrySignEd448(pkcs8Crypto, msg, sig1, out var w1, ctx));
        Assert.True(Crypto.TrySignEd448(seed, msg, sig2, out var w2, ctx));
        Assert.Equal(Ed448Core.SIGNATURE_SIZE, w1);
        Assert.Equal(Ed448Core.SIGNATURE_SIZE, w2);
        CryptoAssertions.AssertBytesEqual(sig1, sig2);
        Assert.True(CryptoSignatures.VerifyEd448(spkiCrypto, msg, sig1, ctx));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public void AesGcmSivCore_TryEncryptTryDecrypt_RoundTripAndAllocationAudit(int keySize)
    {
        var key = new byte[keySize];
        var nonce = new byte[AesGcmSivCore.NonceSize];
        var aad = new byte[64];
        var plaintext = new byte[1024];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce);
        RandomNumberGenerator.Fill(aad);
        RandomNumberGenerator.Fill(plaintext);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AesGcmSivCore.TagSize];
        var decrypted = new byte[plaintext.Length];

        Assert.True(Crypto.TryEncryptAesGcmSiv(ciphertext, tag, plaintext, key, nonce, aad));
        Assert.True(Crypto.TryDecryptAesGcmSiv(decrypted, ciphertext, tag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

        // Tamper rejection clears destination
        var badTag = (byte[])tag.Clone();
        badTag[0] ^= 0x01;
        Array.Fill(decrypted, (byte)0xAA);
        Assert.False(Crypto.TryDecryptAesGcmSiv(decrypted, ciphertext, badTag, key, nonce, aad));
        Assert.All(decrypted, b => Assert.Equal((byte)0, b));

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesGcmSiv(ciphertext, tag, plaintext, key, nonce, aad));
            Assert.True(Crypto.TryDecryptAesGcmSiv(decrypted, ciphertext, tag, key, nonce, aad));
        }

        Span<long> encSamples = stackalloc long[SampleCount];
        Span<long> decSamples = stackalloc long[SampleCount];
        for (var i = 0; i < SampleCount; i++)
        {
            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryEncryptAesGcmSiv(ciphertext, tag, plaintext, key, nonce, aad));
            encSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryDecryptAesGcmSiv(decrypted, ciphertext, tag, key, nonce, aad));
            decSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDec;
        }

        encSamples.Sort();
        decSamples.Sort();
        var encMedian = encSamples[SampleCount / 2];
        var decMedian = decSamples[SampleCount / 2];
        output.WriteLine($"AES-{keySize * 8}-GCM-SIV (1KiB + 64B AAD): TryEncrypt median={encMedian} B/op (min={encSamples[0]}), TryDecrypt median={decMedian} B/op (min={decSamples[0]})");

        // Pre-audit baseline was 1376-1520 B/op; after eliminating intermediate key/IV/scratch allocations
        // and reusing a single Aes instance, only unavoidable BCL Aes + 2x ICryptoTransform handles remain (~680-728 B/op).
        const long maxExpectedBytes = 1024;
        Assert.True(encMedian <= maxExpectedBytes, $"AES-{keySize * 8}-GCM-SIV TryEncrypt median {encMedian} B/op exceeded {maxExpectedBytes} B/op.");
        Assert.True(decMedian <= maxExpectedBytes, $"AES-{keySize * 8}-GCM-SIV TryDecrypt median {decMedian} B/op exceeded {maxExpectedBytes} B/op.");
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void AesEaxCore_TryEncryptTryDecrypt_RoundTripAndAllocationAudit(int keySize)
    {
        var key = new byte[keySize];
        var nonce = new byte[AesEaxCore.DefaultNonceSize];
        var aad = new byte[64];
        var plaintext = new byte[1024];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce);
        RandomNumberGenerator.Fill(aad);
        RandomNumberGenerator.Fill(plaintext);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AesEaxCore.DefaultTagSize];
        var decrypted = new byte[plaintext.Length];

        Assert.True(Crypto.TryEncryptAesEax(ciphertext, tag, plaintext, key, nonce, aad));
        Assert.True(Crypto.TryDecryptAesEax(decrypted, ciphertext, tag, key, nonce, aad));
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);

        // Tamper rejection clears destination
        var badTag = (byte[])tag.Clone();
        badTag[^1] ^= 0x80;
        Array.Fill(decrypted, (byte)0xBB);
        Assert.False(Crypto.TryDecryptAesEax(decrypted, ciphertext, badTag, key, nonce, aad));
        Assert.All(decrypted, b => Assert.Equal((byte)0, b));

        for (var i = 0; i < WarmupIterations; i++)
        {
            Assert.True(Crypto.TryEncryptAesEax(ciphertext, tag, plaintext, key, nonce, aad));
            Assert.True(Crypto.TryDecryptAesEax(decrypted, ciphertext, tag, key, nonce, aad));
        }

        Span<long> encSamples = stackalloc long[SampleCount];
        Span<long> decSamples = stackalloc long[SampleCount];
        for (var i = 0; i < SampleCount; i++)
        {
            var beforeEnc = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryEncryptAesEax(ciphertext, tag, plaintext, key, nonce, aad));
            encSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeEnc;

            var beforeDec = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(Crypto.TryDecryptAesEax(decrypted, ciphertext, tag, key, nonce, aad));
            decSamples[i] = GC.GetAllocatedBytesForCurrentThread() - beforeDec;
        }

        encSamples.Sort();
        decSamples.Sort();
        var encMedian = encSamples[SampleCount / 2];
        var decMedian = decSamples[SampleCount / 2];
        output.WriteLine($"AES-{keySize * 8}-EAX (1KiB + 64B AAD): TryEncrypt median={encMedian} B/op (min={encSamples[0]}), TryDecrypt median={decMedian} B/op (min={decSamples[0]})");

        // Pre-audit baseline was 728-800 B/op; after eliminating intermediate key/IV/scratch allocations,
        // only unavoidable BCL Aes + 1x ICryptoTransform handle allocations remain (~408-456 B/op).
        const long maxExpectedBytes = 640;
        Assert.True(encMedian <= maxExpectedBytes, $"AES-{keySize * 8}-EAX TryEncrypt median {encMedian} B/op exceeded {maxExpectedBytes} B/op.");
        Assert.True(decMedian <= maxExpectedBytes, $"AES-{keySize * 8}-EAX TryDecrypt median {decMedian} B/op exceeded {maxExpectedBytes} B/op.");
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    private void AssertZeroAllocSamples(Span<long> samples, string label)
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

        output.WriteLine($"{label}: min={samples[0]} B/op, median={samples[samples.Length / 2]} B/op, max={samples[^1]} B/op, zero={zeroCount}/{samples.Length}");
        Assert.Equal(0L, samples[0]);
        Assert.Equal(0L, samples[samples.Length / 2]);
        Assert.True(
            zeroCount >= samples.Length - 2,
            $"Expected steady-state 0 B/op for {label}, but only {zeroCount}/{samples.Length} samples allocated 0 bytes (min={samples[0]}, median={samples[samples.Length / 2]}, max={samples[^1]}).");
    }
}
