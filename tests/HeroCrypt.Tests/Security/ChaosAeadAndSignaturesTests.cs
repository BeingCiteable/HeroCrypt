using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesCbcHmac;
using HeroCrypt.Primitives.AesCcm;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Primitives.SlhDsa;
using HeroCrypt.Protocols.SecretSharing;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Deterministic chaos and fuzzing security tests hammering all HeroCrypt AEAD ciphers
/// (including strict zeroization-on-failure invariants) and all digital signature schemes.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
public sealed class ChaosAeadAndSignaturesTests
{
    private const int DefaultSeed = 0x5EED_1502;
    private const int DefaultScale = 1;
    private const int MaxScale = 50;
    private const byte FailureSentinel = 0xA5;

    private static readonly int[] BoundaryLengths = [0, 1, 7, 8, 15, 16, 17, 31, 32, 47, 63, 64, 65, 127, 128, 257];
    private static readonly int[] AadLengths = [0, 1, 15, 16, 17, 33, 65];

    // Ed25519 prime subgroup order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
    private static readonly byte[] Ed25519OrderLe =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    // Ed448 prime subgroup order L = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885 (little-endian, 57 bytes)
    private static readonly byte[] Ed448OrderLe =
    [
        0xF3, 0x44, 0x58, 0xAB, 0x92, 0xC2, 0x78, 0x23,
        0x55, 0x8F, 0xC5, 0x8D, 0x72, 0xC2, 0x6C, 0x21,
        0x90, 0x36, 0xD6, 0xAE, 0x49, 0xDB, 0x4E, 0xC4,
        0xE9, 0x23, 0xCA, 0x7C, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F,
        0x00
    ];

    // Known RFC 8032 / ZIP-215 small-order, non-canonical, and invalid Ed25519 public keys
    private static readonly byte[][] Ed25519AdversarialPublicKeys =
    [
        // All-zero (not a canonical point: y=0 has x = sqrt(-1/d) or non-prime-order depending on encoding)
        new byte[32],
        // Identity point (0, 1) - order 1
        [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // Order-2 point (0, -1) = p - 1
        [0xEC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        // Order-4 point
        [0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
        // Order-8 torsion point
        [0xC7, 0x17, 0x6A, 0x70, 0x3D, 0x4D, 0xD8, 0x4F, 0xBA, 0x3C, 0x0B, 0x76, 0x0D, 0x10, 0x67, 0x0F, 0x2A, 0x20, 0x53, 0xFA, 0x2C, 0x39, 0xCC, 0xC6, 0x4E, 0xC7, 0xFD, 0x77, 0x92, 0xAC, 0x03, 0x7A],
        // Order-8 torsion point (sign bit set)
        [0xC7, 0x17, 0x6A, 0x70, 0x3D, 0x4D, 0xD8, 0x4F, 0xBA, 0x3C, 0x0B, 0x76, 0x0D, 0x10, 0x67, 0x0F, 0x2A, 0x20, 0x53, 0xFA, 0x2C, 0x39, 0xCC, 0xC6, 0x4E, 0xC7, 0xFD, 0x77, 0x92, 0xAC, 0x03, 0xFA],
        // Order-8 torsion point #3
        [0x26, 0xE8, 0x95, 0x8F, 0xC2, 0xB2, 0x27, 0xB0, 0x45, 0xC3, 0xF4, 0x89, 0xF2, 0xEF, 0x98, 0xF0, 0xD5, 0xDF, 0xAC, 0x05, 0xD3, 0xC6, 0x33, 0x39, 0xB1, 0x38, 0x02, 0x88, 0x6D, 0x53, 0xFC, 0x05],
        // Non-canonical y = p (2^255 - 19)
        [0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        // Non-canonical y = 2^255 - 1 (all 0xFF)
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        // Non-canonical zero-x with sign bit set (0, 1) with MSB=1
        [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]
    ];

    private static int GetSeed()
    {
        var raw = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SEED");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultSeed;
        }

        raw = raw.Trim();
        if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(raw.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hexSeed))
        {
            return hexSeed;
        }

        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var decSeed)
            ? decSeed
            : DefaultSeed;
    }

    private static int GetScale()
    {
        var raw = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SCALE");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultScale;
        }

        return int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var scale)
            ? Math.Clamp(scale, DefaultScale, MaxScale)
            : DefaultScale;
    }

    private static byte[] RandomBytes(Random rng, int length)
    {
        if (length == 0)
        {
            return [];
        }

        var buffer = new byte[length];
        rng.NextBytes(buffer);
        return buffer;
    }

    private static byte[] FlipSingleBit(Random rng, ReadOnlySpan<byte> source)
    {
        var copy = source.ToArray();
        var byteIndex = rng.Next(copy.Length);
        var bitMask = (byte)(1 << rng.Next(8));
        copy[byteIndex] ^= bitMask;
        return copy;
    }

    private static byte[] MutateOrAppendAad(Random rng, ReadOnlySpan<byte> aad)
    {
        if (aad.IsEmpty)
        {
            return [(byte)(rng.Next(255) | 1)];
        }

        return FlipSingleBit(rng, aad);
    }

    private static int PickLength(Random rng, int iteration)
    {
        return iteration < BoundaryLengths.Length
            ? BoundaryLengths[iteration]
            : rng.Next(0, 260);
    }

    private static int PickAadLength(Random rng, int iteration)
    {
        return iteration < AadLengths.Length
            ? AadLengths[iteration]
            : rng.Next(0, 96);
    }

    private static void AssertZeroized(ReadOnlySpan<byte> destination, int seed, int scale, string cipher, int iteration, string mutation)
    {
        for (var i = 0; i < destination.Length; i++)
        {
            if (destination[i] != 0x00)
            {
                Assert.Fail(
                    $"[{cipher}] ZEROIZATION VIOLATION (seed=0x{seed:X8}, scale={scale}, iter={iteration}, mutation={mutation}): " +
                    $"destination[{i}] = 0x{destination[i]:X2} (expected 0x00; sentinel=0x{FailureSentinel:X2}).");
            }
        }
    }

    private static void AssertNoCrashException(Exception ex, int seed, int scale, string context)
    {
        var forbidden = ex is NullReferenceException
            or IndexOutOfRangeException
            or DivideByZeroException
            or InvalidCastException
            or OutOfMemoryException
            or OverflowException
            or ArithmeticException;

        Assert.False(
            forbidden,
            $"[{context}] CRASH EXCEPTION (seed=0x{seed:X8}, scale={scale}): {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");

        var allowed = ex is ArgumentException or CryptographicException or FormatException or InvalidOperationException;
        Assert.True(
            allowed,
            $"[{context}] UNEXPECTED EXCEPTION (seed=0x{seed:X8}, scale={scale}): {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");
    }

    private delegate bool TryEncryptAeadDelegate(
        byte[] ciphertext,
        byte[] tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad,
        int tagSize);

    private delegate bool TryDecryptAeadDelegate(
        byte[] plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad);

    private static void AssertTryDecryptRejectsAndZeroizes(
        TryDecryptAeadDelegate tryDecrypt,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad,
        int seed,
        int scale,
        string cipher,
        int iteration,
        string mutation)
    {
        var destination = new byte[ciphertext.Length];
        Array.Fill(destination, FailureSentinel);

        bool ok;
        try
        {
            ok = tryDecrypt(destination, ciphertext, tag, key, nonce, aad);
        }
        catch (Exception ex)
        {
            AssertNoCrashException(ex, seed, scale, $"{cipher}/{mutation}");
            AssertZeroized(destination, seed, scale, cipher, iteration, mutation);
            return;
        }

        Assert.False(ok, $"[{cipher}] FALSE ACCEPT (seed=0x{seed:X8}, scale={scale}, iter={iteration}, mutation={mutation}).");
        AssertZeroized(destination, seed, scale, cipher, iteration, mutation);
    }

    private static void HammerTryDecryptAead(
        string name,
        int[] keySizes,
        int[] nonceSizes,
        int[] tagSizes,
        int iterationsPerKeySize,
        TryEncryptAeadDelegate tryEncrypt,
        TryDecryptAeadDelegate tryDecrypt,
        Random rng,
        int seed,
        int scale)
    {
        foreach (var keySize in keySizes)
        {
            for (var iter = 0; iter < iterationsPerKeySize; iter++)
            {
                var ptLen = PickLength(rng, iter);
                var aadLen = PickAadLength(rng, iter);
                var nonceSize = nonceSizes[iter % nonceSizes.Length];
                var tagSize = tagSizes[iter % tagSizes.Length];

                var key = RandomBytes(rng, keySize);
                var nonce = RandomBytes(rng, nonceSize);
                var plaintext = RandomBytes(rng, ptLen);
                var aad = RandomBytes(rng, aadLen);
                var ciphertext = new byte[ptLen];
                var tag = new byte[tagSize];

                var encOk = tryEncrypt(ciphertext, tag, plaintext, key, nonce, aad, tagSize);
                Assert.True(encOk, $"[{name}] Encrypt failed unexpectedly (seed=0x{seed:X8}, scale={scale}, iter={iter}, k={keySize}, pt={ptLen}).");

                // Valid round-trip must succeed and match plaintext exactly
                var recovered = new byte[ptLen];
                Array.Fill(recovered, FailureSentinel);
                var decOk = tryDecrypt(recovered, ciphertext, tag, key, nonce, aad);
                Assert.True(decOk, $"[{name}] Valid decrypt failed (seed=0x{seed:X8}, scale={scale}, iter={iter}, k={keySize}, pt={ptLen}).");
                Assert.Equal(plaintext, recovered);

                // 1. Single-bit flip in ciphertext (when non-empty)
                if (ciphertext.Length > 0)
                {
                    var badCt = FlipSingleBit(rng, ciphertext);
                    AssertTryDecryptRejectsAndZeroizes(tryDecrypt, badCt, tag, key, nonce, aad, seed, scale, name, iter, "ct-bitflip");
                }

                // 2. Single-bit flip in tag
                var badTag = FlipSingleBit(rng, tag);
                AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, badTag, key, nonce, aad, seed, scale, name, iter, "tag-bitflip");

                // 3. Single-bit flip in nonce
                if (nonce.Length > 0)
                {
                    var badNonce = FlipSingleBit(rng, nonce);
                    AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, tag, key, badNonce, aad, seed, scale, name, iter, "nonce-bitflip");
                }

                // 4. Single-bit flip / append in AAD
                var badAad = MutateOrAppendAad(rng, aad);
                AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, tag, key, nonce, badAad, seed, scale, name, iter, "aad-mutate");

                // 5. Single-bit flip in key
                var badKey = FlipSingleBit(rng, key);
                AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, tag, badKey, nonce, aad, seed, scale, name, iter, "key-bitflip");

                // 6. Truncated ciphertext (when non-empty)
                if (ciphertext.Length > 0)
                {
                    var truncCt = ciphertext[..(ciphertext.Length - 1)];
                    AssertTryDecryptRejectsAndZeroizes(tryDecrypt, truncCt, tag, key, nonce, aad, seed, scale, name, iter, "ct-truncated");
                }

                // 7. Extended ciphertext
                var extCt = new byte[ciphertext.Length + 1];
                ciphertext.CopyTo(extCt, 0);
                extCt[^1] = (byte)rng.Next(256);
                AssertTryDecryptRejectsAndZeroizes(tryDecrypt, extCt, tag, key, nonce, aad, seed, scale, name, iter, "ct-extended");

                // 8. Truncated and oversized tag (periodic check)
                if (iter % 5 == 0)
                {
                    var emptyTag = Array.Empty<byte>();
                    AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, emptyTag, key, nonce, aad, seed, scale, name, iter, "tag-empty");

                    var oversizedTag = new byte[tagSize + 4];
                    tag.CopyTo(oversizedTag, 0);
                    AssertTryDecryptRejectsAndZeroizes(tryDecrypt, ciphertext, oversizedTag, key, nonce, aad, seed, scale, name, iter, "tag-oversized");
                }
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class AeadSpanChaosTests
    {
        [Fact]
        public void AeadTryDecrypt_AllSpanCiphers_RejectMutationsAndZeroizeDestination()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed);

            // 1. AesGcm (CryptoAead / AesGcmCore) - AES-128/192/256
            HammerTryDecryptAead(
                "AesGcm",
                [16, 24, 32],
                [12],
                [16],
                12 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptAesGcm(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptAesGcm(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 2. ManagedAesGcm (pure-managed SP 800-38D, including non-96-bit nonces and 12..16-byte tags)
            HammerTryDecryptAead(
                "ManagedAesGcm",
                [16, 24, 32],
                [12, 1, 7, 16, 32],
                [16, 12, 13, 14, 15],
                12 * scale,
                (ct, tag, pt, k, n, aad, _) =>
                {
                    ManagedAesGcm.Encrypt(k, n, pt, ct, tag, aad);
                    return true;
                },
                (pt, ct, tag, k, n, aad) => ManagedAesGcm.TryDecrypt(k, n, ct, tag, pt, aad),
                rng,
                seed,
                scale);

            // 3. ChaCha20-Poly1305 (RFC 8439)
            HammerTryDecryptAead(
                "ChaCha20Poly1305",
                [32],
                [12],
                [16],
                20 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptChaCha20Poly1305(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptChaCha20Poly1305(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 4. XChaCha20-Poly1305
            HammerTryDecryptAead(
                "XChaCha20Poly1305",
                [32],
                [24],
                [16],
                20 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptXChaCha20Poly1305(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptXChaCha20Poly1305(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 5. AES-GCM-SIV (RFC 8452) - AES-128/256
            HammerTryDecryptAead(
                "AesGcmSiv",
                [16, 32],
                [12],
                [16],
                12 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptAesGcmSiv(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptAesGcmSiv(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 6. AES-EAX - AES-128/192/256, variable nonces and tag sizes (8/12/16 to avoid tiny-tag collision risk)
            HammerTryDecryptAead(
                "AesEax",
                [16, 24, 32],
                [16, 1, 12, 32],
                [16, 12, 8],
                10 * scale,
                (ct, tag, pt, k, n, aad, tagSize) => CryptoAead.TryEncryptAesEax(ct, tag, pt, k, n, aad, tagSize),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptAesEax(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 7. Ascon-128 (v1.2)
            HammerTryDecryptAead(
                "Ascon128",
                [16],
                [16],
                [16],
                20 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptAscon128(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptAscon128(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);

            // 8. Ascon-128a (v1.2)
            HammerTryDecryptAead(
                "Ascon128a",
                [16],
                [16],
                [16],
                20 * scale,
                (ct, tag, pt, k, n, aad, _) => CryptoAead.TryEncryptAscon128a(ct, tag, pt, k, n, aad),
                (pt, ct, tag, k, n, aad) => CryptoAead.TryDecryptAscon128a(pt, ct, tag, k, n, aad),
                rng,
                seed,
                scale);
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class AeadThrowingChaosTests
    {
        [Fact]
        public void AeadDecryptThrowingCiphers_OcbCcmSivCbcHmac_RejectAllMutationsCleanly()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x1001);

            var ocb = new AesOcbCore();
            var ccm = new AesCcmCore();
            var siv = new AesSivCore();
            var cbcHmac = new AesCbcHmacCore();

            // 1. AES-OCB (AES-128/192/256, nonces 1..15 bytes)
            int[] ocbNonces = [12, 1, 7, 15];
            foreach (var keySize in new[] { 16, 24, 32 })
            {
                for (var iter = 0; iter < 4 * scale; iter++)
                {
                    var key = RandomBytes(rng, keySize);
                    var nonce = RandomBytes(rng, ocbNonces[iter % ocbNonces.Length]);
                    var pt = RandomBytes(rng, PickLength(rng, iter));
                    var aad = RandomBytes(rng, PickAadLength(rng, iter));

                    var enc = ocb.Encrypt(pt, key, nonce, aad);
                    Assert.Equal(pt, ocb.Decrypt(enc.Ciphertext, key, nonce, aad));

                    AssertDecryptThrows(() => ocb.Decrypt(FlipSingleBit(rng, enc.Ciphertext), key, nonce, aad), seed, scale, "AesOcb", iter, "ct-or-tag-bitflip");
                    AssertDecryptThrows(() => ocb.Decrypt(enc.Ciphertext, key, FlipSingleBit(rng, nonce), aad), seed, scale, "AesOcb", iter, "nonce-bitflip");
                    AssertDecryptThrows(() => ocb.Decrypt(enc.Ciphertext, key, nonce, MutateOrAppendAad(rng, aad)), seed, scale, "AesOcb", iter, "aad-mutate");
                    AssertDecryptThrows(() => ocb.Decrypt(enc.Ciphertext, FlipSingleBit(rng, key), nonce, aad), seed, scale, "AesOcb", iter, "key-bitflip");
                    AssertDecryptThrows(() => ocb.Decrypt(enc.Ciphertext.AsSpan(0, enc.Ciphertext.Length - 1), key, nonce, aad), seed, scale, "AesOcb", iter, "truncated");
                }
            }

            // 2. AES-CCM (AES-128/192/256, nonces 7..13 bytes, tag sizes 8/12/16 bytes)
            int[] ccmNonces = [7, 11, 12, 13];
            int[] ccmTags = [16, 12, 8, 10, 14];
            foreach (var keySize in new[] { 16, 24, 32 })
            {
                for (var iter = 0; iter < 4 * scale; iter++)
                {
                    var key = RandomBytes(rng, keySize);
                    var nonce = RandomBytes(rng, ccmNonces[iter % ccmNonces.Length]);
                    var tagSize = ccmTags[iter % ccmTags.Length];
                    var pt = RandomBytes(rng, PickLength(rng, iter));
                    var aad = RandomBytes(rng, PickAadLength(rng, iter));

                    var enc = ccm.Encrypt(pt, key, nonce, aad, tagSize);
                    Assert.Equal(pt, ccm.Decrypt(enc.Ciphertext, key, nonce, aad, tagSize));

                    AssertDecryptThrows(() => ccm.Decrypt(FlipSingleBit(rng, enc.Ciphertext), key, nonce, aad, tagSize), seed, scale, "AesCcm", iter, "ct-or-tag-bitflip");
                    AssertDecryptThrows(() => ccm.Decrypt(enc.Ciphertext, key, FlipSingleBit(rng, nonce), aad, tagSize), seed, scale, "AesCcm", iter, "nonce-bitflip");
                    AssertDecryptThrows(() => ccm.Decrypt(enc.Ciphertext, key, nonce, MutateOrAppendAad(rng, aad), tagSize), seed, scale, "AesCcm", iter, "aad-mutate");
                    AssertDecryptThrows(() => ccm.Decrypt(enc.Ciphertext, FlipSingleBit(rng, key), nonce, aad, tagSize), seed, scale, "AesCcm", iter, "key-bitflip");
                    AssertDecryptThrows(() => ccm.Decrypt(enc.Ciphertext.AsSpan(0, enc.Ciphertext.Length - 1), key, nonce, aad, tagSize), seed, scale, "AesCcm", iter, "truncated");
                }
            }

            // 3. AES-SIV (32/48/64-byte split keys: K1=MAC, K2=CTR per RFC 5297)
            foreach (var keySize in new[] { 32, 48, 64 })
            {
                for (var iter = 0; iter < 4 * scale; iter++)
                {
                    var key = RandomBytes(rng, keySize);
                    var deterministic = iter % 2 == 0;
                    var nonce = deterministic ? [] : RandomBytes(rng, 16);
                    var pt = RandomBytes(rng, PickLength(rng, iter));
                    var aad = RandomBytes(rng, PickAadLength(rng, iter));

                    var enc = siv.Encrypt(pt, key, nonce, aad, deterministicMode: deterministic);
                    Assert.Equal(pt, siv.Decrypt(enc.Ciphertext, key, enc.Nonce, aad));

                    AssertDecryptThrows(() => siv.Decrypt(FlipSingleBit(rng, enc.Ciphertext), key, enc.Nonce, aad), seed, scale, "AesSiv", iter, "siv-or-ct-bitflip");
                    var badNonce = enc.Nonce.Length > 0 ? FlipSingleBit(rng, enc.Nonce) : [0x01];
                    AssertDecryptThrows(() => siv.Decrypt(enc.Ciphertext, key, badNonce, aad), seed, scale, "AesSiv", iter, "nonce-mutate");
                    AssertDecryptThrows(() => siv.Decrypt(enc.Ciphertext, key, enc.Nonce, MutateOrAppendAad(rng, aad)), seed, scale, "AesSiv", iter, "aad-mutate");

                    // Flip K1 (S2V MAC key half): always rejects, including empty plaintext
                    var badK1Key = FlipSingleBitInRange(rng, key, 0, keySize / 2);
                    AssertDecryptThrows(() => siv.Decrypt(enc.Ciphertext, badK1Key, enc.Nonce, aad), seed, scale, "AesSiv", iter, "k1-bitflip");

                    // Flip K2 (CTR encryption key half): per RFC 5297 §2.6, K2 is only invoked when plaintext is non-empty
                    if (pt.Length > 0)
                    {
                        var badK2Key = FlipSingleBitInRange(rng, key, keySize / 2, keySize / 2);
                        AssertDecryptThrows(() => siv.Decrypt(enc.Ciphertext, badK2Key, enc.Nonce, aad), seed, scale, "AesSiv", iter, "k2-bitflip");
                    }

                    AssertDecryptThrows(() => siv.Decrypt(enc.Ciphertext.AsSpan(0, enc.Ciphertext.Length - 1), key, enc.Nonce, aad), seed, scale, "AesSiv", iter, "truncated");
                }
            }

            // 4. AES-CBC + HMAC-SHA256 (64-byte split key: bytes 0..31 MAC_KEY, bytes 32..63 ENC_KEY per RFC 7518)
            for (var iter = 0; iter < 6 * scale; iter++)
            {
                var key = RandomBytes(rng, 64);
                var iv = RandomBytes(rng, 16);
                var pt = RandomBytes(rng, PickLength(rng, iter));
                var aad = RandomBytes(rng, PickAadLength(rng, iter));

                var enc = cbcHmac.Encrypt(pt, key, iv, aad);
                Assert.Equal(pt, cbcHmac.Decrypt(enc.Ciphertext, key, iv, aad));

                AssertDecryptThrows(() => cbcHmac.Decrypt(FlipSingleBit(rng, enc.Ciphertext), key, iv, aad), seed, scale, "AesCbcHmac", iter, "ct-or-tag-bitflip");
                AssertDecryptThrows(() => cbcHmac.Decrypt(enc.Ciphertext, key, FlipSingleBit(rng, iv), aad), seed, scale, "AesCbcHmac", iter, "iv-bitflip");
                AssertDecryptThrows(() => cbcHmac.Decrypt(enc.Ciphertext, key, iv, MutateOrAppendAad(rng, aad)), seed, scale, "AesCbcHmac", iter, "aad-mutate");
                var badMacKey = FlipSingleBitInRange(rng, key, 0, 32);
                AssertDecryptThrows(() => cbcHmac.Decrypt(enc.Ciphertext, badMacKey, iv, aad), seed, scale, "AesCbcHmac", iter, "mac-key-bitflip");
                AssertDecryptThrows(() => cbcHmac.Decrypt(enc.Ciphertext.AsSpan(0, enc.Ciphertext.Length - 1), key, iv, aad), seed, scale, "AesCbcHmac", iter, "truncated-unaligned");
                AssertDecryptThrows(() => cbcHmac.Decrypt(enc.Ciphertext.AsSpan(0, 31), key, iv, aad), seed, scale, "AesCbcHmac", iter, "too-short");
            }
        }
    }

    private static byte[] FlipSingleBitInRange(Random rng, ReadOnlySpan<byte> source, int start, int length)
    {
        var copy = source.ToArray();
        var byteIndex = start + rng.Next(length);
        var bitMask = (byte)(1 << rng.Next(8));
        copy[byteIndex] ^= bitMask;
        return copy;
    }

    private static void AssertDecryptThrows(Func<byte[]> decryptAction, int seed, int scale, string cipher, int iter, string mutation)
    {
        try
        {
            _ = decryptAction();
        }
        catch (Exception ex)
        {
            AssertNoCrashException(ex, seed, scale, $"{cipher}/{mutation}");
            return;
        }

        Assert.Fail($"[{cipher}] FALSE ACCEPT (seed=0x{seed:X8}, scale={scale}, iter={iter}, mutation={mutation}).");
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class Ed25519SignatureChaosTests
    {
        [Fact]
        public void Signatures_Ed25519_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2001);
            var core = new Ed25519Core();
            var (sk1, pk1) = core.GenerateKeyPair();
            var (_, pk2) = core.GenerateKeyPair();

            var message = RandomBytes(rng, 73);
            var validSig = core.Sign(message, sk1);
            Assert.True(core.Verify(message, validSig, pk1), $"Valid Ed25519 sig failed (seed=0x{seed:X8}, scale={scale}).");

            // Bit-flips across signature (both R and S halves), message, and public key
            for (var i = 0; i < 8; i++)
            {
                var badSig = (byte[])validSig.Clone();
                badSig[i * 8] ^= (byte)(1 << rng.Next(8));
                AssertVerifyRejects(() => core.Verify(message, badSig, pk1), seed, scale, "Ed25519", $"sig-flip-{i}");
            }

            for (var i = 0; i < 4 * scale; i++)
            {
                var badMsg = FlipSingleBit(rng, message);
                AssertVerifyRejects(() => core.Verify(badMsg, validSig, pk1), seed, scale, "Ed25519", $"msg-flip-{i}");

                var randomSig = RandomBytes(rng, 64);
                AssertVerifyRejects(() => core.Verify(message, randomSig, pk1), seed, scale, "Ed25519", $"random-sig-{i}");

                var badPk = FlipSingleBit(rng, pk1);
                AssertVerifyRejects(() => core.Verify(message, validSig, badPk), seed, scale, "Ed25519", $"pk-flip-{i}");
            }

            // Non-canonical S >= L (malleability attacks: S = L, S = L + 1, S = validS + L, S = 0xFF..FF)
            var nonCanonicalS = new byte[64];
            validSig.AsSpan(0, 32).CopyTo(nonCanonicalS);
            Ed25519OrderLe.CopyTo(nonCanonicalS.AsSpan(32));
            AssertVerifyRejects(() => core.Verify(message, nonCanonicalS, pk1), seed, scale, "Ed25519", "S-equals-L");

            var sPlusOne = (byte[])nonCanonicalS.Clone();
            sPlusOne[32]++;
            AssertVerifyRejects(() => core.Verify(message, sPlusOne, pk1), seed, scale, "Ed25519", "S-equals-L+1");

            var malleatedS = AddLittleEndian32(validSig.AsSpan(32, 32), Ed25519OrderLe);
            var malleatedSig = new byte[64];
            validSig.AsSpan(0, 32).CopyTo(malleatedSig);
            malleatedS.CopyTo(malleatedSig.AsSpan(32));
            AssertVerifyRejects(() => core.Verify(message, malleatedSig, pk1), seed, scale, "Ed25519", "S-plus-L-malleability");

            var maxS = (byte[])validSig.Clone();
            maxS.AsSpan(32, 32).Fill(0xFF);
            AssertVerifyRejects(() => core.Verify(message, maxS, pk1), seed, scale, "Ed25519", "S-all-FF");

            // All-zero, truncated, and extended signatures
            AssertVerifyRejects(() => core.Verify(message, new byte[64], pk1), seed, scale, "Ed25519", "sig-all-zero");
            foreach (var badLen in new[] { 0, 1, 31, 32, 63, 65, 128 })
            {
                var badLenSig = RandomBytes(rng, badLen);
                AssertVerifyRejects(() => CryptoSignatures.VerifyEd25519(pk1, message, badLenSig), seed, scale, "Ed25519", $"sig-len-{badLen}");
            }

            // Low-order / torsion / all-zero / non-canonical public keys
            for (var idx = 0; idx < Ed25519AdversarialPublicKeys.Length; idx++)
            {
                var advPk = Ed25519AdversarialPublicKeys[idx];
                AssertVerifyRejects(() => core.Verify(message, validSig, advPk), seed, scale, "Ed25519", $"adv-pk-{idx}-validSig");
                AssertVerifyRejects(() => core.Verify(message, new byte[64], advPk), seed, scale, "Ed25519", $"adv-pk-{idx}-zeroSig");
            }

            // Wrong valid key and malformed DER SPKI keys
            AssertVerifyRejects(() => core.Verify(message, validSig, pk2), seed, scale, "Ed25519", "wrong-pk");
            foreach (var badPkLen in new[] { 0, 1, 31, 33, 43, 45, 57, 64 })
            {
                var garbagePk = RandomBytes(rng, badPkLen);
                AssertVerifyRejects(() => CryptoSignatures.VerifyEd25519(garbagePk, message, validSig), seed, scale, "Ed25519", $"garbage-pk-len-{badPkLen}");
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class Ed448AndSecp256k1SignatureChaosTests
    {
        [Fact]
        public void Signatures_Ed448_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2002);
            var core = new Ed448Core();
            var (sk1, pk1) = core.GenerateKeyPair();
            var (_, pk2) = core.GenerateKeyPair();

            var message = RandomBytes(rng, 91);
            var context = RandomBytes(rng, 17);
            var validSig = core.Sign(message, sk1, context);
            Assert.True(core.Verify(message, validSig, pk1, context), $"Valid Ed448 sig failed (seed=0x{seed:X8}, scale={scale}).");

            for (var i = 0; i < 2 * scale; i++)
            {
                var badSig = FlipSingleBit(rng, validSig);
                AssertVerifyRejects(() => core.Verify(message, badSig, pk1, context), seed, scale, "Ed448", $"sig-flip-{i}");

                var badMsg = FlipSingleBit(rng, message);
                AssertVerifyRejects(() => core.Verify(badMsg, validSig, pk1, context), seed, scale, "Ed448", $"msg-flip-{i}");

                var badCtx = FlipSingleBit(rng, context);
                AssertVerifyRejects(() => core.Verify(message, validSig, pk1, badCtx), seed, scale, "Ed448", $"ctx-flip-{i}");

                var randomSig = RandomBytes(rng, Ed448Core.SIGNATURE_SIZE);
                AssertVerifyRejects(() => core.Verify(message, randomSig, pk1, context), seed, scale, "Ed448", $"random-sig-{i}");

                var badPk = FlipSingleBit(rng, pk1);
                AssertVerifyRejects(() => core.Verify(message, validSig, badPk, context), seed, scale, "Ed448", $"pk-flip-{i}");
            }

            // Empty context mismatch & oversized context (>255 bytes)
            AssertVerifyRejects(() => core.Verify(message, validSig, pk1), seed, scale, "Ed448", "ctx-empty-mismatch");
            AssertVerifyRejects(() => core.Verify(message, validSig, pk1, new byte[256]), seed, scale, "Ed448", "ctx-oversized-256");

            // Non-canonical S >= L_448
            var sEqualsL = new byte[Ed448Core.SIGNATURE_SIZE];
            validSig.AsSpan(0, 57).CopyTo(sEqualsL);
            Ed448OrderLe.CopyTo(sEqualsL.AsSpan(57));
            AssertVerifyRejects(() => core.Verify(message, sEqualsL, pk1, context), seed, scale, "Ed448", "S-equals-L");

            var sAllFf = (byte[])validSig.Clone();
            sAllFf.AsSpan(57, 57).Fill(0xFF);
            AssertVerifyRejects(() => core.Verify(message, sAllFf, pk1, context), seed, scale, "Ed448", "S-all-FF");

            // Truncated / extended signatures
            foreach (var badLen in new[] { 0, 1, 56, 64, 113, 115, 200 })
            {
                var badLenSig = RandomBytes(rng, badLen);
                AssertVerifyRejects(() => CryptoSignatures.VerifyEd448(pk1, message, badLenSig, context), seed, scale, "Ed448", $"sig-len-{badLen}");
            }

            // Low-order / identity / all-zero / non-canonical y >= p_448 / wrong-curve Ed25519 key
            var zeroPk = new byte[57];
            var identityPk = new byte[57];
            identityPk[0] = 0x01;
            var allFfPk = new byte[57];
            Array.Fill(allFfPk, (byte)0xFF);
            var p448Pk = new byte[57];
            Array.Fill(p448Pk, (byte)0xFF);
            p448Pk[28] = 0xFE;
            p448Pk[56] = 0x00;

            byte[][] advKeys = [zeroPk, identityPk, allFfPk, p448Pk, pk2, RandomBytes(rng, 32)];
            for (var idx = 0; idx < advKeys.Length; idx++)
            {
                var advPk = advKeys[idx];
                AssertVerifyRejects(() => CryptoSignatures.VerifyEd448(advPk, message, validSig, context), seed, scale, "Ed448", $"adv-pk-{idx}");
            }
        }

        [Fact]
        public void Signatures_Secp256k1_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2003);
            var core = new Secp256k1Core();
            var (sk, uncompressedPk) = core.GenerateKeyPair();
            var compressedPk = core.CompressPublicKey(uncompressedPk);
            var (_, otherPk) = core.GenerateKeyPair();

            var hash = RandomBytes(rng, 32);
            var validSig = core.Sign(hash, sk);
            Assert.True(core.Verify(hash, validSig, uncompressedPk), $"Valid secp256k1 uncompressed verify failed (seed=0x{seed:X8}, scale={scale}).");
            Assert.True(core.Verify(hash, validSig, compressedPk), $"Valid secp256k1 compressed verify failed (seed=0x{seed:X8}, scale={scale}).");

            for (var i = 0; i < 4 * scale; i++)
            {
                var badSig = FlipSingleBit(rng, validSig);
                AssertVerifyRejects(() => core.Verify(hash, badSig, compressedPk), seed, scale, "Secp256k1", $"sig-flip-{i}");

                var badHash = FlipSingleBit(rng, hash);
                AssertVerifyRejects(() => core.Verify(badHash, validSig, compressedPk), seed, scale, "Secp256k1", $"hash-flip-{i}");

                var randomSig = RandomBytes(rng, 64);
                AssertVerifyRejects(() => core.Verify(hash, randomSig, compressedPk), seed, scale, "Secp256k1", $"random-sig-{i}");

                var badUncomp = FlipSingleBit(rng, uncompressedPk);
                AssertVerifyRejects(() => core.Verify(hash, validSig, badUncomp), seed, scale, "Secp256k1", $"uncomp-pk-flip-{i}");

                var badComp = FlipSingleBit(rng, compressedPk);
                AssertVerifyRejects(() => core.Verify(hash, validSig, badComp), seed, scale, "Secp256k1", $"comp-pk-flip-{i}");
            }

            // High-S malleability (s' = n - s) MUST be rejected
            var s = Secp256k1Math.ReadScalar(validSig.AsSpan(32, 32));
            var highS = Secp256k1Math.Order - s;
            var highSSig = (byte[])validSig.Clone();
            WriteBigEndian32(highS, highSSig.AsSpan(32, 32));
            AssertVerifyRejects(() => core.Verify(hash, highSSig, compressedPk), seed, scale, "Secp256k1", "high-S-malleability");

            // r=0, s=0, r=n, s=n, all-FF
            var rZero = (byte[])validSig.Clone();
            rZero.AsSpan(0, 32).Clear();
            AssertVerifyRejects(() => core.Verify(hash, rZero, compressedPk), seed, scale, "Secp256k1", "r-zero");

            var sZero = (byte[])validSig.Clone();
            sZero.AsSpan(32, 32).Clear();
            AssertVerifyRejects(() => core.Verify(hash, sZero, compressedPk), seed, scale, "Secp256k1", "s-zero");

            var rOrder = (byte[])validSig.Clone();
            WriteBigEndian32(Secp256k1Math.Order, rOrder.AsSpan(0, 32));
            AssertVerifyRejects(() => core.Verify(hash, rOrder, compressedPk), seed, scale, "Secp256k1", "r-equals-n");

            var sOrder = (byte[])validSig.Clone();
            WriteBigEndian32(Secp256k1Math.Order, sOrder.AsSpan(32, 32));
            AssertVerifyRejects(() => core.Verify(hash, sOrder, compressedPk), seed, scale, "Secp256k1", "s-equals-n");

            // Truncated / extended signatures and wrong hash lengths
            foreach (var badLen in new[] { 0, 1, 32, 63, 65, 128 })
            {
                var badSig = RandomBytes(rng, badLen);
                AssertVerifyRejects(() => core.Verify(hash, badSig, compressedPk), seed, scale, "Secp256k1", $"sig-len-{badLen}");
            }

            // Adversarial public keys: all-zero, bad prefixes, x >= p, wrong key
            var zeroUncomp = new byte[65];
            zeroUncomp[0] = 0x04;
            var maxXComp = new byte[33];
            maxXComp[0] = 0x02;
            maxXComp.AsSpan(1).Fill(0xFF);
            var badPrefix = (byte[])uncompressedPk.Clone();
            badPrefix[0] = 0x05;

            byte[][] advKeys = [new byte[33], new byte[65], zeroUncomp, maxXComp, badPrefix, otherPk, RandomBytes(rng, 32)];
            for (var idx = 0; idx < advKeys.Length; idx++)
            {
                var advPk = advKeys[idx];
                AssertVerifyRejects(() => core.Verify(hash, validSig, advPk), seed, scale, "Secp256k1", $"adv-pk-{idx}");
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class EcdsaAndRsaSignatureChaosTests
    {
        [Fact]
        public void Signatures_EcdsaNistCurves_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2004);

            int[] curves = [256, 384, 521];
            var keyPairs = new (int Curve, byte[] Sk, byte[] Pk)[curves.Length];
            for (var c = 0; c < curves.Length; c++)
            {
                var (sk, pk) = EcdsaCore.GenerateDerKeyPair(curves[c]);
                keyPairs[c] = (curves[c], sk, pk);
            }

            for (var c = 0; c < keyPairs.Length; c++)
            {
                var (curve, sk, pk) = keyPairs[c];
                var msg = RandomBytes(rng, 64);
                var sig = CryptoSignatures.SignEcdsa(sk, msg, curve);
                Assert.True(CryptoSignatures.VerifyEcdsa(pk, msg, sig, curve), $"Valid ECDSA P-{curve} failed (seed=0x{seed:X8}, scale={scale}).");

                using var pubKey = EcdsaCore.ImportPublicKeyInstance(pk, curve);
                for (var i = 0; i < 4 * scale; i++)
                {
                    var badSig = FlipSingleBit(rng, sig);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, msg, badSig, curve), seed, scale, $"ECDSA-P{curve}", $"sig-flip-{i}");

                    var badMsg = FlipSingleBit(rng, msg);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, badMsg, sig, curve), seed, scale, $"ECDSA-P{curve}", $"msg-flip-{i}");

                    var randomSig = RandomBytes(rng, sig.Length);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, msg, randomSig, curve), seed, scale, $"ECDSA-P{curve}", $"random-sig-{i}");
                }

                // SPKI bit-flip
                AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(FlipSingleBit(rng, pk), msg, sig, curve), seed, scale, $"ECDSA-P{curve}", "spki-flip");

                // All-zero, all-FF, truncated, extended signatures
                AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, msg, new byte[sig.Length], curve), seed, scale, $"ECDSA-P{curve}", "sig-all-zero");
                var allFfSig = new byte[sig.Length];
                Array.Fill(allFfSig, (byte)0xFF);
                AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, msg, allFfSig, curve), seed, scale, $"ECDSA-P{curve}", "sig-all-FF");

                foreach (var badLen in new[] { 0, 1, sig.Length - 1, sig.Length + 1 })
                {
                    var badLenSig = RandomBytes(rng, badLen);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pubKey, msg, badLenSig, curve), seed, scale, $"ECDSA-P{curve}", $"sig-len-{badLen}");
                }

                // Cross-curve key confusion
                for (var other = 0; other < keyPairs.Length; other++)
                {
                    if (other == c)
                    {
                        continue;
                    }

                    var wrongCurvePk = keyPairs[other].Pk;
                    AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(wrongCurvePk, msg, sig, curve), seed, scale, $"ECDSA-P{curve}", $"wrong-curve-P{keyPairs[other].Curve}");
                }

                // Trailing bytes and truncated DER SPKI
                var trailingPk = new byte[pk.Length + 1];
                pk.CopyTo(trailingPk, 0);
                AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(trailingPk, msg, sig, curve), seed, scale, $"ECDSA-P{curve}", "spki-trailing-byte");
                AssertVerifyRejects(() => CryptoSignatures.VerifyEcdsa(pk.AsSpan(0, pk.Length - 1), msg, sig, curve), seed, scale, $"ECDSA-P{curve}", "spki-truncated");
            }
        }

        [Fact]
        public void Signatures_RsaRs256AndPs256_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2005);

            var (sk1, pk1) = RsaCore.GenerateDerKeyPair(2048);
            var (_, pk2) = RsaCore.GenerateDerKeyPair(2048);

            var msg = RandomBytes(rng, 100);
            var rs256Sig = CryptoSignatures.SignRsa(sk1, msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var ps256Sig = CryptoSignatures.SignRsa(sk1, msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            Assert.True(CryptoSignatures.VerifyRsa(pk1, msg, rs256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Assert.True(CryptoSignatures.VerifyRsa(pk1, msg, ps256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

            // Cross-padding confusion MUST fail
            AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, rs256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss), seed, scale, "RSA-PS256", "cross-padding-rs256-as-ps256");
            AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, ps256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), seed, scale, "RSA-RS256", "cross-padding-ps256-as-rs256");

            var variants = new[]
            {
            ("RS256", RSASignaturePadding.Pkcs1, rs256Sig),
            ("PS256", RSASignaturePadding.Pss, ps256Sig)
        };

            foreach (var (name, padding, validSig) in variants)
            {
                for (var i = 0; i < 8 * scale; i++)
                {
                    var badSig = FlipSingleBit(rng, validSig);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, badSig, HashAlgorithmName.SHA256, padding), seed, scale, name, $"sig-flip-{i}");

                    var badMsg = FlipSingleBit(rng, msg);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, badMsg, validSig, HashAlgorithmName.SHA256, padding), seed, scale, name, $"msg-flip-{i}");

                    var randomSig = RandomBytes(rng, validSig.Length);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, randomSig, HashAlgorithmName.SHA256, padding), seed, scale, name, $"random-sig-{i}");
                }

                AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk2, msg, validSig, HashAlgorithmName.SHA256, padding), seed, scale, name, "wrong-key");
                AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, new byte[validSig.Length], HashAlgorithmName.SHA256, padding), seed, scale, name, "sig-all-zero");
                var allFf = new byte[validSig.Length];
                Array.Fill(allFf, (byte)0xFF);
                AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, allFf, HashAlgorithmName.SHA256, padding), seed, scale, name, "sig-all-FF");

                foreach (var badLen in new[] { 0, 1, validSig.Length - 1, validSig.Length + 1 })
                {
                    var badLenSig = RandomBytes(rng, badLen);
                    AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1, msg, badLenSig, HashAlgorithmName.SHA256, padding), seed, scale, name, $"sig-len-{badLen}");
                }

                var badSpki = FlipSingleBit(rng, pk1);
                AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(badSpki, msg, validSig, HashAlgorithmName.SHA256, padding), seed, scale, name, "spki-bitflip");
                AssertVerifyRejects(() => CryptoSignatures.VerifyRsa(pk1.AsSpan(0, pk1.Length - 1), msg, validSig, HashAlgorithmName.SHA256, padding), seed, scale, name, "spki-truncated");
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class PqcSignatureChaosTests
    {
        [Fact]
        public void Signatures_MLDsa44_65_87_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2006);
            var core = new MLDsaCore();

            MLDsaCore.SecurityLevel[] levels =
            [
                MLDsaCore.SecurityLevel.MLDsa44,
            MLDsaCore.SecurityLevel.MLDsa65,
            MLDsaCore.SecurityLevel.MLDsa87
            ];

            var keyPairs = new MLDsaCore.MLDsaKeyPair[levels.Length];
            try
            {
                for (var l = 0; l < levels.Length; l++)
                {
                    keyPairs[l] = core.GenerateKeyPair(levels[l]);
                }

                for (var l = 0; l < levels.Length; l++)
                {
                    var level = levels[l];
                    var kp = keyPairs[l];
                    var rawPk = kp.ExportPublicKey();
                    var msg = RandomBytes(rng, 55);
                    var ctx = RandomBytes(rng, 13);
                    var validSig = kp.Sign(msg, ctx);

                    Assert.True(core.VerifyRaw(level, rawPk, msg, validSig, ctx), $"Valid {level} verify failed (seed=0x{seed:X8}, scale={scale}).");

                    for (var i = 0; i < 4 * scale; i++)
                    {
                        var badSig = FlipSingleBit(rng, validSig);
                        AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, badSig, ctx), seed, scale, level.ToString(), $"sig-flip-{i}");

                        var badMsg = FlipSingleBit(rng, msg);
                        AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, badMsg, validSig, ctx), seed, scale, level.ToString(), $"msg-flip-{i}");

                        var badCtx = FlipSingleBit(rng, ctx);
                        AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, validSig, badCtx), seed, scale, level.ToString(), $"ctx-flip-{i}");

                        var randomSig = RandomBytes(rng, validSig.Length);
                        AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, randomSig, ctx), seed, scale, level.ToString(), $"random-sig-{i}");

                        var badPk = FlipSingleBit(rng, rawPk);
                        AssertVerifyRejects(() => core.VerifyRaw(level, badPk, msg, validSig, ctx), seed, scale, level.ToString(), $"raw-pk-flip-{i}");
                    }

                    // All-zero, all-FF, truncated, extended signatures
                    AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, new byte[validSig.Length], ctx), seed, scale, level.ToString(), "sig-all-zero");
                    var allFf = new byte[validSig.Length];
                    Array.Fill(allFf, (byte)0xFF);
                    AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, allFf, ctx), seed, scale, level.ToString(), "sig-all-FF");

                    foreach (var badLen in new[] { 0, 1, validSig.Length - 1, validSig.Length + 1 })
                    {
                        var badLenSig = RandomBytes(rng, badLen);
                        AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, badLenSig, ctx), seed, scale, level.ToString(), $"sig-len-{badLen}");
                    }

                    // Cross-level key mismatch & oversized context
                    var otherLevel = levels[(l + 1) % levels.Length];
                    var otherKp = keyPairs[(l + 1) % levels.Length];
                    AssertVerifyRejects(() => core.Verify(otherKp.PublicKeyPem, msg, validSig, level, ctx), seed, scale, level.ToString(), $"wrong-level-pem-{otherLevel}");
                    AssertVerifyRejects(() => core.VerifyRaw(level, otherKp.ExportPublicKey(), msg, validSig, ctx), seed, scale, level.ToString(), $"wrong-level-raw-{otherLevel}");
                    AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, validSig, new byte[256]), seed, scale, level.ToString(), "ctx-oversized-256");
                }
            }
            finally
            {
                foreach (var kp in keyPairs)
                {
                    kp?.Dispose();
                }
            }
        }

        [Fact]
        public void Signatures_SlhDsaFast_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2007);
            var core = new SlhDsaCore();

            // Fast FIPS 205 variant (SLH-DSA-SHA2-128f) + cross-level check against SLH-DSA-SHAKE-128f
            using var kp = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
            using var otherKp = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsaShake128f);
            const SlhDsaCore.SecurityLevel level = SlhDsaCore.SecurityLevel.SlhDsa128f;
            var rawPk = kp.ExportPublicKey();
            var msg = RandomBytes(rng, 41);
            var ctx = RandomBytes(rng, 9);
            var validSig = kp.Sign(msg, ctx);

            using var pubKey = core.ImportRawPublicKey(level, rawPk);
            Assert.True(pubKey.VerifyData(msg, validSig, ctx), $"Valid {level} verify failed (seed=0x{seed:X8}, scale={scale}).");

            for (var i = 0; i < 2 * scale; i++)
            {
                var badSig = FlipSingleBit(rng, validSig);
                AssertVerifyRejects(() => pubKey.VerifyData(msg, badSig, ctx), seed, scale, level.ToString(), $"sig-flip-{i}");

                var badMsg = FlipSingleBit(rng, msg);
                AssertVerifyRejects(() => pubKey.VerifyData(badMsg, validSig, ctx), seed, scale, level.ToString(), $"msg-flip-{i}");
            }

            AssertVerifyRejects(() => pubKey.VerifyData(msg, validSig, FlipSingleBit(rng, ctx)), seed, scale, level.ToString(), "ctx-flip");
            AssertVerifyRejects(() => core.VerifyRaw(level, FlipSingleBit(rng, rawPk), msg, validSig, ctx), seed, scale, level.ToString(), "raw-pk-flip");

            // Random garbage, all-zero, truncated, extended signatures
            var randomSig = RandomBytes(rng, validSig.Length);
            AssertVerifyRejects(() => pubKey.VerifyData(msg, randomSig, ctx), seed, scale, level.ToString(), "random-sig");
            AssertVerifyRejects(() => pubKey.VerifyData(msg, new byte[validSig.Length], ctx), seed, scale, level.ToString(), "sig-all-zero");

            foreach (var badLen in new[] { 0, 1, validSig.Length - 1, validSig.Length + 1 })
            {
                var badLenSig = RandomBytes(rng, badLen);
                AssertVerifyRejects(() => pubKey.VerifyData(msg, badLenSig, ctx), seed, scale, level.ToString(), $"sig-len-{badLen}");
            }

            // Cross-level key mismatch & oversized context
            AssertVerifyRejects(() => core.Verify(otherKp.PublicKeyPem, msg, validSig, level, ctx), seed, scale, level.ToString(), "wrong-level-pem");
            AssertVerifyRejects(() => core.VerifyRaw(level, rawPk, msg, validSig, new byte[256]), seed, scale, level.ToString(), "ctx-oversized-256");
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class FrostSignatureChaosTests
    {
        [Fact]
        public void Signatures_FrostEd25519_ChaosMutations_NeverFalseAcceptOrCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x2008);

            using var pkg = FrostEd25519.GenerateKeys(maxParticipants: 3, threshold: 2);
            var (_, wrongGroupPk) = new Ed25519Core().GenerateKeyPair();

            var msg = RandomBytes(rng, 52);
            var (n1, c1) = FrostEd25519.Commit(pkg.KeyShares[0]);
            var (n2, c2) = FrostEd25519.Commit(pkg.KeyShares[1]);
            using (n1)
            using (n2)
            {
                FrostSigningCommitment[] commitments = [c1, c2];
                var s1 = FrostEd25519.SignShare(pkg.KeyShares[0], n1, commitments, msg);
                var s2 = FrostEd25519.SignShare(pkg.KeyShares[1], n2, commitments, msg);
                var validSig = FrostEd25519.Aggregate(commitments, [s1, s2], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 2);

                Assert.True(FrostEd25519.Verify(msg, validSig, pkg.GroupPublicKey), $"Valid FROST sig failed (seed=0x{seed:X8}, scale={scale}).");

                for (var i = 0; i < 2 * scale; i++)
                {
                    var badSig = FlipSingleBit(rng, validSig);
                    AssertVerifyRejects(() => FrostEd25519.Verify(msg, badSig, pkg.GroupPublicKey), seed, scale, "FrostEd25519", $"sig-flip-{i}");

                    var badMsg = FlipSingleBit(rng, msg);
                    AssertVerifyRejects(() => FrostEd25519.Verify(badMsg, validSig, pkg.GroupPublicKey), seed, scale, "FrostEd25519", $"msg-flip-{i}");

                    var randomSig = RandomBytes(rng, 64);
                    AssertVerifyRejects(() => FrostEd25519.Verify(msg, randomSig, pkg.GroupPublicKey), seed, scale, "FrostEd25519", $"random-sig-{i}");
                }

                // Non-canonical S >= L
                var nonCanonical = (byte[])validSig.Clone();
                Ed25519OrderLe.CopyTo(nonCanonical.AsSpan(32));
                AssertVerifyRejects(() => FrostEd25519.Verify(msg, nonCanonical, pkg.GroupPublicKey), seed, scale, "FrostEd25519", "S-equals-L");

                // Wrong group PK & all adversarial low-order / non-canonical Ed25519 public keys
                AssertVerifyRejects(() => FrostEd25519.Verify(msg, validSig, wrongGroupPk), seed, scale, "FrostEd25519", "wrong-group-pk");
                for (var idx = 0; idx < Ed25519AdversarialPublicKeys.Length; idx++)
                {
                    var advPk = Ed25519AdversarialPublicKeys[idx];
                    AssertVerifyRejects(() => FrostEd25519.Verify(msg, validSig, advPk), seed, scale, "FrostEd25519", $"adv-pk-{idx}");
                }

                // Truncated & extended signatures
                foreach (var badLen in new[] { 0, 1, 63, 65, 128 })
                {
                    var badLenSig = RandomBytes(rng, badLen);
                    AssertVerifyRejects(() => FrostEd25519.Verify(msg, badLenSig, pkg.GroupPublicKey), seed, scale, "FrostEd25519", $"sig-len-{badLen}");
                }
            }
        }
    }

    private static void AssertVerifyRejects(Func<bool> verifyAction, int seed, int scale, string scheme, string mutation)
    {
        try
        {
            var accepted = verifyAction();
            Assert.False(accepted, $"[{scheme}] FALSE ACCEPT (seed=0x{seed:X8}, scale={scale}, mutation={mutation}).");
        }
        catch (Exception ex)
        {
            AssertNoCrashException(ex, seed, scale, $"{scheme}/{mutation}");
        }
    }

    private static byte[] AddLittleEndian32(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        var result = new byte[32];
        var carry = 0;
        for (var i = 0; i < 32; i++)
        {
            var sum = a[i] + b[i] + carry;
            result[i] = (byte)sum;
            carry = sum >> 8;
        }

        return result;
    }

    private static void WriteBigEndian32(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        var copyLen = Math.Min(bytes.Length, destination.Length);
        bytes.AsSpan(bytes.Length - copyLen, copyLen).CopyTo(destination[(destination.Length - copyLen)..]);
    }
}
