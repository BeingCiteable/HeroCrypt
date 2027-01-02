using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ascon;

/// <summary>
/// Supported Ascon v1.2 AEAD cipher variants.
/// </summary>
public enum AsconVariant
{
    /// <summary>
    /// Ascon-128: 128-bit key, 128-bit nonce, 128-bit tag, 64-bit rate, pa=12, pb=6.
    /// </summary>
    Ascon128,

    /// <summary>
    /// Ascon-128a: 128-bit key, 128-bit nonce, 128-bit tag, 128-bit rate, pa=12, pb=8.
    /// </summary>
    Ascon128a
}

/// <summary>
/// Result of an Ascon encryption operation.
/// </summary>
public readonly struct AsconEncryptionResult
{
    /// <summary>The encrypted ciphertext followed by the 16-byte authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The 16-byte nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes (always 16).</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// Pure-managed Ascon-128 and Ascon-128a (Ascon v1.2) AEAD implementation.
/// Provides zero-allocation <see cref="TryEncrypt"/> and <see cref="TryDecrypt"/> across all target frameworks.
/// </summary>
internal sealed class AsconCore
{
    internal const int KeySize = 16;
    internal const int NonceSize = 16;
    internal const int TagSize = 16;

    // Ascon v1.2 IVs: k || r || a || b || 0^32 (big-endian)
    private const ulong IvAscon128 = 0x8040_0C06_0000_0000UL;
    private const ulong IvAscon128a = 0x8080_0C08_0000_0000UL;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="AsconCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public AsconCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using Ascon-128 or Ascon-128a (v1.2) into caller-provided spans with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">16-byte key.</param>
    /// <param name="nonce">16-byte nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="variant">The Ascon variant (<see cref="AsconVariant.Ascon128"/> or <see cref="AsconVariant.Ascon128a"/>).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, variant, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using Ascon-128 or Ascon-128a (v1.2) into a caller-provided span with zero heap allocations.
    /// On authentication failure, <paramref name="plaintext"/> is securely cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">16-byte authentication tag.</param>
    /// <param name="key">16-byte key.</param>
    /// <param name="nonce">16-byte nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="variant">The Ascon variant (<see cref="AsconVariant.Ascon128"/> or <see cref="AsconVariant.Ascon128a"/>).</param>
    /// <returns><see langword="true"/> if authentication and decryption succeeded; <see langword="false"/> if destination is too small or authentication failed.</returns>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128)
    {
        return TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, variant, EffectivePolicy);
    }

    /// <summary>
    /// Stateless zero-allocation Ascon v1.2 encryption.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        var algorithmName = variant == AsconVariant.Ascon128a ? "ASCON-128A" : "ASCON-128";
        effectivePolicy.ValidateSymmetric(algorithmName);
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize(algorithmName, KeySize * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < TagSize)
        {
            return false;
        }

        EncryptUnvalidated(ciphertext[..plaintext.Length], tag[..TagSize], plaintext, key, nonce, associatedData, variant);
        return true;
    }

    /// <summary>
    /// Stateless zero-allocation Ascon v1.2 decryption.
    /// </summary>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        var algorithmName = variant == AsconVariant.Ascon128a ? "ASCON-128A" : "ASCON-128";
        effectivePolicy.ValidateSymmetric(algorithmName);
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize(algorithmName, KeySize * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length != TagSize)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return DecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData, variant);
    }

    /// <summary>
    /// Encrypts plaintext using Ascon-128 or Ascon-128a (v1.2).
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">16-byte key.</param>
    /// <param name="nonce">16-byte nonce. Default: auto-generated 16-byte random nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="variant">The Ascon variant to use.</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses an all-zero 16-byte nonce (testing only).</param>
    /// <returns>Encryption result containing ciphertext + tag, nonce, and metadata.</returns>
    public AsconEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        var algorithmName = variant == AsconVariant.Ascon128a ? "ASCON-128A" : "ASCON-128";
        effectivePolicy.ValidateSymmetric(algorithmName);
        ValidateKey(key);
        effectivePolicy.ValidateKeySize(algorithmName, KeySize * 8);

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                $"{algorithmName} deterministic mode is not permitted by the current security policy.");
        }

        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            nonceArray = new byte[NonceSize];
            if (!deterministicMode)
            {
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            if (nonce.Length != NonceSize)
            {
                throw new ArgumentException($"Ascon nonce must be {NonceSize} bytes, but was {nonce.Length} bytes.", nameof(nonce));
            }
            nonceArray = nonce.ToArray();
        }

        var output = new byte[plaintext.Length + TagSize];
        EncryptUnvalidated(
            output.AsSpan(0, plaintext.Length),
            output.AsSpan(plaintext.Length, TagSize),
            plaintext,
            key,
            nonceArray,
            associatedData,
            variant);

        return new AsconEncryptionResult
        {
            Ciphertext = output,
            Nonce = nonceArray,
            TagSize = TagSize
        };
    }

    /// <summary>
    /// Decrypts ciphertext (including trailing 16-byte tag) using Ascon-128 or Ascon-128a (v1.2).
    /// </summary>
    /// <param name="ciphertext">Input ciphertext followed by the 16-byte authentication tag.</param>
    /// <param name="key">16-byte key.</param>
    /// <param name="nonce">16-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="variant">The Ascon variant used during encryption.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        AsconVariant variant = AsconVariant.Ascon128)
    {
        var effectivePolicy = EffectivePolicy;
        var algorithmName = variant == AsconVariant.Ascon128a ? "ASCON-128A" : "ASCON-128";
        effectivePolicy.ValidateSymmetric(algorithmName);
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize(algorithmName, KeySize * 8);

        if (ciphertext.Length < TagSize)
        {
            throw new ArgumentException(
                $"Ciphertext must be at least {TagSize} bytes, but was {ciphertext.Length} bytes.",
                nameof(ciphertext));
        }

        var plaintextLength = ciphertext.Length - TagSize;
        var ciphertextOnly = ciphertext[..plaintextLength];
        var receivedTag = ciphertext.Slice(plaintextLength, TagSize);
        var plaintext = new byte[plaintextLength];

        if (!DecryptUnvalidated(plaintext, ciphertextOnly, receivedTag, key, nonce, associatedData, variant))
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException($"{algorithmName} decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    private static void EncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        AsconVariant variant)
    {
        var is128a = variant == AsconVariant.Ascon128a;
        var k0 = ReadUInt64BigEndian(key, 0);
        var k1 = ReadUInt64BigEndian(key, 8);
        var x0 = is128a ? IvAscon128a : IvAscon128;
        var x1 = k0;
        var x2 = k1;
        var x3 = ReadUInt64BigEndian(nonce, 0);
        var x4 = ReadUInt64BigEndian(nonce, 8);

        // Initialization: p^12(S) ^ (0^192 || K)
        Permute12(ref x0, ref x1, ref x2, ref x3, ref x4);
        x3 ^= k0;
        x4 ^= k1;

        // Associated data
        if (!associatedData.IsEmpty)
        {
            if (is128a)
            {
                AbsorbAssociatedData128a(ref x0, ref x1, ref x2, ref x3, ref x4, associatedData);
            }
            else
            {
                AbsorbAssociatedData128(ref x0, ref x1, ref x2, ref x3, ref x4, associatedData);
            }
        }

        // Domain separation
        x4 ^= 1UL;

        // Plaintext encryption
        if (is128a)
        {
            EncryptPlaintext128a(ref x0, ref x1, ref x2, ref x3, ref x4, plaintext, ciphertext);
            // Finalization for Ascon-128a: key XORed at x2, x3
            x2 ^= k0;
            x3 ^= k1;
        }
        else
        {
            EncryptPlaintext128(ref x0, ref x1, ref x2, ref x3, ref x4, plaintext, ciphertext);
            // Finalization for Ascon-128: key XORed at x1, x2
            x1 ^= k0;
            x2 ^= k1;
        }

        Permute12(ref x0, ref x1, ref x2, ref x3, ref x4);
        x3 ^= k0;
        x4 ^= k1;

        WriteUInt64BigEndian(tag, 0, x3);
        WriteUInt64BigEndian(tag, 8, x4);
    }

    private static bool DecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        AsconVariant variant)
    {
        var is128a = variant == AsconVariant.Ascon128a;
        Span<byte> expectedTag = stackalloc byte[TagSize];

        try
        {
            var k0 = ReadUInt64BigEndian(key, 0);
            var k1 = ReadUInt64BigEndian(key, 8);
            var x0 = is128a ? IvAscon128a : IvAscon128;
            var x1 = k0;
            var x2 = k1;
            var x3 = ReadUInt64BigEndian(nonce, 0);
            var x4 = ReadUInt64BigEndian(nonce, 8);

            // Initialization
            Permute12(ref x0, ref x1, ref x2, ref x3, ref x4);
            x3 ^= k0;
            x4 ^= k1;

            // Associated data
            if (!associatedData.IsEmpty)
            {
                if (is128a)
                {
                    AbsorbAssociatedData128a(ref x0, ref x1, ref x2, ref x3, ref x4, associatedData);
                }
                else
                {
                    AbsorbAssociatedData128(ref x0, ref x1, ref x2, ref x3, ref x4, associatedData);
                }
            }

            // Domain separation
            x4 ^= 1UL;

            // Ciphertext decryption
            if (is128a)
            {
                DecryptCiphertext128a(ref x0, ref x1, ref x2, ref x3, ref x4, ciphertext, plaintext);
                x2 ^= k0;
                x3 ^= k1;
            }
            else
            {
                DecryptCiphertext128(ref x0, ref x1, ref x2, ref x3, ref x4, ciphertext, plaintext);
                x1 ^= k0;
                x2 ^= k1;
            }

            Permute12(ref x0, ref x1, ref x2, ref x3, ref x4);
            x3 ^= k0;
            x4 ^= k1;

            WriteUInt64BigEndian(expectedTag, 0, x3);
            WriteUInt64BigEndian(expectedTag, 8, x4);

            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag))
            {
                SecureMemoryOperations.SecureClear(plaintext);
                return false;
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(expectedTag);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AbsorbAssociatedData128(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> ad)
    {
        var offset = 0;
        var fullEnd = ad.Length - (ad.Length & 7);
        while (offset < fullEnd)
        {
            x0 ^= ReadUInt64BigEndian(ad, offset);
            Permute6(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 8;
        }

        var rem = ad.Length - offset;
        x0 ^= LoadPartialBigEndian(ad.Slice(offset, rem));
        x0 ^= 0x80UL << (56 - (rem * 8));
        Permute6(ref x0, ref x1, ref x2, ref x3, ref x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AbsorbAssociatedData128a(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> ad)
    {
        var offset = 0;
        var fullEnd = ad.Length - (ad.Length & 15);
        while (offset < fullEnd)
        {
            x0 ^= ReadUInt64BigEndian(ad, offset);
            x1 ^= ReadUInt64BigEndian(ad, offset + 8);
            Permute8(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 16;
        }

        var rem = ad.Length - offset;
        if (rem >= 8)
        {
            x0 ^= ReadUInt64BigEndian(ad, offset);
            var rem2 = rem - 8;
            x1 ^= LoadPartialBigEndian(ad.Slice(offset + 8, rem2));
            x1 ^= 0x80UL << (56 - (rem2 * 8));
        }
        else
        {
            x0 ^= LoadPartialBigEndian(ad.Slice(offset, rem));
            x0 ^= 0x80UL << (56 - (rem * 8));
        }

        Permute8(ref x0, ref x1, ref x2, ref x3, ref x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptPlaintext128(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        var offset = 0;
        var fullEnd = plaintext.Length - (plaintext.Length & 7);
        while (offset < fullEnd)
        {
            x0 ^= ReadUInt64BigEndian(plaintext, offset);
            WriteUInt64BigEndian(ciphertext, offset, x0);
            Permute6(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 8;
        }

        var rem = plaintext.Length - offset;
        x0 ^= LoadPartialBigEndian(plaintext.Slice(offset, rem));
        StorePartialBigEndian(ciphertext.Slice(offset, rem), x0);
        x0 ^= 0x80UL << (56 - (rem * 8));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptPlaintext128a(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        var offset = 0;
        var fullEnd = plaintext.Length - (plaintext.Length & 15);
        while (offset < fullEnd)
        {
            x0 ^= ReadUInt64BigEndian(plaintext, offset);
            x1 ^= ReadUInt64BigEndian(plaintext, offset + 8);
            WriteUInt64BigEndian(ciphertext, offset, x0);
            WriteUInt64BigEndian(ciphertext, offset + 8, x1);
            Permute8(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 16;
        }

        var rem = plaintext.Length - offset;
        if (rem >= 8)
        {
            x0 ^= ReadUInt64BigEndian(plaintext, offset);
            WriteUInt64BigEndian(ciphertext, offset, x0);
            var rem2 = rem - 8;
            x1 ^= LoadPartialBigEndian(plaintext.Slice(offset + 8, rem2));
            StorePartialBigEndian(ciphertext.Slice(offset + 8, rem2), x1);
            x1 ^= 0x80UL << (56 - (rem2 * 8));
        }
        else
        {
            x0 ^= LoadPartialBigEndian(plaintext.Slice(offset, rem));
            StorePartialBigEndian(ciphertext.Slice(offset, rem), x0);
            x0 ^= 0x80UL << (56 - (rem * 8));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DecryptCiphertext128(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        var offset = 0;
        var fullEnd = ciphertext.Length - (ciphertext.Length & 7);
        while (offset < fullEnd)
        {
            var c0 = ReadUInt64BigEndian(ciphertext, offset);
            WriteUInt64BigEndian(plaintext, offset, x0 ^ c0);
            x0 = c0;
            Permute6(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 8;
        }

        var rem = ciphertext.Length - offset;
        var cLast = LoadPartialBigEndian(ciphertext.Slice(offset, rem));
        StorePartialBigEndian(plaintext.Slice(offset, rem), x0 ^ cLast);
        var clearMask = rem == 0 ? ulong.MaxValue : ulong.MaxValue >> (rem * 8);
        x0 = (x0 & clearMask) ^ cLast ^ (0x80UL << (56 - (rem * 8)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DecryptCiphertext128a(
        ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4,
        ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        var offset = 0;
        var fullEnd = ciphertext.Length - (ciphertext.Length & 15);
        while (offset < fullEnd)
        {
            var c0 = ReadUInt64BigEndian(ciphertext, offset);
            var c1 = ReadUInt64BigEndian(ciphertext, offset + 8);
            WriteUInt64BigEndian(plaintext, offset, x0 ^ c0);
            WriteUInt64BigEndian(plaintext, offset + 8, x1 ^ c1);
            x0 = c0;
            x1 = c1;
            Permute8(ref x0, ref x1, ref x2, ref x3, ref x4);
            offset += 16;
        }

        var rem = ciphertext.Length - offset;
        if (rem >= 8)
        {
            var c0 = ReadUInt64BigEndian(ciphertext, offset);
            WriteUInt64BigEndian(plaintext, offset, x0 ^ c0);
            x0 = c0;
            var rem2 = rem - 8;
            var c1 = LoadPartialBigEndian(ciphertext.Slice(offset + 8, rem2));
            StorePartialBigEndian(plaintext.Slice(offset + 8, rem2), x1 ^ c1);
            var clearMask = rem2 == 0 ? ulong.MaxValue : ulong.MaxValue >> (rem2 * 8);
            x1 = (x1 & clearMask) ^ c1 ^ (0x80UL << (56 - (rem2 * 8)));
        }
        else
        {
            var c0 = LoadPartialBigEndian(ciphertext.Slice(offset, rem));
            StorePartialBigEndian(plaintext.Slice(offset, rem), x0 ^ c0);
            var clearMask = rem == 0 ? ulong.MaxValue : ulong.MaxValue >> (rem * 8);
            x0 = (x0 & clearMask) ^ c0 ^ (0x80UL << (56 - (rem * 8)));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Permute12(ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4)
    {
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xF0UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xE1UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xD2UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xC3UL);
        Permute8(ref x0, ref x1, ref x2, ref x3, ref x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Permute8(ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4)
    {
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xB4UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0xA5UL);
        Permute6(ref x0, ref x1, ref x2, ref x3, ref x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Permute6(ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4)
    {
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x96UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x87UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x78UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x69UL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x5AUL);
        Round(ref x0, ref x1, ref x2, ref x3, ref x4, 0x4BUL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Round(ref ulong x0, ref ulong x1, ref ulong x2, ref ulong x3, ref ulong x4, ulong roundConstant)
    {
        // Addition of round constant
        x2 ^= roundConstant;

        // Substitution layer (5-bit bitsliced S-box)
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;

        var t0 = (~x0) & x1;
        var t1 = (~x1) & x2;
        var t2 = (~x2) & x3;
        var t3 = (~x3) & x4;
        var t4 = (~x4) & x0;

        x0 ^= t1;
        x1 ^= t2;
        x2 ^= t3;
        x3 ^= t4;
        x4 ^= t0;

        x1 ^= x0;
        x0 ^= x4;
        x3 ^= x2;
        x2 = ~x2;

        // Linear diffusion layer
#if NET5_0_OR_GREATER
        x0 ^= System.Numerics.BitOperations.RotateRight(x0, 19) ^ System.Numerics.BitOperations.RotateRight(x0, 28);
        x1 ^= System.Numerics.BitOperations.RotateRight(x1, 61) ^ System.Numerics.BitOperations.RotateRight(x1, 39);
        x2 ^= System.Numerics.BitOperations.RotateRight(x2, 1) ^ System.Numerics.BitOperations.RotateRight(x2, 6);
        x3 ^= System.Numerics.BitOperations.RotateRight(x3, 10) ^ System.Numerics.BitOperations.RotateRight(x3, 17);
        x4 ^= System.Numerics.BitOperations.RotateRight(x4, 7) ^ System.Numerics.BitOperations.RotateRight(x4, 41);
#else
        x0 ^= BitOperations.RotateRight(x0, 19) ^ BitOperations.RotateRight(x0, 28);
        x1 ^= BitOperations.RotateRight(x1, 61) ^ BitOperations.RotateRight(x1, 39);
        x2 ^= BitOperations.RotateRight(x2, 1) ^ BitOperations.RotateRight(x2, 6);
        x3 ^= BitOperations.RotateRight(x3, 10) ^ BitOperations.RotateRight(x3, 17);
        x4 ^= BitOperations.RotateRight(x4, 7) ^ BitOperations.RotateRight(x4, 41);
#endif
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64BigEndian(ReadOnlySpan<byte> source, int offset)
    {
#if NET8_0_OR_GREATER
        var value = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref MemoryMarshal.GetReference(source), (nuint)offset));
        return BitConverter.IsLittleEndian ? System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(value) : value;
#elif NETSTANDARD2_0
        return ((ulong)source[offset] << 56)
            | ((ulong)source[offset + 1] << 48)
            | ((ulong)source[offset + 2] << 40)
            | ((ulong)source[offset + 3] << 32)
            | ((ulong)source[offset + 4] << 24)
            | ((ulong)source[offset + 5] << 16)
            | ((ulong)source[offset + 6] << 8)
            | source[offset + 7];
#else
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(source.Slice(offset));
#endif
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt64BigEndian(Span<byte> destination, int offset, ulong value)
    {
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            value = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(value);
        }

        Unsafe.WriteUnaligned(ref Unsafe.Add(ref MemoryMarshal.GetReference(destination), (nuint)offset), value);
#elif NETSTANDARD2_0
        destination[offset] = (byte)(value >> 56);
        destination[offset + 1] = (byte)(value >> 48);
        destination[offset + 2] = (byte)(value >> 40);
        destination[offset + 3] = (byte)(value >> 32);
        destination[offset + 4] = (byte)(value >> 24);
        destination[offset + 5] = (byte)(value >> 16);
        destination[offset + 6] = (byte)(value >> 8);
        destination[offset + 7] = (byte)value;
#else
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(offset), value);
#endif
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong LoadPartialBigEndian(ReadOnlySpan<byte> bytes)
    {
        ulong value = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            value |= (ulong)bytes[i] << (56 - (i * 8));
        }

        return value;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void StorePartialBigEndian(Span<byte> destination, ulong value)
    {
        for (var i = 0; i < destination.Length; i++)
        {
            destination[i] = (byte)(value >> (56 - (i * 8)));
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"Ascon key must be {KeySize} bytes, but was {key.Length} bytes.", nameof(key));
        }
    }

    private static void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        ValidateKey(key);
        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException($"Ascon nonce must be {NonceSize} bytes, but was {nonce.Length} bytes.", nameof(nonce));
        }
    }
}
