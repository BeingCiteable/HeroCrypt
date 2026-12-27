using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesGcm;

/// <summary>
/// Result of an AES-GCM encryption operation.
/// </summary>
public readonly struct AesGcmEncryptionResult
{
    /// <summary>The encrypted ciphertext including authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes (always 16).</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// AES-GCM (Galois/Counter Mode) implementation.
/// NIST SP 800-38D compliant AEAD cipher.
/// </summary>
/// <remarks>
/// AES-GCM is not supported on .NET Standard 2.0. Use ChaCha20-Poly1305 as an alternative.
/// </remarks>
internal sealed class AesGcmCore
{
#if NETSTANDARD
    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmCore"/> class.
    /// </summary>
    /// <param name="policy">The security policy to use. Ignored on .NET Standard where AES-GCM is unsupported.</param>
    public AesGcmCore(SecurityPolicyOptions? policy = null)
    {
        _ = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard 2.0.</exception>
    public AesGcmEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        _ = plaintext;
        _ = key;
        _ = nonce;
        _ = associatedData;
        _ = deterministicMode;
        throw new PlatformNotSupportedException("AES-GCM is not supported on .NET Standard 2.0. Use ChaCha20-Poly1305 or XChaCha20-Poly1305 as an alternative.");
    }

    /// <summary>
    /// Decrypts ciphertext using AES-GCM.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard 2.0.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        throw new PlatformNotSupportedException("AES-GCM is not supported on .NET Standard 2.0. Use ChaCha20-Poly1305 or XChaCha20-Poly1305 as an alternative.");
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM into caller-provided buffers.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard.</exception>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);

    /// <summary>
    /// Decrypts ciphertext using AES-GCM into a caller-provided buffer.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard.</exception>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);

    /// <summary>
    /// Stateless AES-GCM encryption into caller-provided buffers.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard.</exception>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        _ = ciphertext;
        _ = tag;
        _ = plaintext;
        _ = key;
        _ = nonce;
        _ = associatedData;
        _ = policy;
        throw new PlatformNotSupportedException("AES-GCM is not supported on .NET Standard 2.0. Use ChaCha20-Poly1305 or XChaCha20-Poly1305 as an alternative.");
    }

    /// <summary>
    /// Stateless AES-GCM decryption into a caller-provided buffer.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">AES-GCM is not supported on .NET Standard.</exception>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        _ = plaintext;
        _ = ciphertext;
        _ = tag;
        _ = key;
        _ = nonce;
        _ = associatedData;
        _ = policy;
        throw new PlatformNotSupportedException("AES-GCM is not supported on .NET Standard 2.0. Use ChaCha20-Poly1305 or XChaCha20-Poly1305 as an alternative.");
    }
#else
    private const int NONCE_SIZE = 12;
    private const int TAG_SIZE = 16;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmCore"/> class.
    /// </summary>
    /// <param name="policy">The security policy to use. If null, resolves <see cref="SecurityPolicy.CurrentPolicy"/> at operation time.</param>
    public AesGcmCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM directly into caller-provided spans without intermediate payload allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (12 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns><c>true</c> if encryption succeeded; <c>false</c> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM directly into a caller-provided span without intermediate payload allocations.
    /// On authentication failure, <paramref name="plaintext"/> is cleared and <c>false</c> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">16-byte authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (12 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns><c>true</c> if authentication and decryption succeeded; <c>false</c> if destination is too small or authentication failed.</returns>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Stateless span-based AES-GCM encryption without intermediate payload copies.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-GCM");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM", key.Length * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < TAG_SIZE)
        {
            return false;
        }

        using var aesGcm = new System.Security.Cryptography.AesGcm(key, TAG_SIZE);
        aesGcm.Encrypt(nonce, plaintext, ciphertext[..plaintext.Length], tag[..TAG_SIZE], associatedData);
        return true;
    }

    /// <summary>
    /// Stateless span-based AES-GCM decryption without intermediate payload copies.
    /// </summary>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-GCM");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM", key.Length * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length != TAG_SIZE)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        try
        {
            using var aesGcm = new System.Security.Cryptography.AesGcm(key, TAG_SIZE);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintextOut, associatedData);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }
        catch (CryptographicException)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }
    }
    /// <summary>
    /// Encrypts plaintext using AES-GCM.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (12 bytes). Default: auto-generated random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses zero nonce (dangerous - only for testing). Default: false.</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesGcmEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-GCM");

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-GCM deterministic mode is not permitted by the current security policy.");
        }

        // Generate random nonce if not provided and not in deterministic mode
        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            if (deterministicMode)
            {
                // Deterministic mode: use zero nonce (WARNING: dangerous for production)
                nonceArray = new byte[NONCE_SIZE];
            }
            else
            {
                // Secure default: auto-generate random nonce
                nonceArray = new byte[NONCE_SIZE];
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            nonceArray = nonce.ToArray();
        }

        ValidateParameters(key, nonceArray);
        effectivePolicy.ValidateKeySize("AES-GCM", key.Length * 8);

        // Allocate ciphertext buffer
        var ciphertext = new byte[plaintext.Length + TAG_SIZE];

        var ciphertextOnly = ciphertext.AsSpan(0, plaintext.Length);
        var tag = ciphertext.AsSpan(plaintext.Length, TAG_SIZE);

        using var aesGcm = new System.Security.Cryptography.AesGcm(key, TAG_SIZE);
        aesGcm.Encrypt(nonceArray, plaintext, ciphertextOnly, tag, associatedData);

        return new AesGcmEncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            TagSize = TAG_SIZE
        };
    }

    /// <summary>
    /// Decrypts ciphertext using AES-GCM.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (12 bytes).</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-GCM");

        if (ciphertext.Length < TAG_SIZE)
        {
            throw new ArgumentException($"Ciphertext must be at least {TAG_SIZE} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM", key.Length * 8);

        var plaintextLength = ciphertext.Length - TAG_SIZE;
        var plaintext = new byte[plaintextLength];

        var ciphertextOnly = ciphertext[..plaintextLength];
        var tag = ciphertext.Slice(plaintextLength, TAG_SIZE);

        try
        {
            using var aesGcm = new System.Security.Cryptography.AesGcm(key, TAG_SIZE);
            aesGcm.Decrypt(nonce, ciphertextOnly, tag, plaintext, associatedData);
            return plaintext;
        }
        catch (AuthenticationTagMismatchException)
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-GCM decryption failed: authentication tag mismatch.");
        }
        catch (CryptographicException)
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw;
        }
    }

    /// <summary>
    /// Validates AES-GCM parameters.
    /// </summary>
    private static void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                $"Key must be 16, 24, or 32 bytes (AES-128/192/256), but was {key.Length} bytes",
                nameof(key));
        }

        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException(
                $"Nonce must be {NONCE_SIZE} bytes, but was {nonce.Length} bytes",
                nameof(nonce));
        }
    }
#endif
}
