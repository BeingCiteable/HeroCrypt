using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.ChaCha20;
using HeroCrypt.Primitives.Poly1305;
#if NETSTANDARD2_0
using HeroCrypt.Polyfills;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.ChaCha20Poly1305;

/// <summary>
/// Result of a ChaCha20-Poly1305 encryption operation.
/// </summary>
public readonly struct ChaCha20Poly1305EncryptionResult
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
/// ChaCha20-Poly1305 AEAD implementation according to RFC 8439
/// Provides authenticated encryption with associated data
/// </summary>
internal sealed class ChaCha20Poly1305Core
{
    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    internal const int KEY_SIZE = 32;
    internal const int NONCE_SIZE = 12;
    internal const int TAG_SIZE = 16;

    /// <summary>
    /// Initializes a ChaCha20Poly1305Core with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; resolves the current policy at operation time when omitted.</param>
    public ChaCha20Poly1305Core(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using ChaCha20-Poly1305 into caller-provided spans with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">32-byte key.</param>
    /// <param name="nonce">12-byte nonce.</param>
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
    /// Decrypts and authenticates ciphertext using ChaCha20-Poly1305 into a caller-provided span with zero heap allocations.
    /// On authentication failure, <paramref name="plaintext"/> is cleared and <c>false</c> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">16-byte authentication tag.</param>
    /// <param name="key">32-byte key.</param>
    /// <param name="nonce">12-byte nonce.</param>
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
    /// Stateless zero-allocation ChaCha20-Poly1305 encryption.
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
        effectivePolicy.ValidateSymmetric("CHACHA20-POLY1305");
        return TryEncryptUnvalidated(ciphertext, tag, plaintext, key, nonce, associatedData, effectivePolicy);
    }

    /// <summary>
    /// Stateless zero-allocation ChaCha20-Poly1305 decryption.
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
        effectivePolicy.ValidateSymmetric("CHACHA20-POLY1305");
        return TryDecryptUnvalidated(plaintext, ciphertext, tag, key, nonce, associatedData, effectivePolicy);
    }

    /// <summary>
    /// Internal zero-allocation ChaCha20-Poly1305 encryption assuming the caller already validated the symmetric AEAD policy.
    /// </summary>
    internal static bool TryEncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        SecurityPolicyOptions effectivePolicy)
    {
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }

        if (ciphertext.Length < plaintext.Length || tag.Length < TAG_SIZE)
        {
            return false;
        }

        var ciphertextOut = ciphertext[..plaintext.Length];
        var tagOut = tag[..TAG_SIZE];

        // Derive the RFC 8439 Poly1305 one-time key from ChaCha20 block 0 (first 32 bytes of 64-byte block).
        Span<byte> poly1305KeyBlock = stackalloc byte[ChaCha20Core.BLOCK_SIZE];
        try
        {
            ChaCha20Core.GenerateBlock(poly1305KeyBlock, key, nonce, counter: 0);
            var poly1305Key = poly1305KeyBlock[..Poly1305Core.KEY_SIZE];

            // Encrypt plaintext using ChaCha20 with counter = 1.
            ChaCha20Core.TransformStatic(ciphertextOut, plaintext, key, nonce, counter: 1);

            // Compute authentication tag using streaming Poly1305Accumulator (zero heap allocation).
            ComputeTagStatic(tagOut, associatedData, ciphertextOut, poly1305Key, effectivePolicy);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(poly1305KeyBlock);
        }
    }

    /// <summary>
    /// Internal zero-allocation ChaCha20-Poly1305 decryption assuming the caller already validated the symmetric AEAD policy.
    /// </summary>
    internal static bool TryDecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        SecurityPolicyOptions effectivePolicy)
    {
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }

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

        // Derive the RFC 8439 Poly1305 one-time key from ChaCha20 block 0.
        Span<byte> poly1305KeyBlock = stackalloc byte[ChaCha20Core.BLOCK_SIZE];
        Span<byte> expectedTag = stackalloc byte[TAG_SIZE];
        try
        {
            ChaCha20Core.GenerateBlock(poly1305KeyBlock, key, nonce, counter: 0);
            var poly1305Key = poly1305KeyBlock[..Poly1305Core.KEY_SIZE];

            // Authenticate before decrypting.
            ComputeTagStatic(expectedTag, associatedData, ciphertext, poly1305Key, effectivePolicy);
            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag))
            {
                SecureMemoryOperations.SecureClear(plaintextOut);
                return false;
            }

            ChaCha20Core.TransformStatic(plaintextOut, ciphertext, key, nonce, counter: 1);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(poly1305KeyBlock);
        }
    }

    /// <summary>
    /// Encrypts plaintext using ChaCha20-Poly1305.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">32-byte key.</param>
    /// <param name="nonce">Nonce (12 bytes). Default: auto-generated random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses zero nonce (dangerous - only for testing). Default: false.</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public ChaCha20Poly1305EncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("CHACHA20-POLY1305");

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "ChaCha20-Poly1305 deterministic mode is not permitted by the current security policy.");
        }

        // Validate key
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes, but was {key.Length} bytes", nameof(key));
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
            if (nonce.Length != NONCE_SIZE)
            {
                throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
            }
            nonceArray = nonce.ToArray();
        }

        // Allocate ciphertext buffer
        var ciphertext = new byte[plaintext.Length + TAG_SIZE];
        var ciphertextWithoutTag = ciphertext.AsSpan(0, plaintext.Length);
        var tag = ciphertext.AsSpan(plaintext.Length, TAG_SIZE);

        TryEncryptUnvalidated(ciphertextWithoutTag, tag, plaintext, key, nonceArray, associatedData, effectivePolicy);

        return new ChaCha20Poly1305EncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            TagSize = TAG_SIZE
        };
    }

    /// <summary>
    /// Decrypts ciphertext using ChaCha20-Poly1305.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including authentication tag.</param>
    /// <param name="key">32-byte key.</param>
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
        effectivePolicy.ValidateSymmetric("CHACHA20-POLY1305");

        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }
        if (ciphertext.Length < TAG_SIZE)
        {
            throw new ArgumentException($"Ciphertext must be at least {TAG_SIZE} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        var ciphertextLength = ciphertext.Length - TAG_SIZE;
        var ciphertextWithoutTag = ciphertext[..ciphertextLength];
        var receivedTag = ciphertext.Slice(ciphertextLength, TAG_SIZE);

        // Derive the RFC 8439 Poly1305 one-time key from ChaCha20 block 0.
        Span<byte> poly1305KeyBlock = stackalloc byte[ChaCha20Core.BLOCK_SIZE];
        Span<byte> expectedTag = stackalloc byte[TAG_SIZE];
        try
        {
            ChaCha20Core.GenerateBlock(poly1305KeyBlock, key, nonce, counter: 0);
            var poly1305Key = poly1305KeyBlock[..Poly1305Core.KEY_SIZE];

            // Verify the authentication tag before decrypting.
            ComputeTagStatic(expectedTag, associatedData, ciphertextWithoutTag, poly1305Key, effectivePolicy);
            if (!SecureMemoryOperations.ConstantTimeEquals(receivedTag, expectedTag))
            {
                throw new CryptographicException("ChaCha20-Poly1305 decryption failed: authentication tag mismatch.");
            }

            // Allocate plaintext only after authenticating the untrusted ciphertext.
            // A forged tag must not force a message-sized plaintext allocation.
            var plaintext = new byte[ciphertextLength];
            ChaCha20Core.TransformStatic(plaintext, ciphertextWithoutTag, key, nonce, counter: 1);
            return plaintext;
        }
        finally
        {
            // Best-effort cleanup also runs on authentication or cipher failures.
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(poly1305KeyBlock);
        }
    }

    /// <summary>
    /// Computes the Poly1305 authentication tag without heap allocations.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeTagStatic(Span<byte> tag, ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> poly1305Key, SecurityPolicyOptions effectivePolicy)
    {
        Poly1305Core.ComputeAeadMacStatic(tag, associatedData, ciphertext, poly1305Key, effectivePolicy);
    }
}
