using HeroCrypt.Primitives.AesCcm;
using HeroCrypt.Primitives.AesEax;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.AesGcmSiv;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Primitives.Ascon;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Stateless, lock-free, zero-allocation authenticated encryption (AEAD) and BLAKE2b hashing operations
/// using <see cref="Span{T}"/> and <see cref="ReadOnlySpan{T}"/>.
/// </summary>
/// <remarks>
/// <para>
/// Designed for high-throughput hot paths where allocating builders, result wrappers, or intermediate
/// byte arrays is undesirable. Every operation enforces <see cref="SecurityPolicy.CurrentPolicy"/>.
/// </para>
/// <para>
/// <b>Return Value &amp; Exception Semantics:</b>
/// <list type="bullet">
///   <item>Policy violations throw <see cref="SecurityPolicyException"/>.</item>
///   <item>Invalid key, nonce, salt, personalization, or output length parameters throw <see cref="ArgumentException"/>.</item>
///   <item>Insufficient destination buffer length or authentication tag mismatch returns <c>false</c>. On decryption authentication failure, the plaintext destination slice is securely zeroed.</item>
/// </list>
/// </para>
/// </remarks>
public static class CryptoAead
{
    /// <summary>
    /// Authentication tag size in bytes for ChaCha20-Poly1305, XChaCha20-Poly1305, and AES-GCM (16 bytes).
    /// </summary>
    public const int TagSize = 16;

    /// <summary>
    /// Key size in bytes for ChaCha20-Poly1305 and XChaCha20-Poly1305 (32 bytes).
    /// </summary>
    public const int ChaChaKeySize = 32;

    /// <summary>
    /// Nonce size in bytes for ChaCha20-Poly1305 and AES-GCM (12 bytes).
    /// </summary>
    public const int NonceSize = 12;

    /// <summary>
    /// Extended nonce size in bytes for XChaCha20-Poly1305 (24 bytes).
    /// </summary>
    public const int XChaChaNonceSize = 24;

    /// <summary>
    /// Key size in bytes for Ascon-128 and Ascon-128a (16 bytes).
    /// </summary>
    public const int AsconKeySize = 16;

    /// <summary>
    /// Nonce size in bytes for Ascon-128 and Ascon-128a (16 bytes).
    /// </summary>
    public const int AsconNonceSize = 16;

    /// <summary>
    /// Default nonce size in bytes for AES-EAX (16 bytes).
    /// </summary>
    public const int AesEaxDefaultNonceSize = 16;

    /// <summary>
    /// Default nonce size in bytes for AES-OCB (12 bytes; valid range 1-15 bytes).
    /// </summary>
    public const int AesOcbDefaultNonceSize = 12;

    /// <summary>
    /// Default nonce size in bytes for AES-CCM (13 bytes; valid range 7-13 bytes).
    /// </summary>
    public const int AesCcmDefaultNonceSize = 13;

    /// <summary>
    /// Default nonce size in bytes for AES-SIV (16 bytes; any length including empty is permitted).
    /// </summary>
    public const int AesSivDefaultNonceSize = 16;

    /// <summary>
    /// Default BLAKE2b digest size in bytes (64 bytes).
    /// </summary>
    public const int Blake2bDefaultHashSize = 64;

    /// <summary>
    /// Encrypts plaintext using ChaCha20-Poly1305 (RFC 8439) into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 12-byte unique nonce (must never be reused with the same key).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><c>true</c> if encryption succeeded; <c>false</c> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when ChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryEncryptChaCha20Poly1305(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return ChaCha20Poly1305Core.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using ChaCha20-Poly1305 (RFC 8439) into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <c>true</c> if authentication succeeded and plaintext was written; <c>false</c> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when ChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryDecryptChaCha20Poly1305(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return ChaCha20Poly1305Core.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using XChaCha20-Poly1305 into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 24-byte unique extended nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><c>true</c> if encryption succeeded; <c>false</c> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when XChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 24 bytes.</exception>
    public static bool TryEncryptXChaCha20Poly1305(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return XChaCha20Poly1305Core.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using XChaCha20-Poly1305 into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 24-byte extended nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <c>true</c> if authentication succeeded and plaintext was written; <c>false</c> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when XChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 24 bytes.</exception>
    public static bool TryDecryptXChaCha20Poly1305(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return XChaCha20Poly1305Core.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM (NIST SP 800-38D) directly into caller-provided buffers without intermediate payload copies.
    /// Supported across all target frameworks (.NET Standard 2.0/2.1 via constant-time pure-managed AES-GCM, .NET 8.0–11.0 via hardware-accelerated BCL AES-GCM).
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The 12-byte unique nonce (must never be reused with the same key).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><c>true</c> if encryption succeeded; <c>false</c> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryEncryptAesGcm(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesGcmCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM (NIST SP 800-38D) directly into a caller-provided buffer without intermediate payload copies.
    /// Supported across all target frameworks (.NET Standard 2.0/2.1 via constant-time pure-managed AES-GCM, .NET 8.0–11.0 via hardware-accelerated BCL AES-GCM).
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The 12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <c>true</c> if authentication succeeded and plaintext was written; <c>false</c> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryDecryptAesGcm(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesGcmCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM-SIV (RFC 8452) directly into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 16-byte (AES-128) or 32-byte (AES-256) encryption key.</param>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM-SIV or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16 or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryEncryptAesGcmSiv(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesGcmSivCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM-SIV (RFC 8452) into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 16-byte (AES-128) or 32-byte (AES-256) encryption key.</param>
    /// <param name="nonce">The 12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM-SIV or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16 or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    public static bool TryDecryptAesGcmSiv(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesGcmSivCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using Ascon-128 (v1.2) into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <param name="nonce">The 16-byte unique nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when Ascon-128 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> or <paramref name="nonce"/> is not 16 bytes.</exception>
    public static bool TryEncryptAscon128(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AsconCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, AsconVariant.Ascon128);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using Ascon-128 (v1.2) into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <param name="nonce">The 16-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when Ascon-128 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> or <paramref name="nonce"/> is not 16 bytes.</exception>
    public static bool TryDecryptAscon128(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AsconCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, AsconVariant.Ascon128);
    }

    /// <summary>
    /// Encrypts plaintext using Ascon-128a (v1.2) into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <param name="nonce">The 16-byte unique nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when Ascon-128a is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> or <paramref name="nonce"/> is not 16 bytes.</exception>
    public static bool TryEncryptAscon128a(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AsconCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, AsconVariant.Ascon128a);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using Ascon-128a (v1.2) into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <param name="nonce">The 16-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when Ascon-128a is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> or <paramref name="nonce"/> is not 16 bytes.</exception>
    public static bool TryDecryptAscon128a(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AsconCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, AsconVariant.Ascon128a);
    }

    /// <summary>
    /// Encrypts plaintext using AES-EAX (Bellare-Rogaway-Wagner) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the authentication tag (must be at least <paramref name="tagSize"/> bytes).</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The non-empty unique nonce (16 bytes recommended).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="tagSize">Authentication tag length in bytes (1-16, default 16).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-EAX or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is invalid or <paramref name="nonce"/> is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="tagSize"/> is outside 1..16.</exception>
    public static bool TryEncryptAesEax(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = TagSize)
    {
        return AesEaxCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-EAX (Bellare-Rogaway-Wagner) into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The authentication tag (1-16 bytes).</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The non-empty nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-EAX or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is invalid or <paramref name="nonce"/> is empty.</exception>
    public static bool TryDecryptAesEax(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesEaxCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-OCB (RFC 7253) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The unique nonce (1-15 bytes, 12 bytes recommended).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-OCB or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is outside 1..15 bytes.</exception>
    public static bool TryEncryptAesOcb(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesOcbCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-OCB (RFC 7253) into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The nonce used during encryption (1-15 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-OCB or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is outside 1..15 bytes.</exception>
    public static bool TryDecryptAesOcb(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesOcbCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-CCM (RFC 3610 / NIST SP 800-38C) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the authentication tag (must be at least <paramref name="tagSize"/> bytes).</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The unique nonce (7-13 bytes, 13 bytes recommended).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="tagSize">Authentication tag length in bytes (even values 4, 6, 8, 10, 12, 14, or 16; default 16).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-CCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/>, <paramref name="nonce"/>, <paramref name="tagSize"/>, or <paramref name="plaintext"/> length is invalid.</exception>
    public static bool TryEncryptAesCcm(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = TagSize)
    {
        return AesCcmCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-CCM (RFC 3610 / NIST SP 800-38C) into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The authentication tag (4, 6, 8, 10, 12, 14, or 16 bytes).</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The nonce used during encryption (7-13 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-CCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/>, <paramref name="nonce"/>, or <paramref name="ciphertext"/> length is invalid.</exception>
    public static bool TryDecryptAesCcm(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesCcmCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-SIV (RFC 5297) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext excluding the SIV (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte Synthetic IV (SIV), acting as the authentication tag and CTR initialization vector.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The doubled AES-SIV key (32 bytes for AES-SIV-128, 48 bytes for AES-SIV-192, or 64 bytes for AES-SIV-256).</param>
    /// <param name="nonce">Optional nonce of any length (authenticated in S2V after <paramref name="associatedData"/>; omit or pass empty for deterministic RFC 5297 mode).</param>
    /// <param name="associatedData">Optional single additional authenticated data (AAD) component.</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-SIV or the effective key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32, 48, or 64 bytes.</exception>
    public static bool TryEncryptAesSiv(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesSivCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-SIV (RFC 5297) into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the 16-byte SIV).</param>
    /// <param name="tag">The 16-byte Synthetic IV (SIV) acting as the authentication tag and CTR initialization vector.</param>
    /// <param name="key">The doubled AES-SIV key (32 bytes for AES-SIV-128, 48 bytes for AES-SIV-192, or 64 bytes for AES-SIV-256).</param>
    /// <param name="nonce">Optional nonce used during encryption (omit or pass empty for deterministic RFC 5297 mode).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-SIV or the effective key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32, 48, or 64 bytes.</exception>
    public static bool TryDecryptAesSiv(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        return AesSivCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Computes a BLAKE2b hash (RFC 7693) directly into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The destination buffer to receive the hash digest.</param>
    /// <param name="bytesWritten">
    /// When this method returns, contains the number of bytes written to <paramref name="destination"/>,
    /// or <c>0</c> if <paramref name="destination"/> is smaller than <paramref name="outputLength"/>.
    /// </param>
    /// <param name="outputLength">The desired digest length in bytes (1-64, default: 64).</param>
    /// <param name="key">Optional key for keyed hashing / MAC mode (0-64 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 16 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 16 bytes).</param>
    /// <returns><c>true</c> if the digest was written to <paramref name="destination"/>; <c>false</c> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when BLAKE2b is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="outputLength"/>, <paramref name="key"/>, <paramref name="salt"/>, or <paramref name="personalization"/> is invalid.</exception>
    public static bool TryComputeBlake2b(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = Blake2bDefaultHashSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default)
    {
        return Blake2bCore.TryComputeHashStatic(
            data,
            destination,
            out bytesWritten,
            outputLength,
            key,
            salt,
            personalization);
    }
}
