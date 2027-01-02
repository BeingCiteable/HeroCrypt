using System.Runtime.CompilerServices;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Encrypts plaintext using AES-GCM (NIST SP 800-38D) directly into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The 12-byte unique nonce (must never be reused with the same key).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesGcm(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce, associatedData);

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM (NIST SP 800-38D) directly into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">The 12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesGcm(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesGcm(plaintext, ciphertext, tag, key, nonce, associatedData);

    /// <summary>
    /// Imports and validates an AES-GCM (NIST SP 800-38D) key into a reusable, thread-safe handle for
    /// zero-allocation (0 B/op) repeated encryption and decryption on .NET 8+.
    /// </summary>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="tagSizeInBytes">The authentication tag size in bytes (12 to 16; default 16).</param>
    /// <param name="policy">Optional security policy options. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>A disposable <see cref="AesGcmKeyHandle"/> instance.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="tagSizeInBytes"/> is outside 12..16.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static AesGcmKeyHandle ImportAesGcmKeyHandle(
        ReadOnlySpan<byte> key,
        int tagSizeInBytes = CryptoAead.TagSize,
        SecurityPolicyOptions? policy = null)
        => AesGcmKeyHandle.ImportKey(key, tagSizeInBytes, policy);

    /// <summary>
    /// Encrypts plaintext using ChaCha20-Poly1305 (RFC 8439) into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 12-byte unique nonce (must never be reused with the same key).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when ChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptChaCha20Poly1305(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when ChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 12 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptChaCha20Poly1305(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptChaCha20Poly1305(plaintext, ciphertext, tag, key, nonce, associatedData);

    /// <summary>
    /// Encrypts plaintext using XChaCha20-Poly1305 into caller-provided buffers with zero heap allocations.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 24-byte unique extended nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when XChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 24 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptXChaCha20Poly1305(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptXChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if <paramref name="plaintext"/> is too small
    /// or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="SecurityPolicyException">Thrown when XChaCha20-Poly1305 is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes or <paramref name="nonce"/> is not 24 bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptXChaCha20Poly1305(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptXChaCha20Poly1305(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesGcmSiv(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAesGcmSiv(ciphertext, tag, plaintext, key, nonce, associatedData);

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM-SIV (RFC 8452) directly into a caller-provided buffer.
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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesGcmSiv(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesGcmSiv(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAscon128(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAscon128(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAscon128(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAscon128(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAscon128a(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAscon128a(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAscon128a(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAscon128a(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesEax(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = CryptoAead.TagSize)
        => CryptoAead.TryEncryptAesEax(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesEax(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesEax(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesOcb(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAesOcb(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesOcb(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesOcb(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesCcm(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = CryptoAead.TagSize)
        => CryptoAead.TryEncryptAesCcm(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesCcm(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesCcm(plaintext, ciphertext, tag, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryEncryptAesSiv(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryEncryptAesSiv(ciphertext, tag, plaintext, key, nonce, associatedData);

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecryptAesSiv(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
        => CryptoAead.TryDecryptAesSiv(plaintext, ciphertext, tag, key, nonce, associatedData);
}
