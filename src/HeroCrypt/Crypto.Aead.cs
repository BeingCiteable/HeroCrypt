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
    /// <exception cref="PlatformNotSupportedException">Thrown on .NET Standard 2.0/2.1 where BCL AES-GCM is unavailable.</exception>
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
    /// <exception cref="PlatformNotSupportedException">Thrown on .NET Standard 2.0/2.1 where BCL AES-GCM is unavailable.</exception>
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
}
