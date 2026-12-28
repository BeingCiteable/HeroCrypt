using HeroCrypt.Primitives.AesEax;
using HeroCrypt.Primitives.AesGcmSiv;
using HeroCrypt.Primitives.Ascon;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    /// <summary>
    /// Creates an AES-GCM-SIV AEAD cipher builder (RFC 8452).
    /// </summary>
    /// <remarks>
    /// AES-GCM-SIV provides nonce-misuse-resistant authenticated encryption with
    /// 128-bit or 256-bit keys, 96-bit nonces, and 128-bit authentication tags.
    /// </remarks>
    /// <returns>An AES-GCM-SIV builder instance.</returns>
    public static AesGcmSivBuilder AesGcmSiv() => AesGcmSivBuilder.Create();

    /// <summary>
    /// Creates an Ascon lightweight AEAD cipher builder (Ascon-128 and Ascon-128a, v1.2).
    /// </summary>
    /// <remarks>
    /// Ascon is the NIST Lightweight Cryptography standard winner, designed for
    /// constrained environments and high-efficiency software implementations.
    /// Uses a 128-bit key, 128-bit nonce, and 128-bit authentication tag.
    /// </remarks>
    /// <returns>An Ascon builder instance.</returns>
    public static AsconBuilder Ascon() => AsconBuilder.Create();

    /// <summary>
    /// Creates an AES-EAX AEAD cipher builder (Bellare-Rogaway-Wagner).
    /// </summary>
    /// <remarks>
    /// AES-EAX is a two-pass provably secure AEAD mode supporting 128/192/256-bit keys,
    /// variable-length nonces, and configurable authentication tag sizes (1-16 bytes).
    /// </remarks>
    /// <returns>An AES-EAX builder instance.</returns>
    public static AesEaxBuilder AesEax() => AesEaxBuilder.Create();
}
