using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Protocols.MessageExchange;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    // ═══════════════════════════════════════════════════════════════════════════
    // Hybrid Post-Quantum Cryptography (X-Wing KEM & Hybrid PQC Encryption)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Creates an X-Wing hybrid post-quantum KEM builder combining X25519 and ML-KEM-768
    /// per IETF <c>draft-connolly-cfrg-xwing-kem</c>.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="XWingBuilder"/> instance.</returns>
    public static XWingBuilder XWing(SecurityPolicyOptions? policy = null) => XWingBuilder.Create(policy);

    /// <summary>
    /// Starts building a hybrid classical + post-quantum authenticated encryption operation
    /// using X-Wing (X25519 + ML-KEM-768) paired with an AEAD cipher (AES-256-GCM, ChaCha20-Poly1305, or XChaCha20-Poly1305).
    /// </summary>
    /// <returns>A new <see cref="HybridPqcEncryptionBuilder"/> instance.</returns>
    public static HybridPqcEncryptionBuilder HybridPqc() => new();
}
