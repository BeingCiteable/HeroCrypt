using HeroCrypt.Primitives.Bcrypt;
using HeroCrypt.Primitives.Ed448;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    /// <summary>
    /// Creates an OpenBSD bcrypt password hashing and verification builder.
    /// </summary>
    /// <remarks>
    /// Uses OpenBSD Eksblowfish (<c>$2b$</c> default on hash; verifies <c>$2a$</c>, <c>$2b$</c>, and <c>$2y$</c>)
    /// with 16-byte salts, configurable cost factors (4–31), and constant-time verification.
    /// </remarks>
    /// <returns>A bcrypt builder instance.</returns>
    public static BcryptBuilder Bcrypt() => BcryptBuilder.Create();

    /// <summary>
    /// Creates an Ed448 digital signature builder (RFC 8032 §5.2).
    /// </summary>
    /// <remarks>
    /// Ed448 provides deterministic 224-bit security digital signatures over Edwards448-Goldilocks
    /// with optional domain separation contexts (0–255 bytes) and RFC 8410 DER PKCS#8/SPKI key support.
    /// </remarks>
    /// <returns>An Ed448 builder instance.</returns>
    public static Ed448Builder Ed448() => Ed448Builder.Create();
}
