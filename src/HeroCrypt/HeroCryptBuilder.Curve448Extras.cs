using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    /// <summary>
    /// Creates an X448 (Curve448) Diffie-Hellman key agreement builder (RFC 7748).
    /// </summary>
    /// <remarks>
    /// X448 provides ~224-bit security key agreement over Curve448-Goldilocks
    /// (<c>p = 2^448 - 2^224 - 1</c>) with 56-byte keys and constant-time scalar multiplication.
    /// </remarks>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    public static Curve448Builder X448() => Curve448Builder.Create();

    /// <summary>
    /// Creates an X448 (Curve448) Diffie-Hellman key agreement builder with an explicit security policy (RFC 7748).
    /// </summary>
    /// <param name="policy">The security policy for cryptographic validation.</param>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    public static Curve448Builder X448(SecurityPolicyOptions policy) => Curve448Builder.Create(policy);

    /// <summary>
    /// Creates a Curve448 (X448) Diffie-Hellman key agreement builder (RFC 7748).
    /// </summary>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    public static Curve448Builder Curve448() => Curve448Builder.Create();
}
