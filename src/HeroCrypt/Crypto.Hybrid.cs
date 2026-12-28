using System.Runtime.CompilerServices;
using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Creates an RFC 9180 HPKE (Hybrid Public Key Encryption) Base mode builder.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="HpkeBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HpkeBuilder Hpke(SecurityPolicyOptions? policy = null) => HeroCryptBuilder.Hpke(policy);

    /// <summary>
    /// Creates an ECIES (Elliptic Curve Integrated Encryption Scheme) builder for NIST P-256 and P-384.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="EciesBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static EciesBuilder Ecies(SecurityPolicyOptions? policy = null) => HeroCryptBuilder.Ecies(policy);
}
