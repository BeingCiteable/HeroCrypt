using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    /// <summary>
    /// Creates an RFC 9180 HPKE (Hybrid Public Key Encryption) Base mode builder.
    /// </summary>
    /// <remarks>
    /// Supports <c>DHKEM(X25519, HKDF-SHA256)</c> and <c>DHKEM(P-256, HKDF-SHA256)</c> with
    /// <c>HKDF-SHA256</c> and <c>ChaCha20-Poly1305</c>, <c>AES-128-GCM</c>, or <c>AES-256-GCM</c>.
    /// <c>X25519 + ChaCha20-Poly1305</c> works on all target frameworks including .NET Standard 2.0/2.1.
    /// </remarks>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="HpkeBuilder"/> instance.</returns>
    public static HpkeBuilder Hpke(SecurityPolicyOptions? policy = null) => HpkeBuilder.Create(policy);

    /// <summary>
    /// Creates an ECIES (Elliptic Curve Integrated Encryption Scheme) builder for NIST P-256 and P-384.
    /// </summary>
    /// <remarks>
    /// Combines ephemeral ECDH (<c>P-256</c> + <c>HKDF-SHA256</c> or <c>P-384</c> + <c>HKDF-SHA384</c>)
    /// with <c>AES-256-GCM</c> and strict uncompressed SEC1 on-curve point validation.
    /// Requires .NET 8.0 or later.
    /// </remarks>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="EciesBuilder"/> instance.</returns>
    public static EciesBuilder Ecies(SecurityPolicyOptions? policy = null) => EciesBuilder.Create(policy);
}
