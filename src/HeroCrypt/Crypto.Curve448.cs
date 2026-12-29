using System.Runtime.CompilerServices;
using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Creates an RFC 7748 X448 (Curve448) key agreement builder.
    /// </summary>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Curve448Builder X448() => HeroCryptBuilder.X448();

    /// <summary>
    /// Creates an RFC 7748 X448 (Curve448) key agreement builder with an explicit security policy.
    /// </summary>
    /// <param name="policy">The security policy for cryptographic validation.</param>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Curve448Builder X448(SecurityPolicyOptions policy) => HeroCryptBuilder.X448(policy);

    /// <summary>
    /// Creates an RFC 7748 Curve448 (X448) key agreement builder.
    /// </summary>
    /// <returns>A <see cref="Curve448Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Curve448Builder Curve448() => HeroCryptBuilder.Curve448();

    /// <summary>
    /// Generates a new RFC 7748 X448 key pair.
    /// </summary>
    /// <returns>A tuple containing the 56-byte private key and 56-byte public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] PrivateKey, byte[] PublicKey) GenerateX448KeyPair()
    {
        var core = new Curve448Core();
        var privateKey = core.GeneratePrivateKey();
        var publicKey = core.DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derives the 56-byte X448 public key from a 56-byte private key.
    /// </summary>
    /// <param name="privateKey">The 56-byte X448 private key.</param>
    /// <returns>The derived 56-byte X448 public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] DeriveX448PublicKey(ReadOnlySpan<byte> privateKey)
        => new Curve448Core().DerivePublicKey(privateKey);

    /// <summary>
    /// Derives the 56-byte X448 public key into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="privateKey">The 56-byte X448 private key.</param>
    /// <param name="destination">The destination buffer (at least 56 bytes).</param>
    /// <returns><see langword="true"/> if the 56-byte public key was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDeriveX448PublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
        => Curve448Core.TryDerivePublicKey(privateKey, destination);

    /// <summary>
    /// Computes the 56-byte RFC 7748 X448 Diffie-Hellman shared secret.
    /// </summary>
    /// <param name="privateKey">The local 56-byte X448 private key.</param>
    /// <param name="remotePublicKey">The remote party's 56-byte X448 public key.</param>
    /// <returns>The 56-byte shared secret.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeX448SharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> remotePublicKey)
        => new Curve448Core().ComputeSharedSecret(privateKey, remotePublicKey);

    /// <summary>
    /// Computes the 56-byte RFC 7748 X448 Diffie-Hellman shared secret into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="privateKey">The local 56-byte X448 private key.</param>
    /// <param name="remotePublicKey">The remote party's 56-byte X448 public key.</param>
    /// <param name="destination">The destination buffer (at least 56 bytes).</param>
    /// <returns><see langword="true"/> if the 56-byte shared secret was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryComputeX448SharedSecret(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> remotePublicKey,
        Span<byte> destination)
        => Curve448Core.TryComputeSharedSecret(privateKey, remotePublicKey, destination);
}
