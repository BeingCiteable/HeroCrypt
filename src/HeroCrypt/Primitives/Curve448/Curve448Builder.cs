using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Curve448;

/// <summary>
/// Fluent builder for Curve448 (X448) key agreement operations according to RFC 7748.
/// </summary>
/// <remarks>
/// X448 provides ~224-bit security elliptic curve Diffie-Hellman (ECDH) over Curve448-Goldilocks
/// (<c>p = 2^448 - 2^224 - 1</c>) with 56-byte keys and constant-time scalar multiplication.
/// </remarks>
/// <example>
/// <code>
/// // Generate a key pair
/// using var builder = Curve448Builder.Create();
/// var (privateKey, publicKey) = builder.GenerateKeyPair();
///
/// // Compute shared secret (Alice's side)
/// using var aliceBuilder = Curve448Builder.Create()
///     .WithPrivateKey(alicePrivateKey)
///     .WithRemotePublicKey(bobPublicKey);
/// var aliceSharedSecret = aliceBuilder.ComputeSharedSecret();
/// </code>
/// </example>
public sealed class Curve448Builder : IDisposable
{
    /// <summary>
    /// Size of X448 keys and shared secrets in bytes (56 bytes).
    /// </summary>
    public const int KeySize = Curve448Core.KeySize;

    private Curve448Core core;
    private byte[]? privateKey;
    private byte[]? remotePublicKey;
    private bool disposed;

    private Curve448Builder(SecurityPolicyOptions? policy = null)
    {
        core = new Curve448Core(policy);
    }

    /// <summary>
    /// Creates a new Curve448 (X448) builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static Curve448Builder Create() => new();

    /// <summary>
    /// Creates a new Curve448 (X448) builder instance with an explicit security policy.
    /// </summary>
    /// <param name="policy">The security policy for cryptographic validation.</param>
    /// <returns>A new builder instance.</returns>
    public static Curve448Builder Create(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfNull(policy);
        return new Curve448Builder(policy);
    }

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="policy">The security policy to use.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Curve448Builder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(policy);
        core = new Curve448Core(policy);
        return this;
    }

    /// <summary>
    /// Sets the local private key for key agreement or public key derivation.
    /// </summary>
    /// <param name="privateKey">The 56-byte private key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="privateKey"/> is null.</exception>
    /// <exception cref="ArgumentException">If <paramref name="privateKey"/> is not 56 bytes.</exception>
    public Curve448Builder WithPrivateKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        return WithPrivateKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Sets the local private key for key agreement or public key derivation.
    /// </summary>
    /// <param name="privateKey">The 56-byte private key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">If <paramref name="privateKey"/> is not 56 bytes.</exception>
    public Curve448Builder WithPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (privateKey.Length != KeySize)
        {
            throw new ArgumentException($"Private key must be {KeySize} bytes, but was {privateKey.Length} bytes.", nameof(privateKey));
        }

        ClearPrivateKey();
        this.privateKey = privateKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the remote party's public key for key agreement.
    /// </summary>
    /// <param name="remotePublicKey">The 56-byte remote public key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="remotePublicKey"/> is null.</exception>
    /// <exception cref="ArgumentException">If <paramref name="remotePublicKey"/> is not 56 bytes.</exception>
    public Curve448Builder WithRemotePublicKey(byte[] remotePublicKey)
    {
        ArgumentHelper.ThrowIfNull(remotePublicKey);
        return WithRemotePublicKey(remotePublicKey.AsSpan());
    }

    /// <summary>
    /// Sets the remote party's public key for key agreement.
    /// </summary>
    /// <param name="remotePublicKey">The 56-byte remote public key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">If <paramref name="remotePublicKey"/> is not 56 bytes.</exception>
    public Curve448Builder WithRemotePublicKey(ReadOnlySpan<byte> remotePublicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (remotePublicKey.Length != KeySize)
        {
            throw new ArgumentException($"Remote public key must be {KeySize} bytes, but was {remotePublicKey.Length} bytes.", nameof(remotePublicKey));
        }

        ClearRemotePublicKey();
        this.remotePublicKey = remotePublicKey.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a new X448 key pair.
    /// </summary>
    /// <returns>A tuple containing the 56-byte private key and 56-byte public key.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        var priv = core.GeneratePrivateKey();
        var pub = core.DerivePublicKey(priv);
        return (priv, pub);
    }

    /// <summary>
    /// Derives the 56-byte public key from the configured private key.
    /// </summary>
    /// <returns>The 56-byte public key.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If no private key has been set.</exception>
    public byte[] DerivePublicKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return core.DerivePublicKey(privateKey!);
    }

    /// <summary>
    /// Computes the 56-byte X448 shared secret using the configured local private key and remote public key.
    /// </summary>
    /// <returns>The 56-byte shared secret.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If private key or remote public key has not been set.</exception>
    public byte[] ComputeSharedSecret()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        ValidateRemotePublicKey();
        return core.ComputeSharedSecret(privateKey!, remotePublicKey!);
    }

    private void ValidatePrivateKey()
    {
        if (privateKey == null)
        {
            throw new InvalidOperationException("Private key has not been set. Use WithPrivateKey() first.");
        }
    }

    private void ValidateRemotePublicKey()
    {
        if (remotePublicKey == null)
        {
            throw new InvalidOperationException("Remote public key has not been set. Use WithRemotePublicKey() first.");
        }
    }

    private void ClearPrivateKey()
    {
        if (privateKey != null)
        {
            SecureMemoryOperations.SecureClear(privateKey);
            privateKey = null;
        }
    }

    private void ClearRemotePublicKey()
    {
        if (remotePublicKey != null)
        {
            SecureMemoryOperations.SecureClear(remotePublicKey);
            remotePublicKey = null;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            ClearPrivateKey();
            ClearRemotePublicKey();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
