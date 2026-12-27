using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hybrid;

/// <summary>
/// Fluent builder for X-Wing hybrid post-quantum key encapsulation (X25519 + ML-KEM-768)
/// across all target frameworks and operating systems.
/// </summary>
public sealed class XWingBuilder : IDisposable
{
    private readonly XWingCore core;
    private XWingCombinerMode combinerMode = XWingCombinerMode.Auto;
    private byte[]? publicKey;
    private XWingCore.XWingKeyPair? keyPair;
    private bool disposed;

    /// <summary>
    /// Creates a new <see cref="XWingBuilder"/> instance.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>A new <see cref="XWingBuilder"/>.</returns>
    public static XWingBuilder Create(SecurityPolicyOptions? policy = null)
    {
        return new XWingBuilder(new XWingCore(policy));
    }

    private XWingBuilder(XWingCore core)
    {
        this.core = core;
    }

    /// <summary>
    /// Sets the combiner mode used for key expansion and shared secret derivation.
    /// </summary>
    /// <param name="mode">The desired combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public XWingBuilder WithCombinerMode(XWingCombinerMode mode)
    {
        ThrowIfDisposed();
        combinerMode = mode;
        return this;
    }

    /// <summary>
    /// Sets the recipient's 1216-byte raw X-Wing public key for encapsulation (defensively copied).
    /// </summary>
    /// <param name="publicKey">The 1216-byte X-Wing public key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public XWingBuilder WithPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ThrowIfDisposed();
        if (publicKey.Length != XWingCore.PublicKeySize)
        {
            throw new ArgumentException($"X-Wing public key must be exactly {XWingCore.PublicKeySize} bytes.", nameof(publicKey));
        }

        ClearPublicKey();
        this.publicKey = publicKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the recipient's PEM-encoded X-Wing public key (<c>XWING PUBLIC KEY</c>) for encapsulation.
    /// </summary>
    /// <param name="publicKeyPem">The PEM-encoded X-Wing public key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public XWingBuilder WithPublicKey(string publicKeyPem)
    {
        ThrowIfDisposed();
        var raw = XWingCore.ImportPublicKeyPem(publicKeyPem);
        ClearPublicKey();
        publicKey = raw;
        return this;
    }

    /// <summary>
    /// Sets an existing X-Wing key pair for decapsulation.
    /// </summary>
    /// <param name="keyPair">An existing X-Wing key pair.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public XWingBuilder WithKeyPair(XWingCore.XWingKeyPair keyPair)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(keyPair);

        this.keyPair = keyPair;
        return this;
    }

    /// <summary>
    /// Generates a new random X-Wing key pair using the configured combiner mode.
    /// </summary>
    /// <returns>A disposable <see cref="XWingCore.XWingKeyPair"/>.</returns>
    public XWingCore.XWingKeyPair GenerateKeyPair()
    {
        ThrowIfDisposed();
        return core.GenerateKeyPair(combinerMode);
    }

    /// <summary>
    /// Imports an X-Wing key pair from a 32-byte seed using the configured combiner mode.
    /// </summary>
    /// <param name="seed">The 32-byte X-Wing seed.</param>
    /// <returns>A disposable <see cref="XWingCore.XWingKeyPair"/>.</returns>
    public XWingCore.XWingKeyPair ImportSeed(ReadOnlySpan<byte> seed)
    {
        ThrowIfDisposed();
        return core.ImportSeed(seed, combinerMode);
    }

    /// <summary>
    /// Encapsulates a hybrid shared secret using the configured recipient public key.
    /// </summary>
    /// <returns>A disposable <see cref="XWingCore.XWingEncapsulationResult"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no recipient public key is configured.</exception>
    public XWingCore.XWingEncapsulationResult Encapsulate()
    {
        ThrowIfDisposed();
        if (publicKey == null)
        {
            throw new InvalidOperationException("Public key must be set before encapsulation. Use WithPublicKey().");
        }

        return core.Encapsulate(publicKey, combinerMode);
    }

    /// <summary>
    /// Decapsulates a 1120-byte X-Wing ciphertext using the configured key pair.
    /// </summary>
    /// <param name="ciphertext">The 1120-byte X-Wing ciphertext.</param>
    /// <returns>The 32-byte combined shared secret.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no key pair is configured.</exception>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        ThrowIfDisposed();
        if (keyPair == null)
        {
            throw new InvalidOperationException("Key pair must be set before decapsulation. Use WithKeyPair().");
        }

        return keyPair.Decapsulate(ciphertext);
    }

    /// <summary>
    /// Disposes the builder and clears copied key material. Does not dispose externally provided key pairs.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            ClearPublicKey();
            keyPair = null;
            disposed = true;
        }
    }

    private void ClearPublicKey()
    {
        if (publicKey != null)
        {
            SecureMemoryOperations.SecureClear(publicKey);
            publicKey = null;
        }
    }

    private void ThrowIfDisposed()
    {
        PqcPemHelper.ThrowIfDisposed(disposed, this);
    }
}
