using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.MLKem;

/// <summary>
/// Fluent builder for ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism) operations.
/// Provides an intuitive API for quantum-resistant key encapsulation across all target frameworks.
/// </summary>
public class MLKemBuilder : IDisposable
{
    private readonly MLKemCore core;
    private MLKemCore.SecurityLevel securityLevel = MLKemCore.SecurityLevel.MLKem768;
    private bool securityLevelExplicitlySet;
    private string? publicKeyPem;
    private byte[]? encapsulationKey;
    private MLKemCore.MLKemKeyPair? keyPair;
    private bool disposed;

    /// <summary>
    /// Creates a new ML-KEM builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static MLKemBuilder Create()
    {
        return new MLKemBuilder(new MLKemCore());
    }

    private MLKemBuilder(MLKemCore core)
    {
        this.core = core;
    }

    /// <summary>
    /// Sets the security level for key generation and, when explicitly configured, enforces it during encapsulation.
    /// </summary>
    /// <param name="level">The desired security level (default: MLKem768).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLKemBuilder WithSecurityLevel(MLKemCore.SecurityLevel level)
    {
        ThrowIfDisposed();
        securityLevel = level;
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the security level based on required post-quantum security bits.
    /// </summary>
    /// <param name="securityBits">Required security bits (128, 192, or 256).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLKemBuilder WithSecurityBits(int securityBits)
    {
        ThrowIfDisposed();
        securityLevel = MLKemCore.GetRecommendedLevel(securityBits);
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the public key in SubjectPublicKeyInfo PEM format for encapsulation operations.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="publicKeyPem"/> is null.</exception>
    public MLKemBuilder WithPublicKey(string publicKeyPem)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(publicKeyPem);

        ClearEncapsulationKey();
        this.publicKeyPem = publicKeyPem;
        return this;
    }

    /// <summary>
    /// Sets a raw FIPS 203 encapsulation (public) key for encapsulation operations.
    /// </summary>
    /// <param name="encapsulationKey">The raw encapsulation key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLKemBuilder WithEncapsulationKey(ReadOnlySpan<byte> encapsulationKey)
    {
        ThrowIfDisposed();
        ClearEncapsulationKey();
        publicKeyPem = null;
        this.encapsulationKey = encapsulationKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets an existing key pair for decapsulation operations.
    /// </summary>
    /// <param name="keyPair">An existing ML-KEM key pair.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="keyPair"/> is null.</exception>
    public MLKemBuilder WithKeyPair(MLKemCore.MLKemKeyPair keyPair)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(keyPair);

        this.keyPair = keyPair;
        return this;
    }

    /// <summary>
    /// Generates a new ML-KEM key pair with the configured security level.
    /// </summary>
    /// <returns>A new ML-KEM key pair.</returns>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public MLKemCore.MLKemKeyPair GenerateKeyPair()
    {
        ThrowIfDisposed();
        return core.GenerateKeyPair(securityLevel);
    }

    /// <summary>
    /// Encapsulates a shared secret using the configured public key.
    /// </summary>
    /// <returns>An encapsulation result containing ciphertext and shared secret.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no public key is configured.</exception>
    /// <exception cref="CryptographicException">Thrown if encapsulation fails or the key parameter set does not match an explicitly configured level.</exception>
    public MLKemCore.EncapsulationResult Encapsulate()
    {
        ThrowIfDisposed();

        if (encapsulationKey != null)
        {
            return core.Encapsulate(securityLevel, encapsulationKey);
        }

        if (publicKeyPem == null)
        {
            throw new InvalidOperationException("Public key must be set before encapsulation. Use WithPublicKey() or WithEncapsulationKey().");
        }

        return securityLevelExplicitlySet
            ? core.Encapsulate(publicKeyPem, securityLevel)
            : core.Encapsulate(publicKeyPem);
    }

    /// <summary>
    /// Decapsulates a ciphertext to recover the shared secret using the configured key pair.
    /// </summary>
    /// <param name="ciphertext">The ciphertext to decapsulate.</param>
    /// <returns>The recovered shared secret (32 bytes).</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="ciphertext"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Thrown if no key pair is configured.</exception>
    /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
    public byte[] Decapsulate(byte[] ciphertext)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(ciphertext);

        return Decapsulate(ciphertext.AsSpan());
    }

    /// <summary>
    /// Decapsulates a ciphertext span to recover the shared secret using the configured key pair.
    /// </summary>
    /// <param name="ciphertext">The ciphertext to decapsulate.</param>
    /// <returns>The recovered shared secret (32 bytes).</returns>
    /// <exception cref="InvalidOperationException">Thrown if no key pair is configured.</exception>
    /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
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
    /// Gets information about the configured security level.
    /// </summary>
    /// <returns>Tuple of (security bits, description).</returns>
    public (int SecurityBits, string Description) GetLevelInfo()
    {
        ThrowIfDisposed();
        return MLKemCore.GetLevelInfo(securityLevel);
    }

    /// <summary>
    /// Disposes the builder and clears any copied key material.
    /// Does not dispose externally provided key pairs.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            ClearEncapsulationKey();
            publicKeyPem = null;
            keyPair = null;
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }

    private void ClearEncapsulationKey()
    {
        if (encapsulationKey != null)
        {
            SecureMemoryOperations.SecureClear(encapsulationKey);
            encapsulationKey = null;
        }
    }

    private void ThrowIfDisposed()
    {
        PqcPemHelper.ThrowIfDisposed(disposed, this);
    }
}
