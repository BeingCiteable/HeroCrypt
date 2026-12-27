using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.MLDsa;

/// <summary>
/// Fluent builder for ML-DSA (Module-Lattice-Based Digital Signature Algorithm) operations.
/// Provides an intuitive API for quantum-resistant digital signatures across all target frameworks.
/// </summary>
public class MLDsaBuilder : IDisposable
{
    private readonly MLDsaCore core;
    private MLDsaCore.SecurityLevel securityLevel = MLDsaCore.SecurityLevel.MLDsa65;
    private bool securityLevelExplicitlySet;
    private string? publicKeyPem;
    private byte[]? rawPublicKey;
    private MLDsaCore.MLDsaKeyPair? keyPair;
    private byte[]? data;
    private byte[]? context;
    private bool disposed;

    /// <summary>
    /// Creates a new ML-DSA builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static MLDsaBuilder Create()
    {
        return new MLDsaBuilder(new MLDsaCore());
    }

    private MLDsaBuilder(MLDsaCore core)
    {
        this.core = core;
    }

    /// <summary>
    /// Sets the security level for key generation and, when explicitly configured, enforces it during verification.
    /// </summary>
    /// <param name="level">The desired security level (default: MLDsa65).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLDsaBuilder WithSecurityLevel(MLDsaCore.SecurityLevel level)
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
    public MLDsaBuilder WithSecurityBits(int securityBits)
    {
        ThrowIfDisposed();
        securityLevel = MLDsaCore.GetRecommendedLevel(securityBits);
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the public key in SubjectPublicKeyInfo PEM format for verification operations.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="publicKeyPem"/> is null.</exception>
    public MLDsaBuilder WithPublicKey(string publicKeyPem)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(publicKeyPem);

        ClearRawPublicKey();
        this.publicKeyPem = publicKeyPem;
        return this;
    }

    /// <summary>
    /// Sets a raw FIPS 204 public key for verification operations.
    /// </summary>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLDsaBuilder WithRawPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ThrowIfDisposed();
        ClearRawPublicKey();
        publicKeyPem = null;
        rawPublicKey = publicKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets an existing key pair for signing operations.
    /// </summary>
    /// <param name="keyPair">An existing ML-DSA key pair.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="keyPair"/> is null.</exception>
    public MLDsaBuilder WithKeyPair(MLDsaCore.MLDsaKeyPair keyPair)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(keyPair);

        this.keyPair = keyPair;
        return this;
    }

    /// <summary>
    /// Sets the data to be signed or verified (defensively copied so disposal never modifies the caller's array).
    /// </summary>
    /// <param name="data">The data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is null.</exception>
    public MLDsaBuilder WithData(byte[] data)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(data);

        return WithData(data.AsSpan());
    }

    /// <summary>
    /// Sets the data to be signed or verified from a span.
    /// </summary>
    /// <param name="data">The data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public MLDsaBuilder WithData(ReadOnlySpan<byte> data)
    {
        ThrowIfDisposed();
        ClearData();
        this.data = data.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the data to be signed or verified from a string (UTF-8 encoded).
    /// </summary>
    /// <param name="data">The data string.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is null.</exception>
    public MLDsaBuilder WithData(string data)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(data);

        ClearData();
        this.data = Encoding.UTF8.GetBytes(data);
        return this;
    }

    /// <summary>
    /// Sets an optional context string for domain separation (max 255 bytes; defensively copied).
    /// </summary>
    /// <param name="context">The context bytes, or <see langword="null"/> to clear the context.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public MLDsaBuilder WithContext(byte[]? context)
    {
        ThrowIfDisposed();
        if (context == null)
        {
            ClearContext();
            return this;
        }

        return WithContext(context.AsSpan());
    }

    /// <summary>
    /// Sets an optional context string for domain separation from a span (max 255 bytes).
    /// </summary>
    /// <param name="context">The context bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public MLDsaBuilder WithContext(ReadOnlySpan<byte> context)
    {
        ThrowIfDisposed();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        ClearContext();
        this.context = context.ToArray();
        return this;
    }

    /// <summary>
    /// Sets an optional context string for domain separation from a string (UTF-8 encoded, max 255 bytes).
    /// </summary>
    /// <param name="context">The context string, or <see langword="null"/> to clear the context.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes when UTF-8 encoded.</exception>
    public MLDsaBuilder WithContext(string? context)
    {
        ThrowIfDisposed();
        if (context == null)
        {
            ClearContext();
            return this;
        }

        var contextBytes = Encoding.UTF8.GetBytes(context);
        if (contextBytes.Length > 255)
        {
            SecureMemoryOperations.SecureClear(contextBytes);
            throw new ArgumentException("Context must be 255 bytes or less when UTF-8 encoded.", nameof(context));
        }

        ClearContext();
        this.context = contextBytes;
        return this;
    }

    /// <summary>
    /// Generates a new ML-DSA key pair with the configured security level.
    /// </summary>
    /// <returns>A new ML-DSA key pair.</returns>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public MLDsaCore.MLDsaKeyPair GenerateKeyPair()
    {
        ThrowIfDisposed();
        return core.GenerateKeyPair(securityLevel);
    }

    /// <summary>
    /// Signs the configured data using the configured key pair.
    /// </summary>
    /// <returns>The signature bytes.</returns>
    /// <exception cref="InvalidOperationException">Thrown if key pair or data is not configured.</exception>
    /// <exception cref="CryptographicException">Thrown if signing fails or key pair level does not match an explicitly configured level.</exception>
    public byte[] Sign()
    {
        ThrowIfDisposed();

        if (keyPair == null)
        {
            throw new InvalidOperationException("Key pair must be set before signing. Use WithKeyPair().");
        }

        if (data == null)
        {
            throw new InvalidOperationException("Data must be set before signing. Use WithData().");
        }

        if (securityLevelExplicitlySet && keyPair.Level != securityLevel)
        {
            throw new CryptographicException("ML-DSA key pair parameter set does not match the selected security level.");
        }

        return keyPair.Sign(data, context);
    }

    /// <summary>
    /// Verifies the signature against the configured data and public key.
    /// </summary>
    /// <param name="signature">The signature to verify.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="signature"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Thrown if public key or data is not configured.</exception>
    public bool Verify(byte[] signature)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(signature);

        return Verify(signature.AsSpan());
    }

    /// <summary>
    /// Verifies the signature span against the configured data and public key.
    /// </summary>
    /// <param name="signature">The signature to verify.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown if public key or data is not configured.</exception>
    public bool Verify(ReadOnlySpan<byte> signature)
    {
        ThrowIfDisposed();

        if (data == null)
        {
            throw new InvalidOperationException("Data must be set before verification. Use WithData().");
        }

        var contextSpan = context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan();

        if (rawPublicKey != null)
        {
            return core.VerifyRaw(securityLevel, rawPublicKey, data, signature, contextSpan);
        }

        if (publicKeyPem == null)
        {
            throw new InvalidOperationException("Public key must be set before verification. Use WithPublicKey() or WithRawPublicKey().");
        }

        return securityLevelExplicitlySet
            ? core.Verify(publicKeyPem, data, signature, securityLevel, contextSpan)
            : core.Verify(publicKeyPem, data, signature, contextSpan);
    }

    /// <summary>
    /// Gets information about the configured security level.
    /// </summary>
    /// <returns>Tuple of (security bits, signature size, description).</returns>
    public (int SecurityBits, int SignatureSize, string Description) GetLevelInfo()
    {
        ThrowIfDisposed();
        return MLDsaCore.GetLevelInfo(securityLevel);
    }

    /// <summary>
    /// Disposes the builder and clears copied data and context buffers.
    /// Does not dispose externally provided key pairs or modify caller-owned arrays.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            ClearData();
            ClearContext();
            ClearRawPublicKey();
            publicKeyPem = null;
            keyPair = null;
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }

    private void ClearData()
    {
        if (data != null)
        {
            SecureMemoryOperations.SecureClear(data);
            data = null;
        }
    }

    private void ClearContext()
    {
        if (context != null)
        {
            SecureMemoryOperations.SecureClear(context);
            context = null;
        }
    }

    private void ClearRawPublicKey()
    {
        if (rawPublicKey != null)
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
            rawPublicKey = null;
        }
    }

    private void ThrowIfDisposed()
    {
        PqcPemHelper.ThrowIfDisposed(disposed, this);
    }
}
