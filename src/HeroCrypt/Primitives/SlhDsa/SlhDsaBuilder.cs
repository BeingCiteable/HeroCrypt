using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.SlhDsa;

/// <summary>
/// Fluent builder for SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) operations.
/// Provides an intuitive API for quantum-resistant hash-based signatures (SHA2 and SHAKE variants)
/// across all target frameworks and operating systems.
/// </summary>
public class SlhDsaBuilder : IDisposable
{
    private readonly SlhDsaCore core;
    private SlhDsaCore.SecurityLevel securityLevel = SlhDsaCore.SecurityLevel.SlhDsa128s;
    private bool securityLevelExplicitlySet;
    private string? publicKeyPem;
    private byte[]? rawPublicKey;
    private SlhDsaCore.SlhDsaKeyPair? keyPair;
    private byte[]? data;
    private byte[]? context;
    private bool disposed;

    /// <summary>
    /// Creates a new SLH-DSA builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static SlhDsaBuilder Create()
    {
        return new SlhDsaBuilder(new SlhDsaCore());
    }

    private SlhDsaBuilder(SlhDsaCore core)
    {
        this.core = core;
    }

    /// <summary>
    /// Sets the security level for key generation and, when explicitly configured, enforces it during verification.
    /// </summary>
    /// <param name="level">The desired security level (default: SlhDsa128s).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithSecurityLevel(SlhDsaCore.SecurityLevel level)
    {
        ThrowIfDisposed();
        securityLevel = level;
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the SHA2 security level based on required post-quantum security bits and variant preference.
    /// </summary>
    /// <param name="securityBits">Required security bits (128, 192, or 256).</param>
    /// <param name="preferSmall">If true, prefer "small" variant (smaller signatures); otherwise prefer "fast" variant.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithSecurityBits(int securityBits, bool preferSmall = true)
    {
        ThrowIfDisposed();
        securityLevel = SlhDsaCore.GetRecommendedLevel(securityBits, preferSmall);
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the SHAKE security level based on required post-quantum security bits and variant preference.
    /// </summary>
    /// <param name="securityBits">Required security bits (128, 192, or 256).</param>
    /// <param name="preferSmall">If true, prefer "small" variant (smaller signatures); otherwise prefer "fast" variant.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithShakeVariant(int securityBits = 128, bool preferSmall = true)
    {
        ThrowIfDisposed();
        securityLevel = SlhDsaCore.GetRecommendedShakeLevel(securityBits, preferSmall);
        securityLevelExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Explicitly chooses the SHA2 "small" variant for smaller signatures (slower signing).
    /// </summary>
    /// <param name="securityBits">Required security bits (128, 192, or 256).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithSmallVariant(int securityBits = 128)
    {
        return WithSecurityBits(securityBits, preferSmall: true);
    }

    /// <summary>
    /// Explicitly chooses the SHA2 "fast" variant for faster signing (larger signatures).
    /// </summary>
    /// <param name="securityBits">Required security bits (128, 192, or 256).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithFastVariant(int securityBits = 128)
    {
        return WithSecurityBits(securityBits, preferSmall: false);
    }

    /// <summary>
    /// Sets the public key in SubjectPublicKeyInfo PEM format for verification operations.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="publicKeyPem"/> is null.</exception>
    public SlhDsaBuilder WithPublicKey(string publicKeyPem)
    {
        ThrowIfDisposed();
        PqcPemHelper.ThrowIfNull(publicKeyPem);

        ClearRawPublicKey();
        this.publicKeyPem = publicKeyPem;
        return this;
    }

    /// <summary>
    /// Sets a raw FIPS 205 public key for verification operations.
    /// </summary>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public SlhDsaBuilder WithRawPublicKey(ReadOnlySpan<byte> publicKey)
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
    /// <param name="keyPair">An existing SLH-DSA key pair.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="keyPair"/> is null.</exception>
    public SlhDsaBuilder WithKeyPair(SlhDsaCore.SlhDsaKeyPair keyPair)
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
    public SlhDsaBuilder WithData(byte[] data)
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
    public SlhDsaBuilder WithData(ReadOnlySpan<byte> data)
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
    public SlhDsaBuilder WithData(string data)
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
    public SlhDsaBuilder WithContext(byte[]? context)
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
    public SlhDsaBuilder WithContext(ReadOnlySpan<byte> context)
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
    public SlhDsaBuilder WithContext(string? context)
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
    /// Generates a new SLH-DSA key pair with the configured security level.
    /// </summary>
    /// <returns>A new SLH-DSA key pair.</returns>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public SlhDsaCore.SlhDsaKeyPair GenerateKeyPair()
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
            throw new CryptographicException("SLH-DSA key pair parameter set does not match the selected security level.");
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
    /// <returns>Tuple of (security bits, approximate signature size, description).</returns>
    public (int SecurityBits, int SignatureSizeApprox, string Description) GetLevelInfo()
    {
        ThrowIfDisposed();
        return SlhDsaCore.GetLevelInfo(securityLevel);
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
