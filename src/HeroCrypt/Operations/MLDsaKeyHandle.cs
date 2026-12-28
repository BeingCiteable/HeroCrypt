#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.MLDsa;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated FIPS 204 ML-DSA key handle for repeated signing and verification without
/// re-importing key material on each call.
/// </summary>
/// <remarks>
/// On .NET 10+ when OS native <c>System.Security.Cryptography.MLDsa</c> is supported, <see cref="TrySign"/>
/// and <see cref="Verify"/> allocate zero bytes per operation (0 B/op). On older target frameworks and platforms
/// without native ML-DSA support, operations execute on HeroCrypt's pure-managed FIPS 204 implementation.
/// </remarks>
public sealed class MLDsaKeyHandle : IDisposable
{
#if NET10_0_OR_GREATER
    private SystemMLDsa? nativeKey;
#endif
    private ManagedMLDsa.KeyState? managedKey;
    private bool disposed;

#if NET10_0_OR_GREATER
    private MLDsaKeyHandle(SystemMLDsa nativeKey, MLDsaSecurityLevel level, bool hasPrivateKey)
    {
        this.nativeKey = nativeKey;
        Level = level;
        SignatureSizeInBytes = nativeKey.Algorithm.SignatureSizeInBytes;
        HasPrivateKey = hasPrivateKey;
    }
#endif

    private MLDsaKeyHandle(ManagedMLDsa.KeyState managedKey, MLDsaSecurityLevel level, bool hasPrivateKey)
    {
        this.managedKey = managedKey;
        Level = level;
        SignatureSizeInBytes = managedKey.Params.SignatureSize;
        HasPrivateKey = hasPrivateKey;
    }

    /// <summary>
    /// Gets the FIPS 204 parameter set of this key handle.
    /// </summary>
    public MLDsaSecurityLevel Level { get; }

    /// <summary>
    /// Gets the exact signature size in bytes for this key handle's parameter set.
    /// </summary>
    public int SignatureSizeInBytes { get; }

    /// <summary>
    /// Gets a value indicating whether this handle contains a private key capable of signing.
    /// </summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// Imports and strictly validates a binary ML-DSA private key (PKCS#8 DER, or raw 32-byte seed / raw private key
    /// when <paramref name="expectedLevel"/> is specified) into a reusable handle.
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns>A disposable <see cref="MLDsaKeyHandle"/> capable of signing and verifying.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="privateKey"/> is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="privateKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    public static MLDsaKeyHandle ImportPrivateKey(
        ReadOnlySpan<byte> privateKey,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        MLDsaOperations.ValidateKeyAndContext(privateKey, nameof(privateKey), default, expectedLevel);
        MLDsaOperations.EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var key = MLDsaOperations.ImportNativePrivateKey(privateKey, expectedLevel);
            var level = expectedLevel ?? MLDsaOperations.FromAlgorithm(key.Algorithm);
            return new MLDsaKeyHandle(key, level, hasPrivateKey: true);
        }
#endif
        var managed = MLDsaOperations.ImportManagedPrivateKey(privateKey, expectedLevel);
        var managedLevel = expectedLevel ?? MLDsaOperations.FromCoreLevel(managed.Params.Level);
        return new MLDsaKeyHandle(managed, managedLevel, hasPrivateKey: true);
    }

    /// <summary>
    /// Imports and strictly validates a binary ML-DSA public key (SPKI DER, or raw FIPS 204 public key
    /// when <paramref name="expectedLevel"/> is specified) into a reusable handle.
    /// </summary>
    /// <param name="publicKey">SubjectPublicKeyInfo DER public key, or raw ML-DSA public key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns>A disposable <see cref="MLDsaKeyHandle"/> capable of verifying signatures.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="publicKey"/> is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="publicKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    public static MLDsaKeyHandle ImportPublicKey(
        ReadOnlySpan<byte> publicKey,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        MLDsaOperations.ValidateKeyAndContext(publicKey, nameof(publicKey), default, expectedLevel);
        MLDsaOperations.EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var key = MLDsaOperations.ImportNativePublicKey(publicKey, expectedLevel);
            var level = expectedLevel ?? MLDsaOperations.FromAlgorithm(key.Algorithm);
            return new MLDsaKeyHandle(key, level, hasPrivateKey: false);
        }
#endif
        var managed = MLDsaOperations.ImportManagedPublicKey(publicKey, expectedLevel);
        var managedLevel = expectedLevel ?? MLDsaOperations.FromCoreLevel(managed.Params.Level);
        return new MLDsaKeyHandle(managed, managedLevel, hasPrivateKey: false);
    }

    /// <summary>
    /// Signs <paramref name="data"/> directly using the cached ML-DSA private key handle.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
    {
        ThrowIfDisposed();
        EnsurePrivateKey();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        var signature = new byte[SignatureSizeInBytes];
#if NET10_0_OR_GREATER
        if (nativeKey != null)
        {
            nativeKey.SignData(data, signature, context);
            return signature;
        }
#endif
        managedKey!.SignData(data, signature, context);
        return signature;
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/> using the cached handle.
    /// Zero-allocation (0 B/op) on .NET 10+ when OS native ML-DSA support is available.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool TrySign(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        ReadOnlySpan<byte> context = default)
    {
        ThrowIfDisposed();
        EnsurePrivateKey();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (destination.Length < SignatureSizeInBytes)
        {
            bytesWritten = 0;
            return false;
        }

#if NET10_0_OR_GREATER
        if (nativeKey != null)
        {
            nativeKey.SignData(data, destination.Slice(0, SignatureSizeInBytes), context);
            bytesWritten = SignatureSizeInBytes;
            return true;
        }
#endif
        managedKey!.SignData(data, destination.Slice(0, SignatureSizeInBytes), context);
        bytesWritten = SignatureSizeInBytes;
        return true;
    }

    /// <summary>
    /// Verifies an ML-DSA signature using the cached key handle.
    /// Zero-allocation (0 B/op) on .NET 10+ when OS native ML-DSA support is available.
    /// </summary>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or wrong length.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool Verify(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        ThrowIfDisposed();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (signature.Length != SignatureSizeInBytes)
        {
            return false;
        }

#if NET10_0_OR_GREATER
        if (nativeKey != null)
        {
            return nativeKey.VerifyData(data, signature, context);
        }
#endif
        return managedKey!.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Releases the underlying native or managed key handle and clears private key state.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
#if NET10_0_OR_GREATER
            nativeKey?.Dispose();
            nativeKey = null;
#endif
            managedKey?.Dispose();
            managedKey = null;
            disposed = true;
        }
    }

    private void ThrowIfDisposed()
    {
        PqcPemHelper.ThrowIfDisposed(disposed, this);
    }

    private void EnsurePrivateKey()
    {
        if (!HasPrivateKey)
        {
            throw new InvalidOperationException("Cannot sign using an ML-DSA public key handle.");
        }
    }
}
#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
