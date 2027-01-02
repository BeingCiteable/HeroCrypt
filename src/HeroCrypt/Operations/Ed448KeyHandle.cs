using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated Ed448 (RFC 8032 §5.2) key handle for repeated zero-allocation signing and
/// verification without re-hashing the private seed, re-deriving the public key, or rebuilding the
/// verification window table on each call.
/// </summary>
/// <remarks>
/// <para>
/// Import once via <see cref="ImportPrivateKey"/> or <see cref="ImportPublicKey"/> (or the matching
/// <see cref="Crypto"/> factory methods) and reuse across hot-path signing or verification calls.
/// </para>
/// <para>
/// Thread-safe for concurrent <see cref="Sign"/>, <see cref="TrySign"/>, <see cref="Verify"/>, and
/// <see cref="ExportPublicKey(Span{byte})"/> calls. <see cref="Dispose"/> uses lock-free reference
/// counting so disposal is idempotent and defers zeroizing secret key material until all in-flight
/// operations complete, while rejecting subsequent calls with <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class Ed448KeyHandle : IDisposable
{
    /// <summary>The exact Ed448 signature length in bytes (114).</summary>
    public const int SignatureSize = Ed448Core.SIGNATURE_SIZE;

    /// <summary>The exact Ed448 raw public key length in bytes (57).</summary>
    public const int PublicKeySize = Ed448Core.PUBLIC_KEY_SIZE;

    private uint[]? scalar14;
    private byte[]? noncePrefix57;
    private byte[]? publicKey57;
    private Ed448Impl.PointPrecomp[]? negAOddTable;
    private readonly bool isSmallOrder;
    private HandleRefCount refCount = HandleRefCount.Create();

    private Ed448KeyHandle(
        uint[]? scalar14,
        byte[]? noncePrefix57,
        byte[] publicKey57,
        Ed448Impl.PointPrecomp[] negAOddTable,
        bool isSmallOrder)
    {
        this.scalar14 = scalar14;
        this.noncePrefix57 = noncePrefix57;
        this.publicKey57 = publicKey57;
        this.negAOddTable = negAOddTable;
        this.isSmallOrder = isSmallOrder;
        HasPrivateKey = scalar14 != null;
    }

    /// <summary>
    /// Gets a value indicating whether this handle contains a private key capable of signing.
    /// </summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// Gets the exact Ed448 signature size in bytes (114).
    /// </summary>
    public int SignatureSizeInBytes => SignatureSize;

    /// <summary>
    /// Gets the exact Ed448 raw public key size in bytes (57).
    /// </summary>
    public int PublicKeySizeInBytes => PublicKeySize;

    /// <summary>
    /// Imports and expands an Ed448 private key (57-byte raw seed, 114-byte expanded key derived
    /// strictly from the first 57 bytes, or canonical RFC 8410 DER PKCS#8) into a reusable handle.
    /// </summary>
    /// <param name="privateKey">The Ed448 private key bytes.</param>
    /// <returns>A disposable <see cref="Ed448KeyHandle"/> capable of signing and verifying.</returns>
    public static Ed448KeyHandle ImportPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");

        Span<byte> seed = stackalloc byte[Ed448Core.PRIVATE_KEY_SIZE];
        var scalar = new uint[14];
        var noncePrefix = new byte[57];
        var pub = new byte[PublicKeySize];

        try
        {
            Ed448Core.ExtractSeed(privateKey, seed);
            Ed448Impl.ExpandPrivateKeyForHandle(seed, scalar, noncePrefix, pub, out var table);
            return new Ed448KeyHandle(scalar, noncePrefix, pub, table, isSmallOrder: false);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(scalar.AsSpan()));
            SecureMemoryOperations.SecureClear(noncePrefix);
            throw;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Imports and strictly validates an Ed448 public key (57-byte raw key or canonical 69-byte
    /// RFC 8410 DER <c>SubjectPublicKeyInfo</c>) into a reusable verification handle.
    /// </summary>
    /// <param name="publicKey">The Ed448 public key bytes.</param>
    /// <returns>A disposable <see cref="Ed448KeyHandle"/> capable of verifying signatures.</returns>
    public static Ed448KeyHandle ImportPublicKey(ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");

        var rawPub = new byte[PublicKeySize];
        Ed448Core.ExtractPublicKey(publicKey, rawPub);
        Ed448Impl.PreparePublicKeyForHandle(rawPub, out var table, out var smallOrder);
        return new Ed448KeyHandle(null, null, rawPub, table, smallOrder);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the pre-expanded Ed448 key and returns the 114-byte signature.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns>The 114-byte Ed448 signature.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle holds a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
    {
        var signature = new byte[SignatureSize];
        TrySign(data, signature, out _, context);
        return signature;
    }

    /// <summary>
    /// Signs <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The destination buffer (must be at least 114 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains 114 on success or 0 if <paramref name="destination"/> is too small.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns><see langword="true"/> if the signature was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle holds a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
        {
            throw new ArgumentException("Ed448 context must not exceed 255 bytes.", nameof(context));
        }

        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            if (!HasPrivateKey)
            {
                throw new InvalidOperationException("Cannot sign with a public-key-only Ed448KeyHandle.");
            }

            if (destination.Length < SignatureSize)
            {
                bytesWritten = 0;
                return false;
            }

            Ed448Impl.SignPrecomputed(data, scalar14!, noncePrefix57!, publicKey57!, context, destination[..SignatureSize]);
            bytesWritten = SignatureSize;
            return true;
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Verifies an Ed448 signature using the precomputed verification table with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The 114-byte Ed448 signature.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
        {
            throw new ArgumentException("Ed448 context must not exceed 255 bytes.", nameof(context));
        }

        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            return Ed448Impl.VerifyPrecomputed(data, signature, publicKey57!, negAOddTable!, isSmallOrder, context);
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Exports a copy of the 57-byte canonical raw Ed448 public key.
    /// </summary>
    /// <returns>A 57-byte array containing the raw public key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    public byte[] ExportPublicKey()
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            return (byte[])publicKey57!.Clone();
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Copies the 57-byte canonical raw Ed448 public key into <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">The destination buffer (must be at least 57 bytes).</param>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> is smaller than 57 bytes.</exception>
    public void ExportPublicKey(Span<byte> destination)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            if (destination.Length < PublicKeySize)
            {
                throw new ArgumentException($"Destination buffer must be at least {PublicKeySize} bytes.", nameof(destination));
            }

            publicKey57!.AsSpan().CopyTo(destination);
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Securely clears expanded private key material and releases cached references.
    /// </summary>
    public void Dispose()
    {
        if (refCount.RequestDispose())
        {
            ReleaseResources();
        }
    }

    private void ReleaseResources()
    {
        var scalar = Interlocked.Exchange(ref scalar14, null);
        if (scalar != null)
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(scalar.AsSpan()));
        }

        var prefix = Interlocked.Exchange(ref noncePrefix57, null);
        if (prefix != null)
        {
            SecureMemoryOperations.SecureClear(prefix);
        }

        Interlocked.Exchange(ref publicKey57, null);
        Interlocked.Exchange(ref negAOddTable, null);
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDisposed()
    {
        throw new ObjectDisposedException(GetType().FullName);
    }
}
