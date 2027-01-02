using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated Ed25519 key handle for repeated zero-allocation signing and verification
/// without re-hashing the private seed, re-deriving the public key, or rebuilding the verification
/// window table on each call.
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
public sealed class Ed25519KeyHandle : IDisposable
{
    /// <summary>The exact Ed25519 signature length in bytes (64).</summary>
    public const int SignatureSize = Ed25519Core.SIGNATURE_SIZE;

    /// <summary>The exact Ed25519 raw public key length in bytes (32).</summary>
    public const int PublicKeySize = Ed25519Core.PUBLIC_KEY_SIZE;

    private byte[]? scalar32;
    private byte[]? noncePrefix32;
    private byte[]? publicKey32;
    private Ed25519Impl.PointPrecomp[]? negAOddTable;
    private readonly bool isSmallOrder;
    private HandleRefCount refCount = HandleRefCount.Create();

    private Ed25519KeyHandle(
        byte[]? scalar32,
        byte[]? noncePrefix32,
        byte[] publicKey32,
        Ed25519Impl.PointPrecomp[] negAOddTable,
        bool isSmallOrder)
    {
        this.scalar32 = scalar32;
        this.noncePrefix32 = noncePrefix32;
        this.publicKey32 = publicKey32;
        this.negAOddTable = negAOddTable;
        this.isSmallOrder = isSmallOrder;
        HasPrivateKey = scalar32 != null;
    }

    /// <summary>
    /// Gets a value indicating whether this handle contains a private key capable of signing.
    /// </summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// Gets the exact Ed25519 signature size in bytes (64).
    /// </summary>
    public int SignatureSizeInBytes => SignatureSize;

    /// <summary>
    /// Gets the exact Ed25519 raw public key size in bytes (32).
    /// </summary>
    public int PublicKeySizeInBytes => PublicKeySize;

    /// <summary>
    /// Imports and expands an Ed25519 private key (32-byte raw seed, 64-byte expanded key derived
    /// strictly from the first 32 bytes, or canonical RFC 8410 DER PKCS#8) into a reusable handle.
    /// </summary>
    /// <param name="privateKey">The Ed25519 private key bytes.</param>
    /// <returns>A disposable <see cref="Ed25519KeyHandle"/> capable of signing and verifying.</returns>
    public static Ed25519KeyHandle ImportPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");

        Span<byte> seed = stackalloc byte[Ed25519Core.PRIVATE_KEY_SIZE];
        var scalar = new byte[32];
        var noncePrefix = new byte[32];
        var pub = new byte[PublicKeySize];

        try
        {
            Ed25519Core.ExtractSeed(privateKey, seed);
            Ed25519Impl.ExpandPrivateKeyForHandle(seed, scalar, noncePrefix, pub, out var table);
            return new Ed25519KeyHandle(scalar, noncePrefix, pub, table, isSmallOrder: false);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(scalar);
            SecureMemoryOperations.SecureClear(noncePrefix);
            throw;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Imports and strictly validates an Ed25519 public key (32-byte raw key or canonical 44-byte
    /// RFC 8410 DER <c>SubjectPublicKeyInfo</c>) into a reusable verification handle.
    /// </summary>
    /// <param name="publicKey">The Ed25519 public key bytes.</param>
    /// <returns>A disposable <see cref="Ed25519KeyHandle"/> capable of verifying signatures.</returns>
    public static Ed25519KeyHandle ImportPublicKey(ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");

        var rawPub = new byte[PublicKeySize];
        Ed25519Core.ExtractPublicKey(publicKey, rawPub);
        Ed25519Impl.PreparePublicKeyForHandle(rawPub, out var table, out var smallOrder);
        return new Ed25519KeyHandle(null, null, rawPub, table, smallOrder);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the pre-expanded Ed25519 key and returns the 64-byte signature.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <returns>The 64-byte Ed25519 signature.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle holds a public key only.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        var signature = new byte[SignatureSize];
        TrySign(data, signature, out _);
        return signature;
    }

    /// <summary>
    /// Signs <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The destination buffer (must be at least 64 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains 64 on success or 0 if <paramref name="destination"/> is too small.</param>
    /// <returns><see langword="true"/> if the signature was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle holds a public key only.</exception>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            if (!HasPrivateKey)
            {
                throw new InvalidOperationException("Cannot sign with a public-key-only Ed25519KeyHandle.");
            }

            if (destination.Length < SignatureSize)
            {
                bytesWritten = 0;
                return false;
            }

            Ed25519Impl.SignPrecomputed(data, scalar32!, noncePrefix32!, publicKey32!, destination[..SignatureSize]);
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
    /// Verifies an Ed25519 signature using the precomputed verification table with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The 64-byte Ed25519 signature.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            return Ed25519Impl.VerifyPrecomputed(data, signature, publicKey32!, negAOddTable!, isSmallOrder);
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
    /// Exports a copy of the 32-byte canonical raw Ed25519 public key.
    /// </summary>
    /// <returns>A 32-byte array containing the raw public key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    public byte[] ExportPublicKey()
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            return (byte[])publicKey32!.Clone();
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
    /// Copies the 32-byte canonical raw Ed25519 public key into <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">The destination buffer (must be at least 32 bytes).</param>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> is smaller than 32 bytes.</exception>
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

            publicKey32!.AsSpan().CopyTo(destination);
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
        var scalar = Interlocked.Exchange(ref scalar32, null);
        if (scalar != null)
        {
            SecureMemoryOperations.SecureClear(scalar);
        }

        var prefix = Interlocked.Exchange(ref noncePrefix32, null);
        if (prefix != null)
        {
            SecureMemoryOperations.SecureClear(prefix);
        }

        Interlocked.Exchange(ref publicKey32, null);
        Interlocked.Exchange(ref negAOddTable, null);
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDisposed()
    {
        throw new ObjectDisposedException(GetType().FullName);
    }
}
