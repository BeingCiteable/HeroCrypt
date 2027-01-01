using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ecdsa;

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated ECDSA key handle for repeated low-allocation IEEE P1363 signing and verification
/// without re-parsing ASN.1 DER or re-importing OS key material on each call.
/// </summary>
/// <remarks>
/// <para>
/// Import once via <see cref="ImportPrivateKey"/> or <see cref="ImportPublicKey"/> and reuse across hot-path
/// signing or verification calls (such as JWT/JOSE ES256/ES384/ES512 and SD-JWT verification).
/// </para>
/// <para>
/// On .NET 8+, <see cref="TrySign(ReadOnlySpan{byte}, Span{byte}, out int)"/> and
/// <see cref="Verify(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> hash data on the stack and invoke
/// <c>ECDsa.TrySignHash</c> / <c>ECDsa.VerifyHash</c> directly, avoiding per-call DER import and
/// <c>IncrementalHash</c> allocations.
/// </para>
/// <para>
/// Thread-safe for concurrent <see cref="Sign(ReadOnlySpan{byte})"/>, <see cref="TrySign(ReadOnlySpan{byte}, Span{byte}, out int)"/>,
/// and <see cref="Verify(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> calls. <see cref="Dispose"/> uses lock-free
/// reference counting so disposal is idempotent and defers releasing the underlying key until all in-flight
/// operations complete, while rejecting subsequent calls with <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class EcdsaKeyHandle : IDisposable
{
    private ECDsa? key;
    private readonly HashAlgorithmName defaultHashAlgorithm;
    private HandleRefCount refCount = HandleRefCount.Create();

    private EcdsaKeyHandle(ECDsa key, int curveSizeBits, bool hasPrivateKey)
    {
        this.key = key;
        CurveSizeBits = curveSizeBits;
        SignatureSizeInBytes = Asn1KeyCodec.GetEcdsaSignatureLength(curveSizeBits);
        HasPrivateKey = hasPrivateKey;
        defaultHashAlgorithm = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);
    }

    /// <summary>
    /// Gets the NIST curve size in bits (256, 384, or 521).
    /// </summary>
    public int CurveSizeBits { get; }

    /// <summary>
    /// Gets the exact IEEE P1363 (r || s) signature length in bytes (64, 96, or 132).
    /// </summary>
    public int SignatureSizeInBytes { get; }

    /// <summary>
    /// Gets a value indicating whether this handle contains a private key capable of signing.
    /// </summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// Imports and strictly validates a DER-encoded ECDSA PKCS#8 or SEC1 private key into a reusable handle.
    /// </summary>
    /// <param name="privateKeyDer">The RFC 5208 PKCS#8 or RFC 5915 SEC1 DER-encoded ECDSA private key.</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>A disposable <see cref="EcdsaKeyHandle"/> capable of signing and verifying.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKeyDer"/> is empty or <paramref name="expectedCurveSizeBits"/> is unsupported.</exception>
    /// <exception cref="KeyFormatException">Thrown when the DER encoding is malformed, contains trailing bytes, uses explicit curve parameters, mismatches the expected curve, or contains an invalid embedded point.</exception>
    public static EcdsaKeyHandle ImportPrivateKey(ReadOnlySpan<byte> privateKeyDer, int expectedCurveSizeBits)
    {
        var ecdsa = EcdsaCore.ImportPrivateKeyInstance(privateKeyDer, expectedCurveSizeBits);
        return new EcdsaKeyHandle(ecdsa, expectedCurveSizeBits, hasPrivateKey: true);
    }

    /// <summary>
    /// Imports and strictly validates a DER-encoded RFC 5280 ECDSA <c>SubjectPublicKeyInfo</c> public key into a reusable handle.
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> bytes.</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>A disposable <see cref="EcdsaKeyHandle"/> capable of verifying signatures.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="publicKeySpki"/> is empty or <paramref name="expectedCurveSizeBits"/> is unsupported.</exception>
    /// <exception cref="KeyFormatException">Thrown when the SPKI DER is malformed, contains trailing bytes, uses explicit curve parameters, mismatches the expected curve, or encodes a non-canonical or off-curve point.</exception>
    public static EcdsaKeyHandle ImportPublicKey(ReadOnlySpan<byte> publicKeySpki, int expectedCurveSizeBits)
    {
        var ecdsa = EcdsaCore.ImportPublicKeyInstance(publicKeySpki, expectedCurveSizeBits);
        return new EcdsaKeyHandle(ecdsa, expectedCurveSizeBits, hasPrivateKey: false);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the canonical JOSE hash for <see cref="CurveSizeBits"/> (ES256/ES384/ES512)
    /// and returns an IEEE P1363 (r || s) signature.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        return Sign(data, defaultHashAlgorithm);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the specified SHA-2 hash algorithm and returns an IEEE P1363 (r || s) signature.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> is not SHA-256, SHA-384, or SHA-512.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            EnsurePrivateKey();
            EcdsaCore.ValidateHashAlgorithm(hashAlgorithm);
            return EcdsaCore.SignValidatedInstance(key!, data, hashAlgorithm, SignatureSizeInBytes);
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
    /// Attempts to sign <paramref name="data"/> into <paramref name="destination"/> in IEEE P1363 (r || s) format
    /// using the canonical JOSE hash for <see cref="CurveSizeBits"/> (ES256/ES384/ES512).
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The destination buffer (at least <see cref="SignatureSizeInBytes"/> bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        return TrySign(data, defaultHashAlgorithm, destination, out bytesWritten);
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> into <paramref name="destination"/> in IEEE P1363 (r || s) format.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="destination">The destination buffer (at least <see cref="SignatureSizeInBytes"/> bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> is not SHA-256, SHA-384, or SHA-512.</exception>
    public bool TrySign(
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            EnsurePrivateKey();
            EcdsaCore.ValidateHashAlgorithm(hashAlgorithm);
            return EcdsaCore.TrySignValidatedInstance(key!, data, hashAlgorithm, SignatureSizeInBytes, destination, out bytesWritten);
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
    /// Verifies an IEEE P1363 (r || s) ECDSA signature using the canonical JOSE hash for <see cref="CurveSizeBits"/> (ES256/ES384/ES512).
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 signature bytes.</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or has the wrong length.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        return Verify(data, signature, defaultHashAlgorithm);
    }

    /// <summary>
    /// Verifies an IEEE P1363 (r || s) ECDSA signature using the specified SHA-2 hash algorithm.
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 signature bytes.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or has the wrong length.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> is not SHA-256, SHA-384, or SHA-512.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            EcdsaCore.ValidateHashAlgorithm(hashAlgorithm);
            return EcdsaCore.VerifyValidatedInstance(key!, data, signature, hashAlgorithm, SignatureSizeInBytes);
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
    /// Releases the underlying cryptographic key handle.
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
        Interlocked.Exchange(ref key, null)?.Dispose();
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDisposed()
    {
        throw new ObjectDisposedException(GetType().FullName);
    }

    private void EnsurePrivateKey()
    {
        if (!HasPrivateKey)
        {
            throw new InvalidOperationException("Cannot sign using an ECDSA public key handle.");
        }
    }
}
