using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Rsa;

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated RSA key handle for repeated low-allocation RS256/384/512 and PS256/384/512
/// signing and verification without re-parsing ASN.1 DER or re-importing OS key material on each call.
/// </summary>
/// <remarks>
/// <para>
/// Import once via <see cref="ImportPrivateKey"/> or <see cref="ImportPublicKey"/> and reuse across hot-path
/// signing or verification calls. All imported keys are strictly validated to be at least 2048 bits.
/// </para>
/// <para>
/// On .NET 8+, <see cref="TrySign"/> and <see cref="Verify"/> hash data on the stack and invoke
/// <c>RSA.TrySignHash</c> / <c>RSA.VerifyHash</c> directly, avoiding per-call DER import and
/// <c>IncrementalHash</c> allocations.
/// </para>
/// <para>
/// Thread-safe for concurrent <see cref="Sign"/>, <see cref="TrySign"/>, and <see cref="Verify"/> calls.
/// <see cref="Dispose"/> uses lock-free reference counting so disposal is idempotent and defers releasing
/// the underlying key until all in-flight operations complete, while rejecting subsequent calls with
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class RsaKeyHandle : IDisposable
{
    private RSA? key;
    private HandleRefCount refCount = HandleRefCount.Create();

    private RsaKeyHandle(RSA key, int keySizeBits, bool hasPrivateKey)
    {
        this.key = key;
        KeySizeBits = keySizeBits;
        SignatureSizeInBytes = (keySizeBits + 7) / 8;
        HasPrivateKey = hasPrivateKey;
    }

    /// <summary>
    /// Gets the RSA modulus size in bits (minimum 2048).
    /// </summary>
    public int KeySizeBits { get; }

    /// <summary>
    /// Gets the exact RSA signature size in bytes (for example, 256 bytes for a 2048-bit key).
    /// </summary>
    public int SignatureSizeInBytes { get; }

    /// <summary>
    /// Gets a value indicating whether this handle contains a private key capable of signing.
    /// </summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// Imports and strictly validates an RFC 5208 DER-encoded PKCS#8 RSA private key (minimum 2048 bits)
    /// into a reusable handle.
    /// </summary>
    /// <param name="pkcs8PrivateKey">The RFC 5208 DER-encoded PKCS#8 RSA private key.</param>
    /// <returns>A disposable <see cref="RsaKeyHandle"/> capable of signing and verifying.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="pkcs8PrivateKey"/> is empty.</exception>
    /// <exception cref="KeyFormatException">Thrown when the DER encoding is malformed, contains trailing bytes, or has a modulus below 2048 bits.</exception>
    public static RsaKeyHandle ImportPrivateKey(ReadOnlySpan<byte> pkcs8PrivateKey)
    {
        var (rsa, keySizeBits) = RsaCore.ImportPrivateKeyInstance(pkcs8PrivateKey);
        return new RsaKeyHandle(rsa, keySizeBits, hasPrivateKey: true);
    }

    /// <summary>
    /// Imports and strictly validates an RFC 5280 DER-encoded SubjectPublicKeyInfo RSA public key (minimum 2048 bits)
    /// into a reusable handle.
    /// </summary>
    /// <param name="spkiPublicKey">The RFC 5280 DER-encoded SubjectPublicKeyInfo RSA public key.</param>
    /// <returns>A disposable <see cref="RsaKeyHandle"/> capable of verifying signatures.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="spkiPublicKey"/> is empty.</exception>
    /// <exception cref="KeyFormatException">Thrown when the DER encoding is malformed, contains trailing bytes, or has a modulus below 2048 bits.</exception>
    public static RsaKeyHandle ImportPublicKey(ReadOnlySpan<byte> spkiPublicKey)
    {
        var (rsa, keySizeBits) = RsaCore.ImportPublicKeyInstance(spkiPublicKey);
        return new RsaKeyHandle(rsa, keySizeBits, hasPrivateKey: false);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the cached RSA private key.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns>The RSA signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> or <paramref name="padding"/> is unsupported.</exception>
    public byte[] Sign(
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            EnsurePrivateKey();
            RsaCore.ValidateSignVerifyParameters(hashAlgorithm, padding);
            return RsaCore.SignValidatedInstance(key!, SignatureSizeInBytes, data, hashAlgorithm, padding);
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
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/> using the cached RSA private key.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <param name="destination">The destination buffer (at least <see cref="SignatureSizeInBytes"/> bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown if this handle was imported from a public key only.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> or <paramref name="padding"/> is unsupported.</exception>
    public bool TrySign(
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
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
            RsaCore.ValidateSignVerifyParameters(hashAlgorithm, padding);
            return RsaCore.TrySignValidatedInstance(key!, SignatureSizeInBytes, data, hashAlgorithm, padding, destination, out bytesWritten);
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
    /// Verifies an RSA signature using the cached key handle.
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The RSA signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or has the wrong length.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="hashAlgorithm"/> or <paramref name="padding"/> is unsupported.</exception>
    public bool Verify(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            RsaCore.ValidateSignVerifyParameters(hashAlgorithm, padding);
            return RsaCore.VerifyValidatedInstance(key!, SignatureSizeInBytes, data, signature, hashAlgorithm, padding);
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
            throw new InvalidOperationException("Cannot sign using an RSA public key handle.");
        }
    }
}
