#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.Hybrid;
#endif
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// NIST FIPS 204 ML-DSA parameter sets supported by <see cref="MLDsaOperations"/>.
/// </summary>
public enum MLDsaSecurityLevel
{
    /// <summary>ML-DSA-44: ~128-bit post-quantum security, compact signatures (2420 bytes).</summary>
    MLDsa44 = 44,

    /// <summary>ML-DSA-65: ~192-bit post-quantum security, balanced (3309 bytes).</summary>
    MLDsa65 = 65,

    /// <summary>ML-DSA-87: ~256-bit post-quantum security, maximum security (4627 bytes).</summary>
    MLDsa87 = 87
}

/// <summary>
/// Disposable binary ML-DSA key pair holding DER (PKCS#8 / SPKI) and raw FIPS 204 key representations.
/// Disposing clears the private key buffers in place and releases any underlying native or managed key handle.
/// </summary>
/// <remarks>
/// <para>
/// Thread-safe for concurrent <see cref="Sign"/>, <see cref="TrySign"/>, and <see cref="Verify"/> calls.
/// <see cref="Dispose"/> uses lock-free reference counting so disposal is idempotent and defers clearing
/// private key buffers and releasing underlying key material until all in-flight operations complete, while
/// rejecting subsequent calls with <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class MLDsaBinaryKeyPair : IDisposable
{
#if NET10_0_OR_GREATER
    private SystemMLDsa? nativeKey;
#endif
    private ManagedMLDsa.KeyState? managedKey;
    private byte[]? pkcs8PrivateKey;
    private byte[]? privateSeed;
    private HandleRefCount refCount = HandleRefCount.Create();

    /// <summary>
    /// Gets the FIPS 204 parameter set of this key pair.
    /// </summary>
    public MLDsaSecurityLevel Level { get; }

    /// <summary>
    /// Gets the DER-encoded SubjectPublicKeyInfo (SPKI) public key bytes.
    /// </summary>
    public byte[] SubjectPublicKeyInfo { get; }

    /// <summary>
    /// Gets the raw FIPS 204 ML-DSA public key bytes.
    /// </summary>
    public byte[] PublicKey { get; }

    /// <summary>
    /// Gets the exact signature size in bytes for this key pair's parameter set.
    /// </summary>
    public int SignatureSizeInBytes { get; }

    /// <summary>
    /// Gets the DER-encoded PKCS#8 PrivateKeyInfo bytes.
    /// The returned buffer is securely cleared in place when <see cref="Dispose"/> is called.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] Pkcs8PrivateKey
    {
        get
        {
            if (!refCount.TryAddRef())
            {
                ThrowDisposed();
            }

            try
            {
                return pkcs8PrivateKey!;
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }
    }

    /// <summary>
    /// Gets the 32-byte FIPS 204 ML-DSA private seed.
    /// The returned buffer is securely cleared in place when <see cref="Dispose"/> is called.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PrivateSeed
    {
        get
        {
            if (!refCount.TryAddRef())
            {
                ThrowDisposed();
            }

            try
            {
                return privateSeed!;
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }
    }

#if NET10_0_OR_GREATER
    internal MLDsaBinaryKeyPair(
        SystemMLDsa key,
        MLDsaSecurityLevel level,
        byte[] pkcs8PrivateKey,
        byte[] privateSeed,
        byte[] subjectPublicKeyInfo,
        byte[] publicKey)
    {
        nativeKey = key;
        Level = level;
        this.pkcs8PrivateKey = pkcs8PrivateKey;
        this.privateSeed = privateSeed;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        PublicKey = publicKey;
        SignatureSizeInBytes = key.Algorithm.SignatureSizeInBytes;
    }
#endif

    internal MLDsaBinaryKeyPair(
        ManagedMLDsa.KeyState key,
        MLDsaSecurityLevel level,
        byte[] pkcs8PrivateKey,
        byte[] privateSeed,
        byte[] subjectPublicKeyInfo,
        byte[] publicKey)
    {
        managedKey = key;
        Level = level;
        this.pkcs8PrivateKey = pkcs8PrivateKey;
        this.privateSeed = privateSeed;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        PublicKey = publicKey;
        SignatureSizeInBytes = key.Params.SignatureSize;
    }

    /// <summary>
    /// Signs <paramref name="data"/> directly using the cached key handle without re-importing.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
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
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> context = default)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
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
                nativeKey.SignData(data, destination[..SignatureSizeInBytes], context);
                bytesWritten = SignatureSizeInBytes;
                return true;
            }
#endif
            managedKey!.SignData(data, destination[..SignatureSizeInBytes], context);
            bytesWritten = SignatureSizeInBytes;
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
    /// Verifies an ML-DSA signature directly using the cached key handle without re-importing.
    /// Zero-allocation on .NET 10+ when native OS ML-DSA support is available.
    /// </summary>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or wrong length.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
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
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Securely clears all private key buffers in place and releases the underlying key handle.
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
        var pkcs8 = Interlocked.Exchange(ref pkcs8PrivateKey, null);
        if (pkcs8 != null)
        {
            SecureMemoryOperations.SecureClear(pkcs8);
        }

        var seed = Interlocked.Exchange(ref privateSeed, null);
        if (seed != null)
        {
            SecureMemoryOperations.SecureClear(seed);
        }

#if NET10_0_OR_GREATER
        Interlocked.Exchange(ref nativeKey, null)?.Dispose();
#endif
        Interlocked.Exchange(ref managedKey, null)?.Dispose();
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDisposed()
    {
        throw new ObjectDisposedException(GetType().FullName);
    }
}

/// <summary>
/// Stateless, lock-free, binary <see cref="ReadOnlySpan{T}"/> hot-path operations for NIST FIPS 204 ML-DSA
/// (ML-DSA-44, ML-DSA-65, and ML-DSA-87) without UTF-8 or PEM round-trips.
/// </summary>
/// <remarks>
/// <para>
/// Available across all target frameworks and operating systems: delegates to native .NET BCL
/// <c>System.Security.Cryptography.MLDsa</c> on .NET 10+ when supported by the OS, and transparently
/// executes HeroCrypt's pure-managed FIPS 204 implementation everywhere else (including macOS,
/// older Windows/Linux, .NET 8/9, and .NET Standard 2.0/2.1).
/// </para>
/// <para>
/// <b>Production Readiness &amp; Side-Channel Guidance:</b>
/// On .NET 10+ with OS support (Windows CNG / OpenSSL 3.5+), operations delegate to native
/// <c>System.Security.Cryptography.MLDsa</c>. On <c>netstandard2.0</c>–<c>net9.0</c> and platforms
/// without OS native ML-DSA support (such as macOS), operations execute HeroCrypt's pure-managed
/// <c>ManagedMLDsa</c> implementation, which is cross-verified byte-for-byte against BouncyCastle 2.7.0,
/// native .NET 11 <c>MLDsa</c>, and FIPS 204 deterministic known-answer vectors. Pure-managed C# execution
/// below .NET 10 does not provide hardware-verified constant-time guarantees against JIT codegen, cache,
/// or microarchitectural timing side channels; for remotely observable high-assurance signing services,
/// prefer .NET 10+ native ML-DSA or an HSM/KMS boundary.
/// </para>
/// <para>
/// <b>Allocation &amp; Hot-Path Guidance:</b> Stateless calls import the key on each invocation (on .NET 10+
/// Windows CNG, <c>System.Security.Cryptography.MLDsa</c> import allocates a 72 B handle wrapper). For
/// zero-allocation (0 B/op) repeated signing or verification on native .NET 10+, import once via
/// <see cref="MLDsaKeyHandle"/> or call <see cref="MLDsaBinaryKeyPair.TrySign"/> /
/// <see cref="MLDsaBinaryKeyPair.Verify"/>.
/// </para>
/// <para>
/// <b>Exception Contract:</b> Invalid key formats (empty input, malformed DER, trailing DER bytes,
/// wrong raw key length, or mismatched parameter set) always throw <see cref="ArgumentException"/>,
/// <see cref="ArgumentOutOfRangeException"/>, or <see cref="CryptographicException"/>.
/// <see cref="Verify"/> returns <see langword="false"/> only when the public key is valid and the
/// signature fails cryptographic verification (including wrong signature length).
/// </para>
/// </remarks>
public static class MLDsaOperations
{
    /// <summary>
    /// Returns <see langword="true"/> if ML-DSA is supported on the current runtime and OS.
    /// Always returns <see langword="true"/> across all target frameworks and operating systems.
    /// </summary>
    /// <returns><see langword="true"/>.</returns>
    public static bool IsSupported() => true;

    /// <summary>
    /// Generates a new binary ML-DSA key pair returning PKCS#8 DER, SPKI DER, raw public key, and 32-byte private seed.
    /// </summary>
    /// <param name="level">The FIPS 204 parameter set (default: <see cref="MLDsaSecurityLevel.MLDsa65"/>).</param>
    /// <returns>A disposable <see cref="MLDsaBinaryKeyPair"/> whose <see cref="MLDsaBinaryKeyPair.Dispose"/> clears private material.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="level"/> is not a valid ML-DSA parameter set.</exception>
    public static MLDsaBinaryKeyPair GenerateKeyPair(MLDsaSecurityLevel level = MLDsaSecurityLevel.MLDsa65)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var algorithm = ToAlgorithm(level);
            var key = SystemMLDsa.GenerateKey(algorithm);
            byte[]? pkcs8 = null;
            byte[]? seed = null;
            try
            {
                pkcs8 = key.ExportPkcs8PrivateKey();
                seed = key.ExportMLDsaPrivateSeed();
                var spki = key.ExportSubjectPublicKeyInfo();
                var rawPublic = key.ExportMLDsaPublicKey();

                var result = new MLDsaBinaryKeyPair(key, level, pkcs8, seed, spki, rawPublic);
                key = null!;
                pkcs8 = null;
                seed = null;
                return result;
            }
            finally
            {
                key?.Dispose();
                if (pkcs8 != null)
                {
                    SecureMemoryOperations.SecureClear(pkcs8);
                }

                if (seed != null)
                {
                    SecureMemoryOperations.SecureClear(seed);
                }
            }
        }
#endif
        var managed = ManagedMLDsa.GenerateKey(ToCoreLevel(level));
        byte[]? mPkcs8 = null;
        byte[]? mSeed = null;
        try
        {
            mPkcs8 = managed.ExportPkcs8PrivateKey();
            mSeed = managed.ExportPrivateSeed();
            var mSpki = managed.ExportSubjectPublicKeyInfo();
            var mRawPublic = managed.ExportPublicKey();

            var result = new MLDsaBinaryKeyPair(managed, level, mPkcs8, mSeed, mSpki, mRawPublic);
            managed = null!;
            mPkcs8 = null;
            mSeed = null;
            return result;
        }
        finally
        {
            managed?.Dispose();
            if (mPkcs8 != null)
            {
                SecureMemoryOperations.SecureClear(mPkcs8);
            }

            if (mSeed != null)
            {
                SecureMemoryOperations.SecureClear(mSeed);
            }
        }
    }

    /// <summary>
    /// Signs <paramref name="data"/> using a binary ML-DSA private key (PKCS#8 DER, or raw seed / raw private key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="privateKey"/> is empty or <paramref name="context"/> exceeds 255 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="privateKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    public static byte[] Sign(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        ValidateKeyAndContext(privateKey, nameof(privateKey), context, expectedLevel);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            using var key = ImportNativePrivateKey(privateKey, expectedLevel);
            var signature = new byte[key.Algorithm.SignatureSizeInBytes];
            key.SignData(data, signature, context);
            return signature;
        }
#endif
        using var managed = ImportManagedPrivateKey(privateKey, expectedLevel);
        var managedSig = new byte[managed.Params.SignatureSize];
        managed.SignData(data, managedSig, context);
        return managedSig;
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/> using a binary ML-DSA private key.
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    public static bool TrySign(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        ValidateKeyAndContext(privateKey, nameof(privateKey), context, expectedLevel);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            using var key = ImportNativePrivateKey(privateKey, expectedLevel);
            var required = key.Algorithm.SignatureSizeInBytes;
            if (destination.Length < required)
            {
                bytesWritten = 0;
                return false;
            }

            key.SignData(data, destination[..required], context);
            bytesWritten = required;
            return true;
        }
#endif
        using var managed = ImportManagedPrivateKey(privateKey, expectedLevel);
        var managedRequired = managed.Params.SignatureSize;
        if (destination.Length < managedRequired)
        {
            bytesWritten = 0;
            return false;
        }

        managed.SignData(data, destination[..managedRequired], context);
        bytesWritten = managedRequired;
        return true;
    }

    /// <summary>
    /// Verifies an ML-DSA signature using a binary public key (SPKI DER, or raw FIPS 204 public key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="publicKey">SubjectPublicKeyInfo DER public key, or raw ML-DSA public key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the key is valid and the signature is invalid or wrong length.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="publicKey"/> is empty or <paramref name="context"/> exceeds 255 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="publicKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    public static bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        ValidateKeyAndContext(publicKey, nameof(publicKey), context, expectedLevel);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            using var key = ImportNativePublicKey(publicKey, expectedLevel);
            if (signature.Length != key.Algorithm.SignatureSizeInBytes)
            {
                return false;
            }

            return key.VerifyData(data, signature, context);
        }
#endif
        using var managed = ImportManagedPublicKey(publicKey, expectedLevel);
        if (signature.Length != managed.Params.SignatureSize)
        {
            return false;
        }

        return managed.VerifyData(data, signature, context);
    }

    internal static void ValidateKeyAndContext(
        ReadOnlySpan<byte> key,
        string keyParamName,
        ReadOnlySpan<byte> context,
        MLDsaSecurityLevel? expectedLevel)
    {
        if (key.IsEmpty)
        {
            var label = keyParamName == "privateKey" ? "Private key" : "Public key";
            throw new ArgumentException($"{label} cannot be empty.", keyParamName);
        }

        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }
    }

    internal static void ValidateSecurityLevel(MLDsaSecurityLevel level)
    {
        if (level is not (MLDsaSecurityLevel.MLDsa44 or MLDsaSecurityLevel.MLDsa65 or MLDsaSecurityLevel.MLDsa87))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.");
        }
    }

    internal static void EnsureAllowed()
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ML-DSA");
    }

    internal static MLDsaCore.SecurityLevel ToCoreLevel(MLDsaSecurityLevel level)
    {
        return level switch
        {
            MLDsaSecurityLevel.MLDsa44 => MLDsaCore.SecurityLevel.MLDsa44,
            MLDsaSecurityLevel.MLDsa65 => MLDsaCore.SecurityLevel.MLDsa65,
            MLDsaSecurityLevel.MLDsa87 => MLDsaCore.SecurityLevel.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
        };
    }

    internal static MLDsaSecurityLevel FromCoreLevel(MLDsaCore.SecurityLevel level)
    {
        return level switch
        {
            MLDsaCore.SecurityLevel.MLDsa44 => MLDsaSecurityLevel.MLDsa44,
            MLDsaCore.SecurityLevel.MLDsa65 => MLDsaSecurityLevel.MLDsa65,
            MLDsaCore.SecurityLevel.MLDsa87 => MLDsaSecurityLevel.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
        };
    }

    internal static ManagedMLDsa.KeyState ImportManagedPrivateKey(ReadOnlySpan<byte> privateKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var p = ManagedMLDsa.Parameters.FromLevel(ToCoreLevel(expectedLevel.Value));
            if (privateKey.Length == ManagedMLDsa.SeedSize)
            {
                return ManagedMLDsa.ImportPrivateSeed(p, privateKey);
            }

            if (privateKey.Length == p.PrivateKeySize)
            {
                return ManagedMLDsa.ImportRawPrivateKey(p, privateKey);
            }
        }

        var state = ManagedMLDsa.ImportPkcs8PrivateKey(privateKey);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != ToCoreLevel(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA private key parameter set does not match the expected security level.");
            }

            return state;
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    internal static ManagedMLDsa.KeyState ImportManagedPublicKey(ReadOnlySpan<byte> publicKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var p = ManagedMLDsa.Parameters.FromLevel(ToCoreLevel(expectedLevel.Value));
            if (publicKey.Length == p.PublicKeySize)
            {
                return ManagedMLDsa.ImportRawPublicKey(p, publicKey);
            }
        }

        var state = ManagedMLDsa.ImportSubjectPublicKeyInfo(publicKey);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != ToCoreLevel(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA public key parameter set does not match the expected security level.");
            }

            return state;
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

#if NET10_0_OR_GREATER
    internal static MLDsaAlgorithm ToAlgorithm(MLDsaSecurityLevel level)
    {
        return level switch
        {
            MLDsaSecurityLevel.MLDsa44 => MLDsaAlgorithm.MLDsa44,
            MLDsaSecurityLevel.MLDsa65 => MLDsaAlgorithm.MLDsa65,
            MLDsaSecurityLevel.MLDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
        };
    }

    internal static MLDsaSecurityLevel FromAlgorithm(MLDsaAlgorithm algorithm)
    {
        if (algorithm == MLDsaAlgorithm.MLDsa44)
        {
            return MLDsaSecurityLevel.MLDsa44;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa65)
        {
            return MLDsaSecurityLevel.MLDsa65;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa87)
        {
            return MLDsaSecurityLevel.MLDsa87;
        }

        throw new CryptographicException($"Unsupported ML-DSA algorithm '{algorithm.Name}'.");
    }

    internal static SystemMLDsa ImportNativePrivateKey(ReadOnlySpan<byte> privateKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var expectedAlgorithm = ToAlgorithm(expectedLevel.Value);
            if (privateKey.Length == expectedAlgorithm.PrivateSeedSizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPrivateSeed(expectedAlgorithm, privateKey);
            }

            if (privateKey.Length == expectedAlgorithm.PrivateKeySizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPrivateKey(expectedAlgorithm, privateKey);
            }
        }

        PqcPemHelper.ValidateExactDerSequence(privateKey);
        var key = SystemMLDsa.ImportPkcs8PrivateKey(privateKey);
        try
        {
            if (expectedLevel.HasValue && key.Algorithm != ToAlgorithm(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA private key parameter set does not match the expected security level.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static SystemMLDsa ImportNativePublicKey(ReadOnlySpan<byte> publicKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var expectedAlgorithm = ToAlgorithm(expectedLevel.Value);
            if (publicKey.Length == expectedAlgorithm.PublicKeySizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPublicKey(expectedAlgorithm, publicKey);
            }
        }

        PqcPemHelper.ValidateExactDerSequence(publicKey);
        var key = SystemMLDsa.ImportSubjectPublicKeyInfo(publicKey);
        try
        {
            if (expectedLevel.HasValue && key.Algorithm != ToAlgorithm(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA public key parameter set does not match the expected security level.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
#endif
}
#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
