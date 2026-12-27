#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Primitives.MLDsa;

/// <summary>
/// ML-DSA (Module-Lattice-Based Digital Signature Algorithm) implementation supporting all target frameworks
/// and operating systems. Implements NIST FIPS 204 by delegating to .NET's native <c>MLDsa</c> when
/// available on .NET 10+ and transparently falling back to HeroCrypt's pure-managed implementation otherwise.
/// </summary>
/// <remarks>
/// <para>
/// ML-DSA (formerly CRYSTALS-Dilithium) provides quantum-resistant digital signatures based on
/// the hardness of the Module Learning With Errors (MLWE) and Module Short Integer Solution (MSIS) problems.
/// </para>
/// <para><b>Standard:</b> NIST FIPS 204</para>
/// <para><b>Security Basis:</b> MLWE and MSIS hardness assumptions</para>
/// <para><b>Platform Support:</b></para>
/// <list type="bullet">
///   <item>
///     <term>Windows / Linux (.NET 10+ with native CNG / OpenSSL 3.5+)</term>
///     <description>Delegates to native .NET BCL <c>System.Security.Cryptography.MLDsa</c> for platform acceleration.</description>
///   </item>
///   <item>
///     <term>macOS, older Windows/Linux, .NET 8/9, .NET Standard 2.0/2.1</term>
///     <description>Executes HeroCrypt's pure-managed FIPS 204 implementation seamlessly.</description>
///   </item>
/// </list>
/// </remarks>
public sealed class MLDsaCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="MLDsaCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public MLDsaCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

#if NET10_0_OR_GREATER
    internal static bool IsNativeSupported => SystemMLDsa.IsSupported;
#else
    internal static bool IsNativeSupported => false;
#endif

    /// <summary>
    /// ML-DSA security levels (FIPS 204).
    /// </summary>
    public enum SecurityLevel
    {
        /// <summary>ML-DSA-44 (Dilithium2): ~128-bit post-quantum security, compact signatures.</summary>
        MLDsa44,

        /// <summary>ML-DSA-65 (Dilithium3): ~192-bit post-quantum security, balanced.</summary>
        MLDsa65,

        /// <summary>ML-DSA-87 (Dilithium5): ~256-bit post-quantum security, maximum security.</summary>
        MLDsa87
    }

#if !NET10_0_OR_GREATER
    /// <summary>
    /// Represents a disposable ML-DSA public key for signature verification on target frameworks prior to .NET 10.
    /// </summary>
    public sealed class MLDsaPublicKey : IDisposable
    {
        private ManagedMLDsa.KeyState? state;
        private bool disposed;

        /// <summary>
        /// Gets the security level of this public key.
        /// </summary>
        public SecurityLevel Level { get; }

        /// <summary>
        /// Gets the signature size in bytes for this parameter set.
        /// </summary>
        public int SignatureSizeInBytes { get; }

        /// <summary>
        /// Gets the raw public key size in bytes for this parameter set.
        /// </summary>
        public int PublicKeySizeInBytes { get; }

        internal MLDsaPublicKey(ManagedMLDsa.KeyState state)
        {
            this.state = state;
            Level = state.Params.Level;
            SignatureSizeInBytes = state.Params.SignatureSize;
            PublicKeySizeInBytes = state.Params.PublicKeySize;
        }

        /// <summary>
        /// Verifies a signature over <paramref name="data"/> with optional domain separation <paramref name="context"/>.
        /// </summary>
        /// <param name="data">The message bytes that were signed.</param>
        /// <param name="signature">The signature bytes to verify.</param>
        /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
        /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
        {
            return GetStateOrThrow().VerifyData(data, signature, context);
        }

        /// <summary>
        /// Exports the raw FIPS 204 public key bytes.
        /// </summary>
        /// <returns>The raw public key bytes.</returns>
        public byte[] ExportMLDsaPublicKey() => GetStateOrThrow().ExportPublicKey();

        /// <summary>
        /// Exports the public key in DER-encoded SubjectPublicKeyInfo format.
        /// </summary>
        /// <returns>The SubjectPublicKeyInfo DER bytes.</returns>
        public byte[] ExportSubjectPublicKeyInfo() => GetStateOrThrow().ExportSubjectPublicKeyInfo();

        /// <summary>
        /// Exports the public key in SubjectPublicKeyInfo PEM format.
        /// </summary>
        /// <returns>The PEM-encoded public key.</returns>
        public string ExportSubjectPublicKeyInfoPem() => GetStateOrThrow().ExportSubjectPublicKeyInfoPem();

        /// <summary>
        /// Disposes the key instance.
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                state?.Dispose();
                state = null;
                disposed = true;
            }
        }

        private ManagedMLDsa.KeyState GetStateOrThrow()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
            return state ?? throw new InvalidOperationException("Key is not available.");
        }
    }
#endif

    /// <summary>
    /// Represents an ML-DSA key pair for signing and verification.
    /// </summary>
    public sealed class MLDsaKeyPair : IDisposable
    {
#if NET10_0_OR_GREATER
        private SystemMLDsa? nativeKey;
#endif
        private ManagedMLDsa.KeyState? managedKey;
        private bool disposed;

        /// <summary>
        /// Gets the public key in SubjectPublicKeyInfo PEM format.
        /// </summary>
        public string PublicKeyPem { get; }

        /// <summary>
        /// Gets the secret key in PKCS#8 PEM format on demand.
        /// </summary>
        /// <remarks>
        /// This property exports the private key lazily so managed strings containing private key
        /// material are never materialized unless explicitly requested. Prefer
        /// <see cref="ExportPkcs8PrivateKey"/> or <see cref="ExportPrivateKey()"/> when
        /// zeroizable byte buffers are desired.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string SecretKeyPem => ExportSecretKeyPem();

        /// <summary>
        /// Gets the security level of this key pair.
        /// </summary>
        public SecurityLevel Level { get; }

        /// <summary>
        /// Gets the signature size in bytes for this key pair's parameter set.
        /// </summary>
        public int SignatureSizeInBytes { get; }

        /// <summary>
        /// Gets the raw public key size in bytes for this key pair's parameter set.
        /// </summary>
        public int PublicKeySizeInBytes { get; }

        /// <summary>
        /// Gets the raw private key size in bytes for this key pair's parameter set.
        /// </summary>
        public int PrivateKeySizeInBytes { get; }

#if NET10_0_OR_GREATER
        internal MLDsaKeyPair(SystemMLDsa key, SecurityLevel level)
        {
            ArgumentNullException.ThrowIfNull(key);

            try
            {
                nativeKey = key;
                Level = level;
                SignatureSizeInBytes = key.Algorithm.SignatureSizeInBytes;
                PublicKeySizeInBytes = key.Algorithm.PublicKeySizeInBytes;
                PrivateKeySizeInBytes = key.Algorithm.PrivateKeySizeInBytes;
                PublicKeyPem = key.ExportSubjectPublicKeyInfoPem();
            }
            catch
            {
                nativeKey = null;
                key.Dispose();
                throw;
            }
        }
#endif

        internal MLDsaKeyPair(ManagedMLDsa.KeyState key)
        {
            try
            {
                managedKey = key;
                Level = key.Params.Level;
                SignatureSizeInBytes = key.Params.SignatureSize;
                PublicKeySizeInBytes = key.Params.PublicKeySize;
                PrivateKeySizeInBytes = key.Params.PrivateKeySize;
                PublicKeyPem = key.ExportSubjectPublicKeyInfoPem();
            }
            catch
            {
                managedKey = null;
                key.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Exports the secret key in PKCS#8 PEM format.
        /// </summary>
        /// <returns>The PKCS#8 PEM-encoded private key.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string ExportSecretKeyPem()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportPkcs8PrivateKeyPem();
            }
#endif
            return managedKey!.ExportPkcs8PrivateKeyPem();
        }

        /// <summary>
        /// Exports the public key in DER-encoded SubjectPublicKeyInfo format.
        /// </summary>
        /// <returns>The SubjectPublicKeyInfo DER bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportSubjectPublicKeyInfo()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportSubjectPublicKeyInfo();
            }
#endif
            return managedKey!.ExportSubjectPublicKeyInfo();
        }

        /// <summary>
        /// Attempts to export the public key in DER-encoded SubjectPublicKeyInfo format into a span.
        /// </summary>
        /// <param name="destination">The buffer to receive the DER bytes.</param>
        /// <param name="bytesWritten">The number of bytes written to <paramref name="destination"/>.</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public bool TryExportSubjectPublicKeyInfo(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.TryExportSubjectPublicKeyInfo(destination, out bytesWritten);
            }
#endif
            return managedKey!.TryExportSubjectPublicKeyInfo(destination, out bytesWritten);
        }

        /// <summary>
        /// Exports the private key in DER-encoded PKCS#8 PrivateKeyInfo format.
        /// </summary>
        /// <returns>The PKCS#8 DER bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPkcs8PrivateKey()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportPkcs8PrivateKey();
            }
#endif
            return managedKey!.ExportPkcs8PrivateKey();
        }

        /// <summary>
        /// Attempts to export the private key in DER-encoded PKCS#8 PrivateKeyInfo format into a span.
        /// </summary>
        /// <param name="destination">The buffer to receive the DER bytes.</param>
        /// <param name="bytesWritten">The number of bytes written to <paramref name="destination"/>.</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.TryExportPkcs8PrivateKey(destination, out bytesWritten);
            }
#endif
            return managedKey!.TryExportPkcs8PrivateKey(destination, out bytesWritten);
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA public key bytes.
        /// </summary>
        /// <returns>The raw public key bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPublicKey()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportMLDsaPublicKey();
            }
#endif
            return managedKey!.ExportPublicKey();
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA public key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the public key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPublicKey(Span<byte> destination)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.ExportMLDsaPublicKey(destination);
                return;
            }
#endif
            managedKey!.ExportPublicKey(destination);
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA private key bytes.
        /// </summary>
        /// <returns>The raw private key bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateKey()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportMLDsaPrivateKey();
            }
#endif
            return managedKey!.ExportPrivateKey();
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA private key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the private key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateKey(Span<byte> destination)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.ExportMLDsaPrivateKey(destination);
                return;
            }
#endif
            managedKey!.ExportPrivateKey(destination);
        }

        /// <summary>
        /// Exports the 32-byte FIPS 204 ML-DSA private seed when supported by the key.
        /// </summary>
        /// <returns>The 32-byte private seed. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateSeed()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportMLDsaPrivateSeed();
            }
#endif
            return managedKey!.ExportPrivateSeed();
        }

        /// <summary>
        /// Exports the 32-byte FIPS 204 ML-DSA private seed into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the 32-byte private seed.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateSeed(Span<byte> destination)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.ExportMLDsaPrivateSeed(destination);
                return;
            }
#endif
            managedKey!.ExportPrivateSeed(destination);
        }

        /// <summary>
        /// Signs data using this key pair.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns>The signature.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is null.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        /// <exception cref="CryptographicException">Thrown if signing fails.</exception>
        public byte[] Sign(byte[] data, byte[]? context = null)
        {
            PqcPemHelper.ThrowIfNull(data);
            return Sign(data.AsSpan(), context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
        }

        /// <summary>
        /// Signs data and returns the signature as a byte array.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns>The signature.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
        {
            ThrowIfDisposed();
            ValidateContext(context);

            var signature = new byte[SignatureSizeInBytes];
            Sign(data, signature, context);
            return signature;
        }

        /// <summary>
        /// Signs data directly into the caller-provided destination span.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="destination">The buffer to receive the signature.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes or <paramref name="destination"/> has an invalid length.</exception>
        public void Sign(ReadOnlySpan<byte> data, Span<byte> destination, ReadOnlySpan<byte> context = default)
        {
            ThrowIfDisposed();
            ValidateContext(context);
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.SignData(data, destination, context);
                return;
            }
#endif
            managedKey!.SignData(data, destination, context);
        }

        /// <summary>
        /// Attempts to sign data directly into the caller-provided destination span.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="destination">The buffer to receive the signature.</param>
        /// <param name="bytesWritten">The number of signature bytes written on success.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> context = default)
        {
            ThrowIfDisposed();
            ValidateContext(context);

            var required = SignatureSizeInBytes;
            if (destination.Length < required)
            {
                bytesWritten = 0;
                return false;
            }

            Sign(data, destination[..required], context);
            bytesWritten = required;
            return true;
        }

        /// <summary>
        /// Securely disposes of the underlying key material.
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
    }

    /// <summary>
    /// Checks if ML-DSA is supported on the current platform.
    /// Always returns <see langword="true"/> because HeroCrypt provides a portable pure-managed FIPS 204
    /// fallback whenever native OS PQC support is unavailable.
    /// </summary>
    /// <returns><see langword="true"/>.</returns>
    public bool IsSupported()
    {
        _ = policy;
        return true;
    }

    /// <summary>
    /// Generates a new ML-DSA key pair for the specified security level.
    /// </summary>
    /// <param name="level">The desired security level.</param>
    /// <returns>A new ML-DSA key pair.</returns>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public MLDsaKeyPair GenerateKeyPair(SecurityLevel level = SecurityLevel.MLDsa65)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var algorithm = ToMLDsaAlgorithm(level);
            var key = SystemMLDsa.GenerateKey(algorithm);
            return new MLDsaKeyPair(key, level);
        }
#endif
        return new MLDsaKeyPair(ManagedMLDsa.GenerateKey(level));
    }

    /// <summary>
    /// Signs data using a PKCS#8 private key PEM, enforcing that the imported key matches <paramref name="securityBits"/>.
    /// </summary>
    /// <param name="privateKeyPem">The private key in PEM format (<c>PRIVATE KEY</c>).</param>
    /// <param name="data">The data to sign.</param>
    /// <param name="securityBits">The required security level in bits (128 for ML-DSA-44, 192 for ML-DSA-65, 256 for ML-DSA-87).</param>
    /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
    /// <returns>The signature.</returns>
    public byte[] Sign(string privateKeyPem, byte[] data, int securityBits, byte[]? context = null)
    {
        PqcPemHelper.ThrowIfNull(data);

        if (securityBits <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(securityBits), securityBits, "Security bits must be positive.");
        }

        var expectedLevel = GetRecommendedLevel(securityBits);
        return Sign(privateKeyPem, data.AsSpan(), expectedLevel, context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Signs data using a PKCS#8 private key PEM, enforcing that the imported key matches <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="privateKeyPem">The private key in PEM format (<c>PRIVATE KEY</c>).</param>
    /// <param name="data">The data to sign.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
    /// <returns>The signature.</returns>
    public byte[] Sign(string privateKeyPem, ReadOnlySpan<byte> data, SecurityLevel expectedLevel, ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var keyPair = ImportPrivateKey(privateKeyPem, expectedLevel);
        return keyPair.Sign(data, context);
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, byte[] data, byte[] signature, byte[]? context = null)
    {
        PqcPemHelper.ThrowIfNull(data);
        PqcPemHelper.ThrowIfNull(signature);

        return Verify(
            publicKeyPem,
            data.AsSpan(),
            signature.AsSpan(),
            context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key, enforcing that the key matches <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, byte[] data, byte[] signature, SecurityLevel expectedLevel, byte[]? context = null)
    {
        PqcPemHelper.ThrowIfNull(data);
        PqcPemHelper.ThrowIfNull(signature);

        return Verify(
            publicKeyPem,
            data.AsSpan(),
            signature.AsSpan(),
            expectedLevel,
            context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key with a span-based API.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportPublicKey(publicKeyPem);
        return key.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key with a span-based API, enforcing <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(
        string publicKeyPem,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        SecurityLevel expectedLevel,
        ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportPublicKey(publicKeyPem, expectedLevel);
        return key.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Verifies a signature using a raw FIPS 204 ML-DSA public key.
    /// </summary>
    /// <param name="level">The ML-DSA parameter set.</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes.</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool VerifyRaw(
        SecurityLevel level,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportRawPublicKey(level, publicKey);
        return key.VerifyData(data, signature, context);
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKey(string publicKeyPem, SecurityLevel expectedLevel)
    {
        ValidateSecurityLevel(expectedLevel);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, expectedLevel);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        if (SystemMLDsa.IsSupported)
        {
            var key = SystemMLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
            try
            {
                if (expectedLevel.HasValue)
                {
                    ValidateLevel(key, expectedLevel.Value);
                }

                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        var state = ManagedMLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("ML-DSA key parameter set does not match the selected security level.");
            }

            return new ManagedSystemMLDsa(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 204 ML-DSA public key.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportRawPublicKey(SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

        if (SystemMLDsa.IsSupported)
        {
            return SystemMLDsa.ImportMLDsaPublicKey(ToMLDsaAlgorithm(level), publicKey);
        }

        return new ManagedSystemMLDsa(ManagedMLDsa.ImportRawPublicKey(level, publicKey));
    }
#else
    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable <see cref="MLDsaPublicKey"/> instance for verification.</returns>
    public MLDsaPublicKey ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaPublicKey"/> instance for verification.</returns>
    public MLDsaPublicKey ImportPublicKey(string publicKeyPem, SecurityLevel expectedLevel)
    {
        ValidateSecurityLevel(expectedLevel);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, expectedLevel);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaPublicKey"/> instance for verification.</returns>
    public MLDsaPublicKey ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        var state = ManagedMLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("ML-DSA key parameter set does not match the selected security level.");
            }

            return new MLDsaPublicKey(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 204 ML-DSA public key.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>A disposable <see cref="MLDsaPublicKey"/> instance for verification.</returns>
    public MLDsaPublicKey ImportRawPublicKey(SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();
        return new MLDsaPublicKey(ManagedMLDsa.ImportRawPublicKey(level, publicKey));
    }
#endif

    /// <summary>
    /// Imports a private key from a strict <c>PRIVATE KEY</c> PKCS#8 PEM block.
    /// </summary>
    /// <param name="privateKeyPem">The PKCS#8 private key in PEM format.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateKey(string privateKeyPem, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        var der = PqcPemHelper.DecodePem(privateKeyPem, PqcPemHelper.PrivateKeyLabel, nameof(privateKeyPem));
        try
        {
            return ImportPrivateKeyFromDer(der, expectedLevel);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(der);
        }
    }

    /// <summary>
    /// Imports a private key from DER-encoded PKCS#8 PrivateKeyInfo bytes.
    /// </summary>
    /// <param name="pkcs8PrivateKey">The PKCS#8 DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateKeyFromDer(ReadOnlySpan<byte> pkcs8PrivateKey, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(pkcs8PrivateKey);

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var key = SystemMLDsa.ImportPkcs8PrivateKey(pkcs8PrivateKey);
            try
            {
                var actualLevel = ToSecurityLevel(key.Algorithm);
                if (expectedLevel.HasValue)
                {
                    ValidateLevel(key, expectedLevel.Value);
                }

                return new MLDsaKeyPair(key, actualLevel);
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
#endif
        var state = ManagedMLDsa.ImportPkcs8PrivateKey(pkcs8PrivateKey);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("ML-DSA key parameter set does not match the selected security level.");
            }

            return new MLDsaKeyPair(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 204 ML-DSA private key.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="privateKey">The raw private key bytes.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportRawPrivateKey(SecurityLevel level, ReadOnlySpan<byte> privateKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var key = SystemMLDsa.ImportMLDsaPrivateKey(ToMLDsaAlgorithm(level), privateKey);
            return new MLDsaKeyPair(key, level);
        }
#endif
        return new MLDsaKeyPair(ManagedMLDsa.ImportRawPrivateKey(level, privateKey));
    }

    /// <summary>
    /// Imports a 32-byte FIPS 204 ML-DSA private seed.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="seed">The 32-byte private seed.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateSeed(SecurityLevel level, ReadOnlySpan<byte> seed)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var key = SystemMLDsa.ImportMLDsaPrivateSeed(ToMLDsaAlgorithm(level), seed);
            return new MLDsaKeyPair(key, level);
        }
#endif
        return new MLDsaKeyPair(ManagedMLDsa.ImportPrivateSeed(level, seed));
    }

    /// <summary>
    /// Gets recommended security level based on required security bits.
    /// </summary>
    /// <param name="securityBits">Desired post-quantum security level in bits.</param>
    /// <returns>Recommended ML-DSA security level.</returns>
    public static SecurityLevel GetRecommendedLevel(int securityBits)
    {
        return securityBits switch
        {
            <= 128 => SecurityLevel.MLDsa44,
            <= 192 => SecurityLevel.MLDsa65,
            _ => SecurityLevel.MLDsa87
        };
    }

    /// <summary>
    /// Gets information about a specific security level.
    /// </summary>
    /// <param name="level">The security level.</param>
    /// <returns>Tuple of (security bits, signature size, description).</returns>
    public static (int SecurityBits, int SignatureSize, string Description) GetLevelInfo(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLDsa44 => (128, 2420, "ML-DSA-44: ~128-bit post-quantum security, compact signatures"),
            SecurityLevel.MLDsa65 => (192, 3309, "ML-DSA-65: ~192-bit post-quantum security, recommended"),
            SecurityLevel.MLDsa87 => (256, 4627, "ML-DSA-87: ~256-bit post-quantum security, maximum"),
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

#if NET10_0_OR_GREATER
    internal static void ValidateLevel(SystemMLDsa key, SecurityLevel level)
    {
        if (key.Algorithm != ToMLDsaAlgorithm(level))
        {
            throw new CryptographicException("ML-DSA key parameter set does not match the selected security level.");
        }
    }

    internal static MLDsaAlgorithm ToMLDsaAlgorithm(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLDsa44 => MLDsaAlgorithm.MLDsa44,
            SecurityLevel.MLDsa65 => MLDsaAlgorithm.MLDsa65,
            SecurityLevel.MLDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

    internal static SecurityLevel ToSecurityLevel(MLDsaAlgorithm algorithm)
    {
        if (algorithm == MLDsaAlgorithm.MLDsa44)
        {
            return SecurityLevel.MLDsa44;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa65)
        {
            return SecurityLevel.MLDsa65;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa87)
        {
            return SecurityLevel.MLDsa87;
        }

        throw new NotSupportedException($"Unsupported ML-DSA algorithm: {algorithm.Name}");
    }

    private sealed class ManagedSystemMLDsa : SystemMLDsa
    {
        private ManagedMLDsa.KeyState? state;

        internal ManagedSystemMLDsa(ManagedMLDsa.KeyState state)
            : base(ToMLDsaAlgorithm(state.Params.Level))
        {
            this.state = state;
        }

        protected override void ExportMLDsaPrivateKeyCore(Span<byte> destination) =>
            GetState().ExportPrivateKey(destination);

        protected override void ExportMLDsaPrivateSeedCore(Span<byte> destination) =>
            GetState().ExportPrivateSeed(destination);

        protected override void ExportMLDsaPublicKeyCore(Span<byte> destination) =>
            GetState().ExportPublicKey(destination);

        protected override void SignDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, Span<byte> destination) =>
            GetState().SignData(data, destination, context);

        protected override void SignMuCore(ReadOnlySpan<byte> externalMu, Span<byte> destination) =>
            GetState().SignMu(externalMu, destination);

        protected override void SignPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string hashAlgorithmOid, Span<byte> destination) =>
            throw new NotSupportedException("HashML-DSA pre-hash signing is not supported by the managed fallback.");

        protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten) =>
            GetState().TryExportPkcs8PrivateKey(destination, out bytesWritten);

        protected override bool VerifyDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) =>
            GetState().VerifyData(data, signature, context);

        protected override bool VerifyMuCore(ReadOnlySpan<byte> externalMu, ReadOnlySpan<byte> signature) =>
            GetState().VerifyMu(externalMu, signature);

        protected override bool VerifyPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string hashAlgorithmOid, ReadOnlySpan<byte> signature) =>
            throw new NotSupportedException("HashML-DSA pre-hash verification is not supported by the managed fallback.");

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                state?.Dispose();
                state = null;
            }

            base.Dispose(disposing);
        }

        private ManagedMLDsa.KeyState GetState() =>
            state ?? throw new ObjectDisposedException(nameof(ManagedSystemMLDsa));
    }
#endif

    private static void ValidateSecurityLevel(SecurityLevel level)
    {
        if (level is not (SecurityLevel.MLDsa44 or SecurityLevel.MLDsa65 or SecurityLevel.MLDsa87))
        {
            throw new ArgumentException($"Unknown security level: {level}", nameof(level));
        }
    }

    private void EnsureAllowed()
    {
        policy.ValidateSignature("ML-DSA");
    }

    private static void ValidateContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }
    }
}
#if NET10_0_OR_GREATER && !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
