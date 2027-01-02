#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006 // SLH-DSA APIs may be marked experimental in .NET 10+
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
using SystemSlhDsa = System.Security.Cryptography.SlhDsa;
#endif

namespace HeroCrypt.Primitives.SlhDsa;

/// <summary>
/// SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) implementation supporting all target frameworks
/// and operating systems. Implements NIST FIPS 205 (all 12 SHA2 and SHAKE parameter sets) by delegating to
/// .NET's native <c>SlhDsa</c> when available on .NET 10+ and transparently falling back to HeroCrypt's
/// pure-managed implementation otherwise.
/// </summary>
/// <remarks>
/// <para>
/// SLH-DSA (formerly SPHINCS+) provides quantum-resistant digital signatures based solely on
/// the security of hash functions, requiring no number-theoretic or lattice hardness assumptions.
/// </para>
/// <para><b>Standard:</b> NIST FIPS 205 (all 12 SHA2 and SHAKE variants) and RFC 9909 (SPKI / PKCS#8 DER)</para>
/// <para><b>Platform Support:</b></para>
/// <list type="bullet">
///   <item>
///     <term>Windows / Linux (.NET 10+ with native CNG / OpenSSL 3.5+)</term>
///     <description>Delegates to native .NET BCL <c>System.Security.Cryptography.SlhDsa</c> for platform acceleration.</description>
///   </item>
///   <item>
///     <term>macOS, older Windows/Linux, .NET 8/9, .NET Standard 2.0/2.1</term>
///     <description>Executes HeroCrypt's pure-managed FIPS 205 implementation (<c>ManagedSLHDsa</c>) seamlessly.</description>
///   </item>
/// </list>
/// <para>
/// <b>Production Readiness &amp; Side-Channel Guidance:</b>
/// On .NET 10+ with OS support (Windows CNG / OpenSSL 3.5+), operations delegate to native
/// <c>System.Security.Cryptography.SlhDsa</c>. On <c>netstandard2.0</c>–<c>net9.0</c> and platforms
/// without native OS SLH-DSA support (such as macOS), operations execute HeroCrypt's pure-managed
/// <c>ManagedSLHDsa</c> implementation, which is cross-verified byte-for-byte against BouncyCastle 2.7.0
/// across all 12 FIPS 205 parameter sets. Pure-managed C# execution does not provide hardware-verified
/// constant-time guarantees against JIT codegen, cache, or microarchitectural timing side channels; for
/// remotely observable high-assurance signing services, prefer .NET 10+ native SLH-DSA or an HSM/KMS boundary.
/// </para>
/// </remarks>
public sealed class SlhDsaCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="SlhDsaCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public SlhDsaCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

#if NET10_0_OR_GREATER
    internal static bool IsNativeSupported => SystemSlhDsa.IsSupported;
#else
    internal static bool IsNativeSupported => false;
#endif

    /// <summary>
    /// SLH-DSA security levels and variants (FIPS 205: SHA2 and SHAKE families).
    /// </summary>
    public enum SecurityLevel
    {
        /// <summary>SLH-DSA-SHA2-128s: ~128-bit security, small signatures (SHA2).</summary>
        SlhDsa128s,

        /// <summary>SLH-DSA-SHA2-128f: ~128-bit security, fast signing (SHA2).</summary>
        SlhDsa128f,

        /// <summary>SLH-DSA-SHA2-192s: ~192-bit security, small signatures (SHA2).</summary>
        SlhDsa192s,

        /// <summary>SLH-DSA-SHA2-192f: ~192-bit security, fast signing (SHA2).</summary>
        SlhDsa192f,

        /// <summary>SLH-DSA-SHA2-256s: ~256-bit security, small signatures (SHA2).</summary>
        SlhDsa256s,

        /// <summary>SLH-DSA-SHA2-256f: ~256-bit security, fast signing (SHA2).</summary>
        SlhDsa256f,

        /// <summary>SLH-DSA-SHAKE-128s: ~128-bit security, small signatures (SHAKE).</summary>
        SlhDsaShake128s,

        /// <summary>SLH-DSA-SHAKE-128f: ~128-bit security, fast signing (SHAKE).</summary>
        SlhDsaShake128f,

        /// <summary>SLH-DSA-SHAKE-192s: ~192-bit security, small signatures (SHAKE).</summary>
        SlhDsaShake192s,

        /// <summary>SLH-DSA-SHAKE-192f: ~192-bit security, fast signing (SHAKE).</summary>
        SlhDsaShake192f,

        /// <summary>SLH-DSA-SHAKE-256s: ~256-bit security, small signatures (SHAKE).</summary>
        SlhDsaShake256s,

        /// <summary>SLH-DSA-SHAKE-256f: ~256-bit security, fast signing (SHAKE).</summary>
        SlhDsaShake256f
    }

#if !NET10_0_OR_GREATER
    /// <summary>
    /// Represents a disposable SLH-DSA public key for signature verification on target frameworks prior to .NET 10.
    /// </summary>
    public sealed class SlhDsaPublicKey : IDisposable
    {
        private ManagedSLHDsa.KeyState? state;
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

        internal SlhDsaPublicKey(ManagedSLHDsa.KeyState state)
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
        /// <param name="context">Optional FIPS 205 domain separation context (max 255 bytes).</param>
        /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
        {
            return GetStateOrThrow().VerifyData(data, signature, context);
        }

        /// <summary>
        /// Exports the raw FIPS 205 public key bytes.
        /// </summary>
        /// <returns>The raw public key bytes.</returns>
        public byte[] ExportSlhDsaPublicKey() => GetStateOrThrow().ExportPublicKey();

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

        private ManagedSLHDsa.KeyState GetStateOrThrow()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
            return state ?? throw new InvalidOperationException("Key is not available.");
        }
    }
#endif

    /// <summary>
    /// Represents an SLH-DSA key pair for signing and verification.
    /// </summary>
    public sealed class SlhDsaKeyPair : IDisposable
    {
#if NET10_0_OR_GREATER
        private SystemSlhDsa? nativeKey;
#endif
        private ManagedSLHDsa.KeyState? managedKey;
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
        internal SlhDsaKeyPair(SystemSlhDsa key, SecurityLevel level)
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

        internal SlhDsaKeyPair(ManagedSLHDsa.KeyState key)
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
        /// Exports the raw FIPS 205 SLH-DSA public key bytes.
        /// </summary>
        /// <returns>The raw public key bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPublicKey()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportSlhDsaPublicKey();
            }
#endif
            return managedKey!.ExportPublicKey();
        }

        /// <summary>
        /// Exports the raw FIPS 205 SLH-DSA public key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the public key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPublicKey(Span<byte> destination)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.ExportSlhDsaPublicKey(destination);
                return;
            }
#endif
            managedKey!.ExportPublicKey(destination);
        }

        /// <summary>
        /// Exports the raw FIPS 205 SLH-DSA private key bytes.
        /// </summary>
        /// <returns>The raw private key bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateKey()
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                return nativeKey.ExportSlhDsaPrivateKey();
            }
#endif
            return managedKey!.ExportPrivateKey();
        }

        /// <summary>
        /// Exports the raw FIPS 205 SLH-DSA private key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the private key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateKey(Span<byte> destination)
        {
            ThrowIfDisposed();
#if NET10_0_OR_GREATER
            if (nativeKey != null)
            {
                nativeKey.ExportSlhDsaPrivateKey(destination);
                return;
            }
#endif
            managedKey!.ExportPrivateKey(destination);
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
    /// Checks if SLH-DSA is supported on the current platform.
    /// Always returns <see langword="true"/> because HeroCrypt provides a portable pure-managed FIPS 205
    /// fallback whenever native OS PQC support is unavailable.
    /// </summary>
    /// <returns><see langword="true"/>.</returns>
    public bool IsSupported()
    {
        _ = policy;
        return true;
    }

    /// <summary>
    /// Generates a new SLH-DSA key pair for the specified security level.
    /// </summary>
    /// <param name="level">The desired security level (SHA2 or SHAKE variant).</param>
    /// <returns>A new SLH-DSA key pair.</returns>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if the security level is unknown.</exception>
    public SlhDsaKeyPair GenerateKeyPair(SecurityLevel level = SecurityLevel.SlhDsa128s)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemSlhDsa.IsSupported)
        {
            var algorithm = ToSlhDsaAlgorithm(level);
            var key = SystemSlhDsa.GenerateKey(algorithm);
            return new SlhDsaKeyPair(key, level);
        }
#endif
        return new SlhDsaKeyPair(ManagedSLHDsa.GenerateKey(level));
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
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key, enforcing <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="expectedLevel">The required SLH-DSA parameter set.</param>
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
    /// <param name="expectedLevel">The required SLH-DSA parameter set.</param>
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
    /// Verifies a signature using a raw FIPS 205 SLH-DSA public key.
    /// </summary>
    /// <param name="level">The SLH-DSA parameter set.</param>
    /// <param name="publicKey">The raw SLH-DSA public key bytes.</param>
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
        ValidateSecurityLevel(level);
        EnsureAllowed();
        ValidateContext(context);
#if NET10_0_OR_GREATER
        if (!SystemSlhDsa.IsSupported)
        {
            return ManagedSLHDsa.VerifyRaw(level, publicKey, data, signature, context);
        }

        using var key = ImportRawPublicKey(level, publicKey);
        return key.VerifyData(data, signature, context);
#else
        return ManagedSLHDsa.VerifyRaw(level, publicKey, data, signature, context);
#endif
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable SLH-DSA instance for verification.</returns>
    public SystemSlhDsa ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="expectedLevel">The required SLH-DSA parameter set.</param>
    /// <returns>A disposable SLH-DSA instance for verification.</returns>
    public SystemSlhDsa ImportPublicKey(string publicKeyPem, SecurityLevel expectedLevel)
    {
        ValidateSecurityLevel(expectedLevel);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, expectedLevel);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required SLH-DSA parameter set.</param>
    /// <returns>A disposable SLH-DSA instance for verification.</returns>
    public SystemSlhDsa ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        if (SystemSlhDsa.IsSupported)
        {
            var key = SystemSlhDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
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

        var state = ManagedSLHDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("SLH-DSA key parameter set does not match the selected security level.");
            }

            return new ManagedSystemSlhDsa(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 205 SLH-DSA public key.
    /// </summary>
    /// <param name="level">The SLH-DSA security level.</param>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>A disposable SLH-DSA instance for verification.</returns>
    public SystemSlhDsa ImportRawPublicKey(SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

        if (SystemSlhDsa.IsSupported)
        {
            return SystemSlhDsa.ImportSlhDsaPublicKey(ToSlhDsaAlgorithm(level), publicKey);
        }

        return new ManagedSystemSlhDsa(ManagedSLHDsa.ImportRawPublicKey(level, publicKey));
    }
#else
    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable <see cref="SlhDsaPublicKey"/> instance for verification.</returns>
    public SlhDsaPublicKey ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="expectedLevel">The required SLH-DSA parameter set.</param>
    /// <returns>A disposable <see cref="SlhDsaPublicKey"/> instance for verification.</returns>
    public SlhDsaPublicKey ImportPublicKey(string publicKeyPem, SecurityLevel expectedLevel)
    {
        ValidateSecurityLevel(expectedLevel);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, expectedLevel);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required SLH-DSA parameter set.</param>
    /// <returns>A disposable <see cref="SlhDsaPublicKey"/> instance for verification.</returns>
    public SlhDsaPublicKey ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        var state = ManagedSLHDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("SLH-DSA key parameter set does not match the selected security level.");
            }

            return new SlhDsaPublicKey(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 205 SLH-DSA public key.
    /// </summary>
    /// <param name="level">The SLH-DSA security level.</param>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>A disposable <see cref="SlhDsaPublicKey"/> instance for verification.</returns>
    public SlhDsaPublicKey ImportRawPublicKey(SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();
        return new SlhDsaPublicKey(ManagedSLHDsa.ImportRawPublicKey(level, publicKey));
    }
#endif

    /// <summary>
    /// Imports a private key from a strict <c>PRIVATE KEY</c> PKCS#8 PEM block.
    /// </summary>
    /// <param name="privateKeyPem">The PKCS#8 private key in PEM format.</param>
    /// <param name="expectedLevel">Optional required SLH-DSA parameter set.</param>
    /// <returns>A disposable <see cref="SlhDsaKeyPair"/>.</returns>
    public SlhDsaKeyPair ImportPrivateKey(string privateKeyPem, SecurityLevel? expectedLevel = null)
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
    /// <param name="expectedLevel">Optional required SLH-DSA parameter set.</param>
    /// <returns>A disposable <see cref="SlhDsaKeyPair"/>.</returns>
    public SlhDsaKeyPair ImportPrivateKeyFromDer(ReadOnlySpan<byte> pkcs8PrivateKey, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

        EnsureAllowed();
        PqcPemHelper.ValidateExactDerSequence(pkcs8PrivateKey);

#if NET10_0_OR_GREATER
        if (SystemSlhDsa.IsSupported)
        {
            var key = SystemSlhDsa.ImportPkcs8PrivateKey(pkcs8PrivateKey);
            try
            {
                var actualLevel = ToSecurityLevel(key.Algorithm);
                if (expectedLevel.HasValue)
                {
                    ValidateLevel(key, expectedLevel.Value);
                }

                return new SlhDsaKeyPair(key, actualLevel);
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
#endif
        var state = ManagedSLHDsa.ImportPkcs8PrivateKey(pkcs8PrivateKey);
        try
        {
            if (expectedLevel.HasValue && state.Params.Level != expectedLevel.Value)
            {
                throw new CryptographicException("SLH-DSA key parameter set does not match the selected security level.");
            }

            return new SlhDsaKeyPair(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 205 SLH-DSA private key.
    /// </summary>
    /// <param name="level">The SLH-DSA security level.</param>
    /// <param name="privateKey">The raw private key bytes.</param>
    /// <returns>A disposable <see cref="SlhDsaKeyPair"/>.</returns>
    public SlhDsaKeyPair ImportRawPrivateKey(SecurityLevel level, ReadOnlySpan<byte> privateKey)
    {
        ValidateSecurityLevel(level);
        EnsureAllowed();

#if NET10_0_OR_GREATER
        if (SystemSlhDsa.IsSupported)
        {
            var key = SystemSlhDsa.ImportSlhDsaPrivateKey(ToSlhDsaAlgorithm(level), privateKey);
            return new SlhDsaKeyPair(key, level);
        }
#endif
        return new SlhDsaKeyPair(ManagedSLHDsa.ImportRawPrivateKey(level, privateKey));
    }

    /// <summary>
    /// Gets recommended SHA2 security level based on required security bits.
    /// </summary>
    /// <param name="securityBits">Desired post-quantum security level in bits.</param>
    /// <param name="preferSmall">If true, prefer "small" variant (smaller signatures); otherwise prefer "fast" variant.</param>
    /// <returns>Recommended SLH-DSA SHA2 security level.</returns>
    public static SecurityLevel GetRecommendedLevel(int securityBits, bool preferSmall = true)
    {
        return (securityBits, preferSmall) switch
        {
            ( <= 128, true) => SecurityLevel.SlhDsa128s,
            ( <= 128, false) => SecurityLevel.SlhDsa128f,
            ( <= 192, true) => SecurityLevel.SlhDsa192s,
            ( <= 192, false) => SecurityLevel.SlhDsa192f,
            (_, true) => SecurityLevel.SlhDsa256s,
            (_, false) => SecurityLevel.SlhDsa256f
        };
    }

    /// <summary>
    /// Gets recommended SHAKE security level based on required security bits.
    /// </summary>
    /// <param name="securityBits">Desired post-quantum security level in bits.</param>
    /// <param name="preferSmall">If true, prefer "small" variant (smaller signatures); otherwise prefer "fast" variant.</param>
    /// <returns>Recommended SLH-DSA SHAKE security level.</returns>
    public static SecurityLevel GetRecommendedShakeLevel(int securityBits, bool preferSmall = true)
    {
        return (securityBits, preferSmall) switch
        {
            ( <= 128, true) => SecurityLevel.SlhDsaShake128s,
            ( <= 128, false) => SecurityLevel.SlhDsaShake128f,
            ( <= 192, true) => SecurityLevel.SlhDsaShake192s,
            ( <= 192, false) => SecurityLevel.SlhDsaShake192f,
            (_, true) => SecurityLevel.SlhDsaShake256s,
            (_, false) => SecurityLevel.SlhDsaShake256f
        };
    }

    /// <summary>
    /// Gets information about a specific security level.
    /// </summary>
    /// <param name="level">The security level.</param>
    /// <returns>Tuple of (security bits, exact signature size, description).</returns>
    public static (int SecurityBits, int SignatureSizeApprox, string Description) GetLevelInfo(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.SlhDsa128s => (128, 7856, "SLH-DSA-SHA2-128s: ~128-bit security, small signatures"),
            SecurityLevel.SlhDsa128f => (128, 17088, "SLH-DSA-SHA2-128f: ~128-bit security, fast signing"),
            SecurityLevel.SlhDsa192s => (192, 16224, "SLH-DSA-SHA2-192s: ~192-bit security, small signatures"),
            SecurityLevel.SlhDsa192f => (192, 35664, "SLH-DSA-SHA2-192f: ~192-bit security, fast signing"),
            SecurityLevel.SlhDsa256s => (256, 29792, "SLH-DSA-SHA2-256s: ~256-bit security, small signatures"),
            SecurityLevel.SlhDsa256f => (256, 49856, "SLH-DSA-SHA2-256f: ~256-bit security, fast signing"),
            SecurityLevel.SlhDsaShake128s => (128, 7856, "SLH-DSA-SHAKE-128s: ~128-bit security, small signatures"),
            SecurityLevel.SlhDsaShake128f => (128, 17088, "SLH-DSA-SHAKE-128f: ~128-bit security, fast signing"),
            SecurityLevel.SlhDsaShake192s => (192, 16224, "SLH-DSA-SHAKE-192s: ~192-bit security, small signatures"),
            SecurityLevel.SlhDsaShake192f => (192, 35664, "SLH-DSA-SHAKE-192f: ~192-bit security, fast signing"),
            SecurityLevel.SlhDsaShake256s => (256, 29792, "SLH-DSA-SHAKE-256s: ~256-bit security, small signatures"),
            SecurityLevel.SlhDsaShake256f => (256, 49856, "SLH-DSA-SHAKE-256f: ~256-bit security, fast signing"),
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SLH-DSA security level.")
        };
    }

    internal static int GetPublicKeySize(SecurityLevel level) => ManagedSLHDsa.Parameters.FromLevel(level).PublicKeySize;

    internal static int GetPrivateKeySize(SecurityLevel level) => ManagedSLHDsa.Parameters.FromLevel(level).PrivateKeySize;

#if NET10_0_OR_GREATER
    internal static void ValidateLevel(SystemSlhDsa key, SecurityLevel level)
    {
        if (key.Algorithm != ToSlhDsaAlgorithm(level))
        {
            throw new CryptographicException("SLH-DSA key parameter set does not match the selected security level.");
        }
    }

    internal static SlhDsaAlgorithm ToSlhDsaAlgorithm(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.SlhDsa128s => SlhDsaAlgorithm.SlhDsaSha2_128s,
            SecurityLevel.SlhDsa128f => SlhDsaAlgorithm.SlhDsaSha2_128f,
            SecurityLevel.SlhDsa192s => SlhDsaAlgorithm.SlhDsaSha2_192s,
            SecurityLevel.SlhDsa192f => SlhDsaAlgorithm.SlhDsaSha2_192f,
            SecurityLevel.SlhDsa256s => SlhDsaAlgorithm.SlhDsaSha2_256s,
            SecurityLevel.SlhDsa256f => SlhDsaAlgorithm.SlhDsaSha2_256f,
            SecurityLevel.SlhDsaShake128s => SlhDsaAlgorithm.SlhDsaShake128s,
            SecurityLevel.SlhDsaShake128f => SlhDsaAlgorithm.SlhDsaShake128f,
            SecurityLevel.SlhDsaShake192s => SlhDsaAlgorithm.SlhDsaShake192s,
            SecurityLevel.SlhDsaShake192f => SlhDsaAlgorithm.SlhDsaShake192f,
            SecurityLevel.SlhDsaShake256s => SlhDsaAlgorithm.SlhDsaShake256s,
            SecurityLevel.SlhDsaShake256f => SlhDsaAlgorithm.SlhDsaShake256f,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SLH-DSA security level.")
        };
    }

    internal static SecurityLevel ToSecurityLevel(SlhDsaAlgorithm algorithm)
    {
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_128s) return SecurityLevel.SlhDsa128s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_128f) return SecurityLevel.SlhDsa128f;
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_192s) return SecurityLevel.SlhDsa192s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_192f) return SecurityLevel.SlhDsa192f;
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_256s) return SecurityLevel.SlhDsa256s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaSha2_256f) return SecurityLevel.SlhDsa256f;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake128s) return SecurityLevel.SlhDsaShake128s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake128f) return SecurityLevel.SlhDsaShake128f;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake192s) return SecurityLevel.SlhDsaShake192s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake192f) return SecurityLevel.SlhDsaShake192f;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake256s) return SecurityLevel.SlhDsaShake256s;
        if (algorithm == SlhDsaAlgorithm.SlhDsaShake256f) return SecurityLevel.SlhDsaShake256f;

        throw new NotSupportedException($"Unsupported SLH-DSA algorithm: {algorithm.Name}");
    }

    private sealed class ManagedSystemSlhDsa : SystemSlhDsa
    {
        private ManagedSLHDsa.KeyState? state;

        internal ManagedSystemSlhDsa(ManagedSLHDsa.KeyState state)
            : base(ToSlhDsaAlgorithm(state.Params.Level))
        {
            this.state = state;
        }

        protected override void ExportSlhDsaPrivateKeyCore(Span<byte> destination) =>
            GetState().ExportPrivateKey(destination);

        protected override void ExportSlhDsaPublicKeyCore(Span<byte> destination) =>
            GetState().ExportPublicKey(destination);

        protected override void SignDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, Span<byte> destination) =>
            GetState().SignData(data, destination, context);

        protected override void SignPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string hashAlgorithmOid, Span<byte> destination) =>
            throw new NotSupportedException("HashSLH-DSA pre-hash signing is not supported by the managed fallback.");

        protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten) =>
            GetState().TryExportPkcs8PrivateKey(destination, out bytesWritten);

        protected override bool VerifyDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) =>
            GetState().VerifyData(data, signature, context);

        protected override bool VerifyPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string hashAlgorithmOid, ReadOnlySpan<byte> signature) =>
            throw new NotSupportedException("HashSLH-DSA pre-hash verification is not supported by the managed fallback.");

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                state?.Dispose();
                state = null;
            }

            base.Dispose(disposing);
        }

        private ManagedSLHDsa.KeyState GetState() =>
            state ?? throw new ObjectDisposedException(nameof(ManagedSystemSlhDsa));
    }
#endif

    private static void ValidateSecurityLevel(SecurityLevel level)
    {
        _ = ManagedSLHDsa.Parameters.FromLevel(level);
    }

    private void EnsureAllowed()
    {
        policy.ValidateSignature("SLH-DSA");
    }

    private static void ValidateContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }
    }
}
#if NET10_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
