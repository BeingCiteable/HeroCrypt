using System.Security.Cryptography;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hybrid;

/// <summary>
/// Selects the key combiner and seed-expansion function used by <see cref="XWingCore"/>.
/// </summary>
public enum XWingCombinerMode
{
    /// <summary>
    /// Automatically selects the standard IETF X-Wing SHA3-256 / SHAKE256 combiner
    /// (available on all target frameworks and operating systems via native BCL or pure-managed Keccak fallback).
    /// </summary>
    Auto = 0,

    /// <summary>
    /// Standard IETF <c>draft-connolly-cfrg-xwing-kem</c> combiner:
    /// <c>SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")</c> with SHAKE256 seed expansion.
    /// </summary>
    Sha3_256 = 1,

    /// <summary>
    /// Documented alternative combiner:
    /// <c>HKDF-SHA256(ikm: ss_M || ss_X || ct_X || pk_X, salt: [], info: "XWing-HKDF-SHA256-v1" || "\.//^\")</c>
    /// with HKDF-SHA256 seed expansion.
    /// </summary>
    HkdfSha256 = 2
}

/// <summary>
/// X-Wing hybrid post-quantum Key Encapsulation Mechanism combining ML-KEM-768 (FIPS 203)
/// and X25519 (RFC 7748) per IETF <c>draft-connolly-cfrg-xwing-kem</c>.
/// Works across all target frameworks and operating systems.
/// </summary>
/// <remarks>
/// <para>
/// X-Wing provides "belt-and-suspenders" IND-CCA2 key encapsulation security: the derived
/// 32-byte shared secret remains secure as long as <b>either</b> ML-KEM-768 <b>or</b> X25519
/// remains unbroken.
/// </para>
/// <para><b>Wire Sizes (fixed by specification):</b></para>
/// <list type="bullet">
///   <item><description>Private seed (<c>sk</c>): 32 bytes (expanded via SHAKE256 into ML-KEM-768 seed + X25519 scalar)</description></item>
///   <item><description>Public key (<c>pk = pk_M || pk_X</c>): 1216 bytes (1184 + 32)</description></item>
///   <item><description>Ciphertext (<c>ct = ct_M || ct_X</c>): 1120 bytes (1088 + 32)</description></item>
///   <item><description>Shared secret (<c>ss</c>): 32 bytes</description></item>
/// </list>
/// <para><b>Combiner:</b></para>
/// <para>
/// Standard mode (<see cref="XWingCombinerMode.Sha3_256"/>) computes
/// <c>SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)</c>, where
/// <c>0x5c2e2f2f5e5c</c> is the 6-byte ASCII label <c>\.//^\</c>.
/// <see cref="XWingCombinerMode.HkdfSha256"/> provides an explicitly domain-separated HKDF-SHA256 combiner.
/// Both peers must use the same combiner mode.
/// </para>
/// </remarks>
public sealed class XWingCore
{
    /// <summary>PEM label for raw X-Wing public keys (1216 bytes).</summary>
    public const string PublicKeyPemLabel = "XWING PUBLIC KEY";

    /// <summary>PEM label for raw X-Wing private key seeds (32 bytes).</summary>
    public const string PrivateKeyPemLabel = "XWING PRIVATE KEY";

    /// <summary>Size of the compact X-Wing private key seed in bytes (32).</summary>
    public const int SeedSize = 32;

    /// <summary>Size of the ML-KEM-768 encapsulation key component in bytes (1184).</summary>
    public const int MlKemPublicKeySize = 1184;

    /// <summary>Size of the ML-KEM-768 ciphertext component in bytes (1088).</summary>
    public const int MlKemCiphertextSize = 1088;

    /// <summary>Size of the ML-KEM-768 shared secret component in bytes (32).</summary>
    public const int MlKemSharedSecretSize = 32;

    /// <summary>Size of an X25519 key or shared secret in bytes (32).</summary>
    public const int X25519KeySize = 32;

    /// <summary>Total size of an X-Wing public key (<c>pk_M || pk_X</c>) in bytes (1216).</summary>
    public const int PublicKeySize = MlKemPublicKeySize + X25519KeySize;

    /// <summary>Total size of an X-Wing ciphertext (<c>ct_M || ct_X</c>) in bytes (1120).</summary>
    public const int CiphertextSize = MlKemCiphertextSize + X25519KeySize;

    /// <summary>Size of the combined X-Wing shared secret in bytes (32).</summary>
    public const int SharedSecretSize = 32;

    /// <summary>
    /// Standard 6-byte X-Wing domain separation label (<c>\.//^\</c>, hex <c>5c2e2f2f5e5c</c>)
    /// from <c>draft-connolly-cfrg-xwing-kem</c>.
    /// </summary>
    private static ReadOnlySpan<byte> XWingLabel => [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    private static ReadOnlySpan<byte> HkdfCombinerInfo => "XWing-HKDF-SHA256-v1\\.//^\\"u8;
    private static ReadOnlySpan<byte> HkdfExpandInfo => "XWing-Expand-HKDF-SHA256-v1"u8;

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="XWingCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public XWingCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Represents a disposable X-Wing hybrid key pair (ML-KEM-768 + X25519).
    /// </summary>
    public sealed class XWingKeyPair : IDisposable
    {
        private readonly SecurityPolicyOptions policy;
        private MLKemCore.MLKemKeyPair? mlKemKey;
        private byte[]? x25519PrivateKey;
        private byte[]? seed;
        private readonly byte[] publicKey;
        private bool disposed;

        /// <summary>
        /// Gets the resolved combiner mode bound to this key pair (<see cref="XWingCombinerMode.Sha3_256"/> or <see cref="XWingCombinerMode.HkdfSha256"/>).
        /// </summary>
        public XWingCombinerMode CombinerMode { get; }

        internal XWingKeyPair(
            MLKemCore.MLKemKeyPair mlKemKey,
            byte[] x25519PrivateKey,
            byte[] seed,
            byte[] publicKey,
            XWingCombinerMode combinerMode,
            SecurityPolicyOptions policy)
        {
            this.mlKemKey = mlKemKey;
            this.x25519PrivateKey = x25519PrivateKey;
            this.seed = seed;
            this.publicKey = publicKey;
            CombinerMode = combinerMode;
            this.policy = policy;
        }

        /// <summary>
        /// Exports a copy of the 1216-byte X-Wing public key (<c>pk_M || pk_X</c>).
        /// </summary>
        /// <returns>A 1216-byte array containing the X-Wing public key.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPublicKey()
        {
            ThrowIfDisposed();
            return (byte[])publicKey.Clone();
        }

        /// <summary>
        /// Copies the 1216-byte X-Wing public key (<c>pk_M || pk_X</c>) into <paramref name="destination"/>.
        /// </summary>
        /// <param name="destination">A buffer of at least 1216 bytes.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> is smaller than <see cref="PublicKeySize"/>.</exception>
        public void ExportPublicKey(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (destination.Length < PublicKeySize)
            {
                throw new ArgumentException($"Destination buffer must be at least {PublicKeySize} bytes.", nameof(destination));
            }

            publicKey.AsSpan().CopyTo(destination);
        }

        /// <summary>
        /// Exports the 1216-byte X-Wing public key in PEM format (<c>XWING PUBLIC KEY</c>).
        /// </summary>
        /// <returns>The PEM-encoded X-Wing public key.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string ExportPublicKeyPem()
        {
            ThrowIfDisposed();
            return PqcPemHelper.EncodePem(PublicKeyPemLabel, publicKey);
        }

        /// <summary>
        /// Exports a copy of the 32-byte X-Wing private seed on demand.
        /// </summary>
        /// <returns>A 32-byte array containing the private seed. Clear this buffer after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportSeed()
        {
            ThrowIfDisposed();
            return (byte[])seed!.Clone();
        }

        /// <summary>
        /// Copies the 32-byte X-Wing private seed into <paramref name="destination"/>.
        /// </summary>
        /// <param name="destination">A buffer of at least 32 bytes.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> is smaller than <see cref="SeedSize"/>.</exception>
        public void ExportSeed(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (destination.Length < SeedSize)
            {
                throw new ArgumentException($"Destination buffer must be at least {SeedSize} bytes.", nameof(destination));
            }

            seed.AsSpan().CopyTo(destination);
        }

        /// <summary>
        /// Exports the 32-byte X-Wing private seed in PEM format (<c>XWING PRIVATE KEY</c>) on demand.
        /// </summary>
        /// <returns>The PEM-encoded X-Wing private key seed.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string ExportPrivateKeyPem()
        {
            ThrowIfDisposed();
            return PqcPemHelper.EncodePem(PrivateKeyPemLabel, seed!);
        }

        /// <summary>
        /// Decapsulates an X-Wing ciphertext (1120 bytes) to recover the 32-byte hybrid shared secret.
        /// </summary>
        /// <param name="ciphertext">The 1120-byte X-Wing ciphertext (<c>ct_M || ct_X</c>).</param>
        /// <returns>The 32-byte combined shared secret. Clear this buffer after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="ciphertext"/> is null.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="ciphertext"/> is not 1120 bytes.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails (for example, low-order X25519 public key).</exception>
        public byte[] Decapsulate(byte[] ciphertext)
        {
            PqcPemHelper.ThrowIfNull(ciphertext);
            return Decapsulate(ciphertext.AsSpan());
        }

        /// <summary>
        /// Decapsulates an X-Wing ciphertext span (1120 bytes) to recover the 32-byte hybrid shared secret.
        /// </summary>
        /// <param name="ciphertext">The 1120-byte X-Wing ciphertext (<c>ct_M || ct_X</c>).</param>
        /// <returns>The 32-byte combined shared secret. Clear this buffer after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="ciphertext"/> is not 1120 bytes.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
        {
            var sharedSecret = new byte[SharedSecretSize];
            try
            {
                Decapsulate(ciphertext, sharedSecret);
                return sharedSecret;
            }
            catch
            {
                SecureMemoryOperations.SecureClear(sharedSecret);
                throw;
            }
        }

        /// <summary>
        /// Decapsulates an X-Wing ciphertext (1120 bytes) directly into <paramref name="sharedSecret"/> (32 bytes).
        /// </summary>
        /// <param name="ciphertext">The 1120-byte X-Wing ciphertext (<c>ct_M || ct_X</c>).</param>
        /// <param name="sharedSecret">The 32-byte destination buffer for the combined shared secret.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if buffer lengths are invalid.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            ThrowIfDisposed();

            if (ciphertext.Length != CiphertextSize)
            {
                throw new ArgumentException($"X-Wing ciphertext must be exactly {CiphertextSize} bytes.", nameof(ciphertext));
            }

            if (sharedSecret.Length != SharedSecretSize)
            {
                throw new ArgumentException($"Shared secret buffer must be exactly {SharedSecretSize} bytes.", nameof(sharedSecret));
            }

            policy.ValidateKeyAgreement("ML-KEM");
            policy.ValidateKeyAgreement("X25519");

            var ctM = ciphertext[..MlKemCiphertextSize];
            var ctX = ciphertext[MlKemCiphertextSize..];
            var pkX = publicKey.AsSpan(MlKemPublicKeySize, X25519KeySize);

            var ssM = new byte[MlKemSharedSecretSize];
            byte[]? ssX = null;
            try
            {
                mlKemKey!.Decapsulate(ctM, ssM);
                ssX = new Curve25519Core(policy).ComputeSharedSecret(x25519PrivateKey!, ctX.ToArray());
                Combine(ssM, ssX, ctX, pkX, CombinerMode, policy, sharedSecret);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(ssM);
                if (ssX != null)
                {
                    SecureMemoryOperations.SecureClear(ssX);
                }
            }
        }

        /// <summary>
        /// Attempts to decapsulate an X-Wing ciphertext into <paramref name="sharedSecret"/>.
        /// </summary>
        /// <param name="ciphertext">The 1120-byte X-Wing ciphertext.</param>
        /// <param name="sharedSecret">The destination buffer (at least 32 bytes).</param>
        /// <param name="bytesWritten">The number of bytes written on success (32).</param>
        /// <returns><see langword="true"/> if <paramref name="sharedSecret"/> was large enough; otherwise <see langword="false"/>.</returns>
        public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret, out int bytesWritten)
        {
            ThrowIfDisposed();

            if (sharedSecret.Length < SharedSecretSize)
            {
                bytesWritten = 0;
                return false;
            }

            Decapsulate(ciphertext, sharedSecret[..SharedSecretSize]);
            bytesWritten = SharedSecretSize;
            return true;
        }

        /// <summary>
        /// Securely disposes all underlying private key material (ML-KEM key, X25519 scalar, and seed).
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                mlKemKey?.Dispose();
                mlKemKey = null;

                if (x25519PrivateKey != null)
                {
                    SecureMemoryOperations.SecureClear(x25519PrivateKey);
                    x25519PrivateKey = null;
                }

                if (seed != null)
                {
                    SecureMemoryOperations.SecureClear(seed);
                    seed = null;
                }

                disposed = true;
            }
        }

        private void ThrowIfDisposed()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
        }
    }

    /// <summary>
    /// Result of an X-Wing encapsulation operation containing the 1120-byte ciphertext and 32-byte shared secret.
    /// </summary>
    public sealed class XWingEncapsulationResult : IDisposable
    {
        private byte[] sharedSecret;
        private bool disposed;

        /// <summary>
        /// Gets the 1120-byte X-Wing ciphertext (<c>ct_M || ct_X</c>).
        /// </summary>
        public byte[] Ciphertext { get; }

        /// <summary>
        /// Gets the resolved combiner mode used to produce <see cref="SharedSecret"/>.
        /// </summary>
        public XWingCombinerMode CombinerMode { get; }

        /// <summary>
        /// Gets the 32-byte combined shared secret.
        /// </summary>
        /// <exception cref="ObjectDisposedException">Thrown if accessed after disposal.</exception>
        public byte[] SharedSecret
        {
            get
            {
                PqcPemHelper.ThrowIfDisposed(disposed, this);
                return sharedSecret;
            }
        }

        internal XWingEncapsulationResult(byte[] ciphertext, byte[] sharedSecret, XWingCombinerMode combinerMode)
        {
            Ciphertext = ciphertext;
            this.sharedSecret = sharedSecret;
            CombinerMode = combinerMode;
        }

        /// <summary>
        /// Securely clears the shared secret.
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                SecureMemoryOperations.SecureClear(sharedSecret);
                sharedSecret = [];
                disposed = true;
            }
        }
    }

    /// <summary>
    /// Returns <see langword="true"/> if X-Wing is supported on the current platform.
    /// Always returns <see langword="true"/> across all target frameworks and operating systems.
    /// </summary>
    /// <returns><see langword="true"/>.</returns>
    public bool IsSupported()
    {
        _ = policy;
        return true;
    }

    /// <summary>
    /// Returns <see langword="true"/> if standard IETF X-Wing (ML-KEM-768 + X25519 + SHA3-256 + SHAKE256) is supported.
    /// Always returns <see langword="true"/> across all target frameworks and operating systems.
    /// </summary>
    /// <returns><see langword="true"/>.</returns>
    public bool IsStandardXWingSupported()
    {
        _ = policy;
        return true;
    }

    /// <summary>
    /// Resolves <see cref="XWingCombinerMode.Auto"/> to a concrete combiner mode.
    /// </summary>
    /// <param name="mode">The requested combiner mode.</param>
    /// <returns>Either <see cref="XWingCombinerMode.Sha3_256"/> or <see cref="XWingCombinerMode.HkdfSha256"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="mode"/> is not a valid enum value.</exception>
    public static XWingCombinerMode ResolveCombinerMode(XWingCombinerMode mode)
    {
        return mode switch
        {
            XWingCombinerMode.Auto => XWingCombinerMode.Sha3_256,
            XWingCombinerMode.Sha3_256 => XWingCombinerMode.Sha3_256,
            XWingCombinerMode.HkdfSha256 => XWingCombinerMode.HkdfSha256,
            _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown X-Wing combiner mode.")
        };
    }

    /// <summary>
    /// Generates a new random X-Wing hybrid key pair.
    /// </summary>
    /// <param name="combinerMode">Combiner mode to bind to the key pair (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>A disposable <see cref="XWingKeyPair"/>.</returns>
    public XWingKeyPair GenerateKeyPair(XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        EnsureAllowed();
        var seed = new byte[SeedSize];
        try
        {
            PqcPemHelper.FillRandom(seed);
            return ImportSeed(seed, combinerMode);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Deterministically expands a 32-byte X-Wing seed into an <see cref="XWingKeyPair"/>
    /// per <c>draft-connolly-cfrg-xwing-kem</c> <c>ExpandDecapsulationKey</c>.
    /// </summary>
    /// <param name="seed">The 32-byte X-Wing private seed.</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>A disposable <see cref="XWingKeyPair"/>.</returns>
    public XWingKeyPair ImportSeed(ReadOnlySpan<byte> seed, XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        if (seed.Length != SeedSize)
        {
            throw new ArgumentException($"X-Wing seed must be exactly {SeedSize} bytes.", nameof(seed));
        }

        EnsureAllowed();
        var resolved = ResolveCombinerMode(combinerMode);

        var expanded = new byte[96];
        var seedCopy = seed.ToArray();
        var x25519Private = new byte[X25519KeySize];
        MLKemCore.MLKemKeyPair? mlKemKey = null;

        try
        {
            if (resolved == XWingCombinerMode.Sha3_256)
            {
                policy.ValidateHash("SHAKE256");
                ComputeShake256(seed, expanded);
            }
            else
            {
                var derived = new HkdfCore(policy).DeriveKey(seed, [], HkdfExpandInfo, 96, HashAlgorithmName.SHA256);
                try
                {
                    derived.CopyTo(expanded, 0);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(derived);
                }
            }

            mlKemKey = new MLKemCore(policy).ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, expanded.AsSpan(0, 64));
            expanded.AsSpan(64, X25519KeySize).CopyTo(x25519Private);

            var publicKey = new byte[PublicKeySize];
            mlKemKey.ExportEncapsulationKey(publicKey.AsSpan(0, MlKemPublicKeySize));
            var x25519Public = new Curve25519Core(policy).DerivePublicKey(x25519Private);
            x25519Public.CopyTo(publicKey, MlKemPublicKeySize);

            var result = new XWingKeyPair(mlKemKey, x25519Private, seedCopy, publicKey, resolved, policy);
            mlKemKey = null;
            x25519Private = null!;
            seedCopy = null!;
            return result;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(expanded);
            mlKemKey?.Dispose();
            if (x25519Private != null)
            {
                SecureMemoryOperations.SecureClear(x25519Private);
            }

            if (seedCopy != null)
            {
                SecureMemoryOperations.SecureClear(seedCopy);
            }
        }
    }

    /// <summary>
    /// Imports an X-Wing private key seed from a strict <c>XWING PRIVATE KEY</c> PEM block.
    /// </summary>
    /// <param name="privateKeyPem">The PEM-encoded X-Wing private seed.</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>A disposable <see cref="XWingKeyPair"/>.</returns>
    public XWingKeyPair ImportPrivateKeyPem(string privateKeyPem, XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        var rawSeed = PqcPemHelper.DecodePem(privateKeyPem, PrivateKeyPemLabel, nameof(privateKeyPem));
        try
        {
            return ImportSeed(rawSeed, combinerMode);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawSeed);
        }
    }

    /// <summary>
    /// Decodes a strict <c>XWING PUBLIC KEY</c> PEM block into its raw 1216-byte representation.
    /// </summary>
    /// <param name="publicKeyPem">The PEM-encoded X-Wing public key.</param>
    /// <returns>The raw 1216-byte X-Wing public key.</returns>
    public static byte[] ImportPublicKeyPem(string publicKeyPem)
    {
        var raw = PqcPemHelper.DecodePem(publicKeyPem, PublicKeyPemLabel, nameof(publicKeyPem));
        if (raw.Length != PublicKeySize)
        {
            throw new ArgumentException($"X-Wing public key must be exactly {PublicKeySize} bytes.", nameof(publicKeyPem));
        }

        return raw;
    }

    /// <summary>
    /// Encapsulates a hybrid shared secret to the recipient's 1216-byte X-Wing public key.
    /// </summary>
    /// <param name="publicKey">The recipient's 1216-byte X-Wing public key (<c>pk_M || pk_X</c>).</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>A disposable <see cref="XWingEncapsulationResult"/>.</returns>
    public XWingEncapsulationResult Encapsulate(ReadOnlySpan<byte> publicKey, XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        var resolved = ResolveCombinerMode(combinerMode);
        var ciphertext = new byte[CiphertextSize];
        var sharedSecret = new byte[SharedSecretSize];
        try
        {
            Encapsulate(publicKey, ciphertext, sharedSecret, resolved);
            return new XWingEncapsulationResult(ciphertext, sharedSecret, resolved);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            throw;
        }
    }

    /// <summary>
    /// Encapsulates a hybrid shared secret to the recipient's <c>XWING PUBLIC KEY</c> PEM key.
    /// </summary>
    /// <param name="publicKeyPem">The recipient's PEM-encoded X-Wing public key.</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns>A disposable <see cref="XWingEncapsulationResult"/>.</returns>
    public XWingEncapsulationResult Encapsulate(string publicKeyPem, XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        var rawPublicKey = ImportPublicKeyPem(publicKeyPem);
        return Encapsulate(rawPublicKey, combinerMode);
    }

    /// <summary>
    /// Encapsulates a hybrid shared secret directly into caller-provided buffers.
    /// </summary>
    /// <param name="publicKey">The recipient's 1216-byte X-Wing public key (<c>pk_M || pk_X</c>).</param>
    /// <param name="ciphertext">Destination buffer of exactly 1120 bytes.</param>
    /// <param name="sharedSecret">Destination buffer of exactly 32 bytes.</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    public void Encapsulate(
        ReadOnlySpan<byte> publicKey,
        Span<byte> ciphertext,
        Span<byte> sharedSecret,
        XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        if (publicKey.Length != PublicKeySize)
        {
            throw new ArgumentException($"X-Wing public key must be exactly {PublicKeySize} bytes.", nameof(publicKey));
        }

        if (ciphertext.Length != CiphertextSize)
        {
            throw new ArgumentException($"X-Wing ciphertext buffer must be exactly {CiphertextSize} bytes.", nameof(ciphertext));
        }

        if (sharedSecret.Length != SharedSecretSize)
        {
            throw new ArgumentException($"X-Wing shared secret buffer must be exactly {SharedSecretSize} bytes.", nameof(sharedSecret));
        }

        EnsureAllowed();
        var resolved = ResolveCombinerMode(combinerMode);

        var pkM = publicKey[..MlKemPublicKeySize];
        var pkX = publicKey[MlKemPublicKeySize..];

        var curve25519 = new Curve25519Core(policy);
        var ephemeralSk = curve25519.GeneratePrivateKey();
        byte[]? ssX = null;
        var ssM = new byte[MlKemSharedSecretSize];

        try
        {
            var ctX = curve25519.DerivePublicKey(ephemeralSk);
            ssX = curve25519.ComputeSharedSecret(ephemeralSk, pkX.ToArray());

            new MLKemCore(policy).Encapsulate(
                MLKemCore.SecurityLevel.MLKem768,
                pkM,
                ciphertext[..MlKemCiphertextSize],
                ssM);
            ctX.CopyTo(ciphertext[MlKemCiphertextSize..]);

            Combine(ssM, ssX, ctX, pkX, resolved, policy, sharedSecret);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ephemeralSk);
            SecureMemoryOperations.SecureClear(ssM);
            if (ssX != null)
            {
                SecureMemoryOperations.SecureClear(ssX);
            }
        }
    }

    /// <summary>
    /// Attempts to encapsulate a hybrid shared secret directly into caller-provided buffers.
    /// </summary>
    /// <param name="publicKey">The recipient's 1216-byte X-Wing public key.</param>
    /// <param name="ciphertext">Destination buffer (at least 1120 bytes).</param>
    /// <param name="sharedSecret">Destination buffer (at least 32 bytes).</param>
    /// <param name="ciphertextBytesWritten">Number of ciphertext bytes written on success (1120).</param>
    /// <param name="sharedSecretBytesWritten">Number of shared secret bytes written on success (32).</param>
    /// <param name="combinerMode">Combiner mode (default: <see cref="XWingCombinerMode.Auto"/>).</param>
    /// <returns><see langword="true"/> if destination buffers were large enough; otherwise <see langword="false"/>.</returns>
    public bool TryEncapsulate(
        ReadOnlySpan<byte> publicKey,
        Span<byte> ciphertext,
        Span<byte> sharedSecret,
        out int ciphertextBytesWritten,
        out int sharedSecretBytesWritten,
        XWingCombinerMode combinerMode = XWingCombinerMode.Auto)
    {
        if (ciphertext.Length < CiphertextSize || sharedSecret.Length < SharedSecretSize)
        {
            ciphertextBytesWritten = 0;
            sharedSecretBytesWritten = 0;
            return false;
        }

        Encapsulate(publicKey, ciphertext[..CiphertextSize], sharedSecret[..SharedSecretSize], combinerMode);
        ciphertextBytesWritten = CiphertextSize;
        sharedSecretBytesWritten = SharedSecretSize;
        return true;
    }

    internal static void Combine(
        ReadOnlySpan<byte> ssM,
        ReadOnlySpan<byte> ssX,
        ReadOnlySpan<byte> ctX,
        ReadOnlySpan<byte> pkX,
        XWingCombinerMode resolvedMode,
        SecurityPolicyOptions policy,
        Span<byte> destination)
    {
        if (resolvedMode == XWingCombinerMode.Sha3_256)
        {
            policy.ValidateHash("SHA3-256");

            Span<byte> input = stackalloc byte[MlKemSharedSecretSize + X25519KeySize + X25519KeySize + X25519KeySize + 6];
            try
            {
                var offset = 0;
                ssM.CopyTo(input[offset..]);
                offset += MlKemSharedSecretSize;
                ssX.CopyTo(input[offset..]);
                offset += X25519KeySize;
                ctX.CopyTo(input[offset..]);
                offset += X25519KeySize;
                pkX.CopyTo(input[offset..]);
                offset += X25519KeySize;
                XWingLabel.CopyTo(input[offset..]);

                ComputeSha3_256(input, destination);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(input);
            }
        }
        else
        {
            Span<byte> ikm = stackalloc byte[MlKemSharedSecretSize + X25519KeySize + X25519KeySize + X25519KeySize];
            try
            {
                var offset = 0;
                ssM.CopyTo(ikm[offset..]);
                offset += MlKemSharedSecretSize;
                ssX.CopyTo(ikm[offset..]);
                offset += X25519KeySize;
                ctX.CopyTo(ikm[offset..]);
                offset += X25519KeySize;
                pkX.CopyTo(ikm[offset..]);

                var derived = new HkdfCore(policy).DeriveKey(ikm, [], HkdfCombinerInfo, SharedSecretSize, HashAlgorithmName.SHA256);
                try
                {
                    derived.CopyTo(destination);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(derived);
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(ikm);
            }
        }
    }

    private static void ComputeSha3_256(ReadOnlySpan<byte> input, Span<byte> destination)
    {
#if NET8_0_OR_GREATER
        if (SHA3_256.IsSupported)
        {
            SHA3_256.HashData(input, destination);
            return;
        }
#endif
        KeccakCore.Sha3_256(input, destination);
    }

    private static void ComputeShake256(ReadOnlySpan<byte> input, Span<byte> destination)
    {
#if NET9_0_OR_GREATER
        if (Shake256.IsSupported)
        {
            Shake256.HashData(input, destination);
            return;
        }
#endif
        KeccakCore.Shake256(input, destination);
    }

    private void EnsureAllowed()
    {
        policy.ValidateKeyAgreement("ML-KEM");
        policy.ValidateKeyAgreement("X25519");
    }
}
