using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hpke;

/// <summary>
/// RFC 9180 HPKE Key Encapsulation Mechanism (KEM) identifiers.
/// </summary>
public enum HpkeKemId : ushort
{
    /// <summary>
    /// DHKEM(P-256, HKDF-SHA256) (RFC 9180 Section 7.1, identifier <c>0x0010</c>).
    /// </summary>
    DhkemP256HkdfSha256 = 0x0010,

    /// <summary>
    /// DHKEM(X25519, HKDF-SHA256) (RFC 9180 Section 7.1, identifier <c>0x0020</c>).
    /// </summary>
    DhkemX25519HkdfSha256 = 0x0020
}

/// <summary>
/// RFC 9180 HPKE Key Derivation Function (KDF) identifiers.
/// </summary>
public enum HpkeKdfId : ushort
{
    /// <summary>
    /// HKDF-SHA256 (RFC 9180 Section 7.2, identifier <c>0x0001</c>).
    /// </summary>
    HkdfSha256 = 0x0001
}

/// <summary>
/// RFC 9180 HPKE Authenticated Encryption with Associated Data (AEAD) identifiers.
/// </summary>
public enum HpkeAeadId : ushort
{
    /// <summary>
    /// AES-128-GCM (RFC 9180 Section 7.3, identifier <c>0x0001</c>).
    /// </summary>
    Aes128Gcm = 0x0001,

    /// <summary>
    /// AES-256-GCM (RFC 9180 Section 7.3, identifier <c>0x0002</c>).
    /// </summary>
    Aes256Gcm = 0x0002,

    /// <summary>
    /// ChaCha20-Poly1305 (RFC 9180 Section 7.3, identifier <c>0x0003</c>).
    /// </summary>
    ChaCha20Poly1305 = 0x0003
}

/// <summary>
/// Represents an RFC 9180 HPKE ciphersuite combining a KEM, KDF, and AEAD algorithm.
/// </summary>
public readonly struct HpkeCipherSuite : IEquatable<HpkeCipherSuite>
{
    /// <summary>
    /// Initializes a new <see cref="HpkeCipherSuite"/> with the specified KEM, KDF, and AEAD algorithms.
    /// </summary>
    /// <param name="kem">The Key Encapsulation Mechanism identifier.</param>
    /// <param name="kdf">The Key Derivation Function identifier.</param>
    /// <param name="aead">The AEAD cipher identifier.</param>
    public HpkeCipherSuite(HpkeKemId kem, HpkeKdfId kdf, HpkeAeadId aead)
    {
        Kem = kem;
        Kdf = kdf;
        Aead = aead;
    }

    /// <summary>
    /// Gets the Key Encapsulation Mechanism identifier.
    /// </summary>
    public HpkeKemId Kem { get; }

    /// <summary>
    /// Gets the Key Derivation Function identifier.
    /// </summary>
    public HpkeKdfId Kdf { get; }

    /// <summary>
    /// Gets the AEAD cipher identifier.
    /// </summary>
    public HpkeAeadId Aead { get; }

    /// <summary>
    /// Gets the <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305</c> ciphersuite.
    /// Supported on all target frameworks including .NET Standard 2.0/2.1.
    /// </summary>
    public static HpkeCipherSuite X25519HkdfSha256ChaCha20Poly1305 { get; } =
        new(HpkeKemId.DhkemX25519HkdfSha256, HpkeKdfId.HkdfSha256, HpkeAeadId.ChaCha20Poly1305);

    /// <summary>
    /// Gets the <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM</c> ciphersuite.
    /// </summary>
    public static HpkeCipherSuite X25519HkdfSha256Aes128Gcm { get; } =
        new(HpkeKemId.DhkemX25519HkdfSha256, HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm);

    /// <summary>
    /// Gets the <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM</c> ciphersuite.
    /// </summary>
    public static HpkeCipherSuite X25519HkdfSha256Aes256Gcm { get; } =
        new(HpkeKemId.DhkemX25519HkdfSha256, HpkeKdfId.HkdfSha256, HpkeAeadId.Aes256Gcm);

    /// <summary>
    /// Gets the <c>DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM</c> ciphersuite.
    /// </summary>
    public static HpkeCipherSuite P256HkdfSha256Aes128Gcm { get; } =
        new(HpkeKemId.DhkemP256HkdfSha256, HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm);

    /// <summary>
    /// Gets the AEAD symmetric key length in bytes (<c>Nk</c>).
    /// </summary>
    public int KeySize => Aead switch
    {
        HpkeAeadId.Aes128Gcm => 16,
        HpkeAeadId.Aes256Gcm => 32,
        HpkeAeadId.ChaCha20Poly1305 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)Aead:X4}.")
    };

    /// <summary>
    /// Gets the AEAD nonce length in bytes (<c>Nn</c>).
    /// </summary>
    public int NonceSize => Aead switch
    {
        HpkeAeadId.Aes128Gcm or HpkeAeadId.Aes256Gcm or HpkeAeadId.ChaCha20Poly1305 => 12,
        _ => throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)Aead:X4}.")
    };

    /// <summary>
    /// Gets the AEAD authentication tag length in bytes (<c>Nt</c>).
    /// </summary>
    public int TagSize => Aead switch
    {
        HpkeAeadId.Aes128Gcm or HpkeAeadId.Aes256Gcm or HpkeAeadId.ChaCha20Poly1305 => 16,
        _ => throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)Aead:X4}.")
    };

    /// <summary>
    /// Gets the KDF hash output length in bytes (<c>Nh</c>).
    /// </summary>
    public int KdfHashSize => Kdf switch
    {
        HpkeKdfId.HkdfSha256 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE KDF identifier: 0x{(ushort)Kdf:X4}.")
    };

    /// <summary>
    /// Gets the KEM shared secret length in bytes (<c>Nsecret</c>).
    /// </summary>
    public int SharedSecretSize => Kem switch
    {
        HpkeKemId.DhkemP256HkdfSha256 or HpkeKemId.DhkemX25519HkdfSha256 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)Kem:X4}.")
    };

    /// <summary>
    /// Gets the serialized encapsulated key length in bytes (<c>Nenc</c>).
    /// </summary>
    public int EncapsulatedKeySize => Kem switch
    {
        HpkeKemId.DhkemP256HkdfSha256 => 65,
        HpkeKemId.DhkemX25519HkdfSha256 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)Kem:X4}.")
    };

    /// <summary>
    /// Gets the serialized public key length in bytes (<c>Npk</c>).
    /// </summary>
    public int PublicKeySize => EncapsulatedKeySize;

    /// <summary>
    /// Gets the serialized private key length in bytes (<c>Nsk</c>).
    /// </summary>
    public int PrivateKeySize => Kem switch
    {
        HpkeKemId.DhkemP256HkdfSha256 or HpkeKemId.DhkemX25519HkdfSha256 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)Kem:X4}.")
    };

    /// <inheritdoc/>
    public bool Equals(HpkeCipherSuite other) =>
        Kem == other.Kem && Kdf == other.Kdf && Aead == other.Aead;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is HpkeCipherSuite other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
#if NETSTANDARD2_0
        unchecked
        {
            var hash = (int)Kem;
            hash = (hash * 397) ^ (int)Kdf;
            hash = (hash * 397) ^ (int)Aead;
            return hash;
        }
#else
        return HashCode.Combine(Kem, Kdf, Aead);
#endif
    }

    /// <summary>
    /// Determines whether two <see cref="HpkeCipherSuite"/> values are equal.
    /// </summary>
    /// <param name="left">The first ciphersuite.</param>
    /// <param name="right">The second ciphersuite.</param>
    /// <returns><see langword="true"/> if both ciphersuites are identical; otherwise <see langword="false"/>.</returns>
    public static bool operator ==(HpkeCipherSuite left, HpkeCipherSuite right) => left.Equals(right);

    /// <summary>
    /// Determines whether two <see cref="HpkeCipherSuite"/> values are not equal.
    /// </summary>
    /// <param name="left">The first ciphersuite.</param>
    /// <param name="right">The second ciphersuite.</param>
    /// <returns><see langword="true"/> if the ciphersuites differ; otherwise <see langword="false"/>.</returns>
    public static bool operator !=(HpkeCipherSuite left, HpkeCipherSuite right) => !left.Equals(right);
}

/// <summary>
/// Represents an HPKE KEM key pair with automatic secure clearing of private key material on disposal.
/// </summary>
public sealed class HpkeKeyPair : IDisposable
{
    private readonly byte[] privateKey;
    private bool disposed;

    internal HpkeKeyPair(HpkeKemId kem, byte[] privateKey, byte[] publicKey)
    {
        Kem = kem;
        this.privateKey = privateKey;
        PublicKey = publicKey;
    }

    /// <summary>
    /// Gets the KEM identifier for this key pair.
    /// </summary>
    public HpkeKemId Kem { get; }

    /// <summary>
    /// Gets a copy of the serialized private key (<c>sk</c>).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PrivateKey
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return [.. privateKey];
        }
    }

    /// <summary>
    /// Gets a copy of the serialized public key (<c>pk</c>).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PublicKey
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return [.. field];
        }
    }

    /// <summary>
    /// Securely clears the private key material from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            SecureMemoryOperations.SecureClear(privateKey);
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}

/// <summary>
/// Result of an RFC 9180 HPKE single-shot <c>SealBase</c> operation.
/// </summary>
public readonly struct HpkeSealResult
{
    /// <summary>
    /// Gets the serialized encapsulated ephemeral public key (<c>enc</c>).
    /// </summary>
    public readonly byte[] EncapsulatedKey { get; init; }

    /// <summary>
    /// Gets the authenticated ciphertext including the AEAD tag (<c>ct</c>).
    /// </summary>
    public readonly byte[] Ciphertext { get; init; }
}

/// <summary>
/// Stateful RFC 9180 HPKE sender encryption context (<c>ContextS</c>).
/// </summary>
/// <remarks>
/// Tracks the per-message sequence number and derives unique per-message nonces using
/// <c>ComputeNonce(seq) = base_nonce XOR I2OSP(seq, Nn)</c> per RFC 9180 Section 5.2.
/// Always dispose this context when finished to zeroize derived key material.
/// </remarks>
public sealed class HpkeSenderContext : IDisposable
{
    private readonly SecurityPolicyOptions policy;
    private readonly byte[] key;
    private readonly byte[] baseNonce;
    private readonly byte[] exporterSecret;
    private ulong sequenceNumber;
    private bool disposed;

    internal HpkeSenderContext(
        HpkeCipherSuite suite,
        SecurityPolicyOptions policy,
        byte[] encapsulatedKey,
        byte[] key,
        byte[] baseNonce,
        byte[] exporterSecret)
    {
        Suite = suite;
        this.policy = policy;
        EncapsulatedKey = encapsulatedKey;
        this.key = key;
        this.baseNonce = baseNonce;
        this.exporterSecret = exporterSecret;
    }

    /// <summary>
    /// Gets the HPKE ciphersuite for this context.
    /// </summary>
    public HpkeCipherSuite Suite { get; }

    /// <summary>
    /// Gets a copy of the serialized encapsulated key (<c>enc</c>) to transmit to the recipient.
    /// </summary>
    public byte[] EncapsulatedKey
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return [.. field];
        }
    }

    /// <summary>
    /// Gets the current message sequence number (next sequence number to be used).
    /// </summary>
    public ulong SequenceNumber
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return sequenceNumber;
        }
    }

    internal byte[] GetKeyForTests() => [.. key];
    internal byte[] GetBaseNonceForTests() => [.. baseNonce];
    internal byte[] GetExporterSecretForTests() => [.. exporterSecret];

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> with optional <paramref name="associatedData"/> and increments the sequence number.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns>The authenticated ciphertext including the AEAD tag.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the context has been disposed.</exception>
    /// <exception cref="CryptographicException">Thrown if the sequence number limit has been reached.</exception>
    public byte[] Seal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);

        if (sequenceNumber == ulong.MaxValue)
        {
            throw new CryptographicException("HPKE sender context message sequence limit reached.");
        }

        Span<byte> nonce = stackalloc byte[HpkeCore.AeadNonceSize];
        try
        {
            HpkeCore.ComputeNonce(baseNonce, sequenceNumber, nonce);
            var ciphertext = HpkeCore.AeadSeal(Suite.Aead, key, nonce, associatedData, plaintext, policy);
            sequenceNumber++;
            return ciphertext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(nonce);
        }
    }

    /// <summary>
    /// Exports a secret of length <paramref name="length"/> bytes bound to <paramref name="exporterContext"/> per RFC 9180 Section 5.3.
    /// </summary>
    /// <param name="exporterContext">Application-supplied context string for secret export.</param>
    /// <param name="length">Desired exported secret length in bytes (1 to <c>255 * Nh</c>).</param>
    /// <returns>The exported secret bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the context has been disposed.</exception>
    public byte[] Export(ReadOnlySpan<byte> exporterContext, int length)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return HpkeCore.ExportSecret(Suite, exporterSecret, exporterContext, length, policy);
    }

    /// <summary>
    /// Securely clears all key schedule secrets from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            SecureMemoryOperations.SecureClear(key);
            SecureMemoryOperations.SecureClear(baseNonce);
            SecureMemoryOperations.SecureClear(exporterSecret);
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}

/// <summary>
/// Stateful RFC 9180 HPKE recipient decryption context (<c>ContextR</c>).
/// </summary>
/// <remarks>
/// Tracks the per-message sequence number and increments it only after successful authentication
/// per RFC 9180 Section 5.2. Always dispose this context when finished to zeroize derived key material.
/// </remarks>
public sealed class HpkeRecipientContext : IDisposable
{
    private readonly SecurityPolicyOptions policy;
    private readonly byte[] key;
    private readonly byte[] baseNonce;
    private readonly byte[] exporterSecret;
    private ulong sequenceNumber;
    private bool disposed;

    internal HpkeRecipientContext(
        HpkeCipherSuite suite,
        SecurityPolicyOptions policy,
        byte[] key,
        byte[] baseNonce,
        byte[] exporterSecret)
    {
        Suite = suite;
        this.policy = policy;
        this.key = key;
        this.baseNonce = baseNonce;
        this.exporterSecret = exporterSecret;
    }

    /// <summary>
    /// Gets the HPKE ciphersuite for this context.
    /// </summary>
    public HpkeCipherSuite Suite { get; }

    /// <summary>
    /// Gets the current message sequence number (next sequence number expected).
    /// </summary>
    public ulong SequenceNumber
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return sequenceNumber;
        }
    }

    internal byte[] GetKeyForTests() => [.. key];
    internal byte[] GetBaseNonceForTests() => [.. baseNonce];
    internal byte[] GetExporterSecretForTests() => [.. exporterSecret];

    /// <summary>
    /// Decrypts and authenticates <paramref name="ciphertext"/> with optional <paramref name="associatedData"/>,
    /// incrementing the sequence number only if authentication succeeds.
    /// </summary>
    /// <param name="ciphertext">The authenticated ciphertext including the AEAD tag.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the context has been disposed.</exception>
    /// <exception cref="CryptographicException">Thrown if authentication fails or the sequence limit is reached.</exception>
    public byte[] Open(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData = default)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);

        if (sequenceNumber == ulong.MaxValue)
        {
            throw new CryptographicException("HPKE recipient context message sequence limit reached.");
        }

        Span<byte> nonce = stackalloc byte[HpkeCore.AeadNonceSize];
        try
        {
            HpkeCore.ComputeNonce(baseNonce, sequenceNumber, nonce);
            var plaintext = HpkeCore.AeadOpen(Suite.Aead, key, nonce, associatedData, ciphertext, policy);
            sequenceNumber++;
            return plaintext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(nonce);
        }
    }

    /// <summary>
    /// Exports a secret of length <paramref name="length"/> bytes bound to <paramref name="exporterContext"/> per RFC 9180 Section 5.3.
    /// </summary>
    /// <param name="exporterContext">Application-supplied context string for secret export.</param>
    /// <param name="length">Desired exported secret length in bytes (1 to <c>255 * Nh</c>).</param>
    /// <returns>The exported secret bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the context has been disposed.</exception>
    public byte[] Export(ReadOnlySpan<byte> exporterContext, int length)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return HpkeCore.ExportSecret(Suite, exporterSecret, exporterContext, length, policy);
    }

    /// <summary>
    /// Securely clears all key schedule secrets from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            SecureMemoryOperations.SecureClear(key);
            SecureMemoryOperations.SecureClear(baseNonce);
            SecureMemoryOperations.SecureClear(exporterSecret);
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}

/// <summary>
/// Core RFC 9180 Hybrid Public Key Encryption (HPKE) implementation supporting Base mode (<c>mode = 0x00</c>),
/// single-shot <c>SealBase</c>/<c>OpenBase</c>, stateful contexts, and secret export.
/// </summary>
internal sealed class HpkeCore
{
    internal const byte ModeBase = 0x00;
    internal const int AeadNonceSize = 12;
    internal const int AeadTagSize = 16;
    private const int Sha256HashSize = 32;
    private const int P256CoordinateSize = 32;
    private const int P256UncompressedPublicKeySize = 65;

    // ASCII "HPKE-v1"
    private static ReadOnlySpan<byte> VersionLabel => "HPKE-v1"u8;

    // ASCII "KEM"
    private static ReadOnlySpan<byte> KemSuitePrefix => "KEM"u8;

    // ASCII "HPKE"
    private static ReadOnlySpan<byte> HpkeSuitePrefix => "HPKE"u8;

    // RFC 9180 labels
    private static ReadOnlySpan<byte> LabelEaePrk => "eae_prk"u8;
    private static ReadOnlySpan<byte> LabelSharedSecret => "shared_secret"u8;
    private static ReadOnlySpan<byte> LabelDkpPrk => "dkp_prk"u8;
    private static ReadOnlySpan<byte> LabelSk => "sk"u8;
    private static ReadOnlySpan<byte> LabelCandidate => "candidate"u8;
    private static ReadOnlySpan<byte> LabelPskIdHash => "psk_id_hash"u8;
    private static ReadOnlySpan<byte> LabelInfoHash => "info_hash"u8;
    private static ReadOnlySpan<byte> LabelSecret => "secret"u8;
    private static ReadOnlySpan<byte> LabelKey => "key"u8;
    private static ReadOnlySpan<byte> LabelBaseNonce => "base_nonce"u8;
    private static ReadOnlySpan<byte> LabelExp => "exp"u8;
    private static ReadOnlySpan<byte> LabelSec => "sec"u8;

#if !NETSTANDARD
    // NIST P-256 group order n (big-endian):
    // 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    private static ReadOnlySpan<byte> P256Order =>
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ];
#endif


    [AllowNull]
    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(field);

    /// <summary>
    /// Initializes a new <see cref="HpkeCore"/> with the specified optional security policy.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when null.</param>
    public HpkeCore(SecurityPolicyOptions? policy = null)
    {
        EffectivePolicy = policy;
    }

    /// <summary>
    /// Generates a fresh random key pair for the specified HPKE KEM.
    /// </summary>
    /// <param name="kem">The HPKE KEM identifier.</param>
    /// <returns>A disposable <see cref="HpkeKeyPair"/>.</returns>
    public HpkeKeyPair GenerateKeyPair(HpkeKemId kem)
    {
        var activePolicy = EffectivePolicy;
        ValidateKemPolicyAndPlatform(kem, activePolicy);

        var ikmSize = GetKemNsk(kem);
        Span<byte> ikm = stackalloc byte[ikmSize];
        try
        {
            SecureRandomNumberGenerator.Fill(ikm);
            return DeriveKeyPairCore(kem, ikm, activePolicy);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ikm);
        }
    }

    /// <summary>
    /// Deterministically derives an HPKE KEM key pair from input keying material per RFC 9180 Section 7.1.3.
    /// </summary>
    /// <param name="kem">The HPKE KEM identifier.</param>
    /// <param name="ikm">Input keying material (at least <c>Nsk</c> = 32 bytes recommended).</param>
    /// <returns>A disposable <see cref="HpkeKeyPair"/>.</returns>
    public HpkeKeyPair DeriveKeyPair(HpkeKemId kem, ReadOnlySpan<byte> ikm)
    {
        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input keying material cannot be empty.", nameof(ikm));
        }

        var activePolicy = EffectivePolicy;
        ValidateKemPolicyAndPlatform(kem, activePolicy);
        return DeriveKeyPairCore(kem, ikm, activePolicy);
    }

    /// <summary>
    /// Establishes an RFC 9180 Base mode sender context (<c>SetupBaseS</c>) using a freshly generated ephemeral key.
    /// </summary>
    /// <param name="suite">The HPKE ciphersuite.</param>
    /// <param name="recipientPublicKey">The recipient's serialized public key (<c>pkR</c>).</param>
    /// <param name="info">Optional application-supplied context info.</param>
    /// <returns>A disposable <see cref="HpkeSenderContext"/>.</returns>
    public HpkeSenderContext SetupBaseSender(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> info = default)
    {
        var activePolicy = EffectivePolicy;
        ValidateSuitePolicyAndPlatform(suite, activePolicy);

        Span<byte> ikmE = stackalloc byte[suite.PrivateKeySize];
        try
        {
            SecureRandomNumberGenerator.Fill(ikmE);
            return SetupBaseSenderDeterministicCore(suite, recipientPublicKey, info, ikmE, activePolicy, out _);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ikmE);
        }
    }

    /// <summary>
    /// Deterministically establishes an RFC 9180 Base mode sender context from <paramref name="ikmE"/>
    /// for RFC 9180 Appendix A Known Answer Test verification.
    /// </summary>
    internal HpkeSenderContext SetupBaseSenderDeterministic(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> ikmE,
        out byte[] sharedSecretCopy)
    {
        var activePolicy = EffectivePolicy;
        ValidateSuitePolicyAndPlatform(suite, activePolicy);
        return SetupBaseSenderDeterministicCore(suite, recipientPublicKey, info, ikmE, activePolicy, out sharedSecretCopy);
    }

    /// <summary>
    /// Establishes an RFC 9180 Base mode recipient context (<c>SetupBaseR</c>).
    /// </summary>
    /// <param name="suite">The HPKE ciphersuite.</param>
    /// <param name="encapsulatedKey">The serialized encapsulated key (<c>enc</c>) received from the sender.</param>
    /// <param name="recipientPrivateKey">The recipient's serialized private key (<c>skR</c>).</param>
    /// <param name="info">Optional application-supplied context info (must match sender).</param>
    /// <returns>A disposable <see cref="HpkeRecipientContext"/>.</returns>
    public HpkeRecipientContext SetupBaseRecipient(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        ReadOnlySpan<byte> info = default)
    {
        var activePolicy = EffectivePolicy;
        ValidateSuitePolicyAndPlatform(suite, activePolicy);

        var sharedSecret = Decap(suite.Kem, encapsulatedKey, recipientPrivateKey, activePolicy);
        try
        {
            var (key, baseNonce, exporterSecret) = KeyScheduleBase(suite, sharedSecret, info, activePolicy);
            return new HpkeRecipientContext(suite, activePolicy, key, baseNonce, exporterSecret);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
        }
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode encryption (<c>SealBase</c>).
    /// </summary>
    /// <param name="suite">The HPKE ciphersuite.</param>
    /// <param name="recipientPublicKey">The recipient's serialized public key (<c>pkR</c>).</param>
    /// <param name="plaintext">The plaintext to encrypt.</param>
    /// <param name="info">Optional application-supplied context info.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns>The <see cref="HpkeSealResult"/> containing <c>enc</c> and <c>ct</c>.</returns>
    public HpkeSealResult SealBase(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> info = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        using var context = SetupBaseSender(suite, recipientPublicKey, info);
        var ciphertext = context.Seal(plaintext, associatedData);
        return new HpkeSealResult
        {
            EncapsulatedKey = context.EncapsulatedKey,
            Ciphertext = ciphertext
        };
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode decryption (<c>OpenBase</c>).
    /// </summary>
    /// <param name="suite">The HPKE ciphersuite.</param>
    /// <param name="encapsulatedKey">The serialized encapsulated key (<c>enc</c>).</param>
    /// <param name="recipientPrivateKey">The recipient's serialized private key (<c>skR</c>).</param>
    /// <param name="ciphertext">The authenticated ciphertext including the AEAD tag (<c>ct</c>).</param>
    /// <param name="info">Optional application-supplied context info (must match sender).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD, must match sender).</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] OpenBase(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> info = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        using var context = SetupBaseRecipient(suite, encapsulatedKey, recipientPrivateKey, info);
        return context.Open(ciphertext, associatedData);
    }

    /// <summary>
    /// Computes the RFC 9180 Section 5.2 per-message nonce: <c>base_nonce XOR I2OSP(seq, Nn)</c>.
    /// </summary>
    internal static void ComputeNonce(ReadOnlySpan<byte> baseNonce, ulong sequenceNumber, Span<byte> destination)
    {
        if (baseNonce.Length != AeadNonceSize)
        {
            throw new ArgumentException($"HPKE base nonce must be {AeadNonceSize} bytes.", nameof(baseNonce));
        }

        if (destination.Length < AeadNonceSize)
        {
            throw new ArgumentException($"Destination buffer must be at least {AeadNonceSize} bytes.", nameof(destination));
        }

        // I2OSP(seq, 12): 4 leading zero bytes followed by big-endian 64-bit seq.
        Span<byte> seqBytes = stackalloc byte[AeadNonceSize];
        seqBytes.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(seqBytes.Slice(4, 8), sequenceNumber);

        for (var i = 0; i < AeadNonceSize; i++)
        {
            destination[i] = (byte)(baseNonce[i] ^ seqBytes[i]);
        }
    }

    internal static byte[] ExportSecret(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> exporterSecret,
        ReadOnlySpan<byte> exporterContext,
        int length,
        SecurityPolicyOptions activePolicy)
    {
        var maxLen = 255 * suite.KdfHashSize;
        if (length <= 0 || length > maxLen)
        {
            throw new ArgumentOutOfRangeException(
                nameof(length),
                length,
                $"HPKE exported secret length must be between 1 and {maxLen} bytes.");
        }

        Span<byte> suiteId = stackalloc byte[10];
        BuildHpkeSuiteId(suite, suiteId);

        var hkdf = new HkdfCore(activePolicy);
        var hashAlgorithm = GetKdfHashAlgorithm(suite.Kdf);
        var output = new byte[length];
        try
        {
            LabeledExpand(hkdf, hashAlgorithm, suiteId, exporterSecret, LabelSec, exporterContext, output);
            return output;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(output);
            throw;
        }
    }

    internal static byte[] AeadSeal(
        HpkeAeadId aead,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        SecurityPolicyOptions activePolicy)
    {
        return aead switch
        {
            HpkeAeadId.ChaCha20Poly1305 =>
                new ChaCha20Poly1305Core(activePolicy).Encrypt(plaintext, key, nonce, associatedData).Ciphertext,
            HpkeAeadId.Aes128Gcm or HpkeAeadId.Aes256Gcm =>
                new AesGcmCore(activePolicy).Encrypt(plaintext, key, nonce, associatedData).Ciphertext,
            _ => throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)aead:X4}.")
        };
    }

    internal static byte[] AeadOpen(
        HpkeAeadId aead,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        SecurityPolicyOptions activePolicy)
    {
        if (ciphertext.Length < AeadTagSize)
        {
            throw new CryptographicException($"HPKE ciphertext is too short (minimum {AeadTagSize} bytes).");
        }

        return aead switch
        {
            HpkeAeadId.ChaCha20Poly1305 =>
                new ChaCha20Poly1305Core(activePolicy).Decrypt(ciphertext, key, nonce, associatedData),
            HpkeAeadId.Aes128Gcm or HpkeAeadId.Aes256Gcm =>
                new AesGcmCore(activePolicy).Decrypt(ciphertext, key, nonce, associatedData),
            _ => throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)aead:X4}.")
        };
    }

    private static HpkeSenderContext SetupBaseSenderDeterministicCore(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> ikmE,
        SecurityPolicyOptions activePolicy,
        out byte[] sharedSecretCopy)
    {
        var (sharedSecret, enc) = EncapDeterministic(suite.Kem, recipientPublicKey, ikmE, activePolicy);
        try
        {
            sharedSecretCopy = [.. sharedSecret];
            var (key, baseNonce, exporterSecret) = KeyScheduleBase(suite, sharedSecret, info, activePolicy);
            return new HpkeSenderContext(suite, activePolicy, enc, key, baseNonce, exporterSecret);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // RFC 9180 Section 5.1: Key Schedule (mode_base = 0x00)
    // ─────────────────────────────────────────────────────────────────────────

    private static (byte[] Key, byte[] BaseNonce, byte[] ExporterSecret) KeyScheduleBase(
        HpkeCipherSuite suite,
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> info,
        SecurityPolicyOptions activePolicy)
    {
        var hkdf = new HkdfCore(activePolicy);
        var hashAlgorithm = GetKdfHashAlgorithm(suite.Kdf);
        var nh = suite.KdfHashSize;

        Span<byte> suiteId = stackalloc byte[10];
        BuildHpkeSuiteId(suite, suiteId);

        Span<byte> pskIdHash = stackalloc byte[nh];
        Span<byte> infoHash = stackalloc byte[nh];
        Span<byte> keyScheduleContext = stackalloc byte[1 + nh + nh];
        Span<byte> secret = stackalloc byte[nh];

        byte[]? key = null;
        byte[]? baseNonce = null;
        byte[]? exporterSecret = null;

        try
        {
            // psk_id_hash = LabeledExtract("", "psk_id_hash", default_psk_id = "")
            LabeledExtract(hkdf, hashAlgorithm, suiteId, [], LabelPskIdHash, [], pskIdHash);

            // info_hash = LabeledExtract("", "info_hash", info)
            LabeledExtract(hkdf, hashAlgorithm, suiteId, [], LabelInfoHash, info, infoHash);

            // key_schedule_context = concat(mode, psk_id_hash, info_hash)
            keyScheduleContext[0] = ModeBase;
            pskIdHash.CopyTo(keyScheduleContext.Slice(1, nh));
            infoHash.CopyTo(keyScheduleContext.Slice(1 + nh, nh));

            // secret = LabeledExtract(shared_secret, "secret", default_psk = "")
            LabeledExtract(hkdf, hashAlgorithm, suiteId, sharedSecret, LabelSecret, [], secret);

            key = new byte[suite.KeySize];
            baseNonce = new byte[suite.NonceSize];
            exporterSecret = new byte[nh];

            // key = LabeledExpand(secret, "key", key_schedule_context, Nk)
            LabeledExpand(hkdf, hashAlgorithm, suiteId, secret, LabelKey, keyScheduleContext, key);

            // base_nonce = LabeledExpand(secret, "base_nonce", key_schedule_context, Nn)
            LabeledExpand(hkdf, hashAlgorithm, suiteId, secret, LabelBaseNonce, keyScheduleContext, baseNonce);

            // exporter_secret = LabeledExpand(secret, "exp", key_schedule_context, Nh)
            LabeledExpand(hkdf, hashAlgorithm, suiteId, secret, LabelExp, keyScheduleContext, exporterSecret);

            return (key, baseNonce, exporterSecret);
        }
        catch
        {
            if (key != null) SecureMemoryOperations.SecureClear(key);
            if (baseNonce != null) SecureMemoryOperations.SecureClear(baseNonce);
            if (exporterSecret != null) SecureMemoryOperations.SecureClear(exporterSecret);
            throw;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(pskIdHash);
            SecureMemoryOperations.SecureClear(infoHash);
            SecureMemoryOperations.SecureClear(keyScheduleContext);
            SecureMemoryOperations.SecureClear(secret);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // RFC 9180 Section 4.1 & 7.1: DHKEM (X25519 and P-256)
    // ─────────────────────────────────────────────────────────────────────────

    private static HpkeKeyPair DeriveKeyPairCore(
        HpkeKemId kem,
        ReadOnlySpan<byte> ikm,
        SecurityPolicyOptions activePolicy)
    {
        Span<byte> kemSuiteId = stackalloc byte[5];
        BuildKemSuiteId(kem, kemSuiteId);

        var hkdf = new HkdfCore(activePolicy);
        Span<byte> dkpPrk = stackalloc byte[Sha256HashSize];

        try
        {
            LabeledExtract(hkdf, HashAlgorithmName.SHA256, kemSuiteId, [], LabelDkpPrk, ikm, dkpPrk);

            return kem switch
            {
                HpkeKemId.DhkemX25519HkdfSha256 => DeriveX25519KeyPair(hkdf, kemSuiteId, dkpPrk, activePolicy),
                HpkeKemId.DhkemP256HkdfSha256 => DeriveP256KeyPair(hkdf, kemSuiteId, dkpPrk),
                _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)kem:X4}.")
            };
        }
        finally
        {
            SecureMemoryOperations.SecureClear(dkpPrk);
        }
    }

    private static HpkeKeyPair DeriveX25519KeyPair(
        HkdfCore hkdf,
        ReadOnlySpan<byte> kemSuiteId,
        ReadOnlySpan<byte> dkpPrk,
        SecurityPolicyOptions activePolicy)
    {
        var sk = new byte[32];
        try
        {
            LabeledExpand(hkdf, HashAlgorithmName.SHA256, kemSuiteId, dkpPrk, LabelSk, [], sk);
            var pk = new Curve25519Core(activePolicy).DerivePublicKey(sk);
            return new HpkeKeyPair(HpkeKemId.DhkemX25519HkdfSha256, sk, pk);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(sk);
            throw;
        }
    }

    private static (byte[] SharedSecret, byte[] Enc) EncapDeterministic(
        HpkeKemId kem,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> ikmE,
        SecurityPolicyOptions activePolicy)
    {
        return kem switch
        {
            HpkeKemId.DhkemX25519HkdfSha256 => EncapX25519(recipientPublicKey, ikmE, activePolicy),
            HpkeKemId.DhkemP256HkdfSha256 => EncapP256(recipientPublicKey, ikmE, activePolicy),
            _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)kem:X4}.")
        };
    }

    private static byte[] Decap(
        HpkeKemId kem,
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        SecurityPolicyOptions activePolicy)
    {
        return kem switch
        {
            HpkeKemId.DhkemX25519HkdfSha256 => DecapX25519(encapsulatedKey, recipientPrivateKey, activePolicy),
            HpkeKemId.DhkemP256HkdfSha256 => DecapP256(encapsulatedKey, recipientPrivateKey, activePolicy),
            _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)kem:X4}.")
        };
    }

    private static (byte[] SharedSecret, byte[] Enc) EncapX25519(
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> ikmE,
        SecurityPolicyOptions activePolicy)
    {
        if (recipientPublicKey.Length != 32)
        {
            throw new ArgumentException($"X25519 public key must be 32 bytes, got {recipientPublicKey.Length}.", nameof(recipientPublicKey));
        }

        using var ephemeral = DeriveKeyPairCore(HpkeKemId.DhkemX25519HkdfSha256, ikmE, activePolicy);
        var skE = ephemeral.PrivateKey;
        var enc = ephemeral.PublicKey;
        byte[]? dh = null;
        Span<byte> kemContext = stackalloc byte[64];

        try
        {
            var curve = new Curve25519Core(activePolicy);
            dh = curve.ComputeSharedSecret(skE, recipientPublicKey.ToArray());

            enc.CopyTo(kemContext.Slice(0, 32));
            recipientPublicKey.CopyTo(kemContext.Slice(32, 32));

            var sharedSecret = ExtractAndExpand(HpkeKemId.DhkemX25519HkdfSha256, dh, kemContext, activePolicy);
            return (sharedSecret, enc);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skE);
            if (dh != null) SecureMemoryOperations.SecureClear(dh);
            SecureMemoryOperations.SecureClear(kemContext);
        }
    }

    private static byte[] DecapX25519(
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        SecurityPolicyOptions activePolicy)
    {
        if (encapsulatedKey.Length != 32)
        {
            throw new CryptographicException($"X25519 encapsulated key must be 32 bytes, got {encapsulatedKey.Length}.");
        }

        if (recipientPrivateKey.Length != 32)
        {
            throw new ArgumentException($"X25519 private key must be 32 bytes, got {recipientPrivateKey.Length}.", nameof(recipientPrivateKey));
        }

        var skR = recipientPrivateKey.ToArray();
        byte[]? dh = null;
        Span<byte> kemContext = stackalloc byte[64];

        try
        {
            var curve = new Curve25519Core(activePolicy);
            dh = curve.ComputeSharedSecret(skR, encapsulatedKey.ToArray());
            var pkRm = curve.DerivePublicKey(skR);

            encapsulatedKey.CopyTo(kemContext.Slice(0, 32));
            pkRm.CopyTo(kemContext.Slice(32, 32));

            return ExtractAndExpand(HpkeKemId.DhkemX25519HkdfSha256, dh, kemContext, activePolicy);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skR);
            if (dh != null) SecureMemoryOperations.SecureClear(dh);
            SecureMemoryOperations.SecureClear(kemContext);
        }
    }

#if NETSTANDARD
    private static HpkeKeyPair DeriveP256KeyPair(HkdfCore hkdf, ReadOnlySpan<byte> kemSuiteId, ReadOnlySpan<byte> dkpPrk)
    {
        _ = hkdf;
        _ = kemSuiteId;
        _ = dkpPrk;
        throw CreateP256PlatformNotSupportedException();
    }

    private static (byte[] SharedSecret, byte[] Enc) EncapP256(
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> ikmE,
        SecurityPolicyOptions activePolicy)
    {
        _ = recipientPublicKey;
        _ = ikmE;
        _ = activePolicy;
        throw CreateP256PlatformNotSupportedException();
    }

    private static byte[] DecapP256(
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        SecurityPolicyOptions activePolicy)
    {
        _ = encapsulatedKey;
        _ = recipientPrivateKey;
        _ = activePolicy;
        throw CreateP256PlatformNotSupportedException();
    }
#else
    private static HpkeKeyPair DeriveP256KeyPair(
        HkdfCore hkdf,
        ReadOnlySpan<byte> kemSuiteId,
        ReadOnlySpan<byte> dkpPrk)
    {
        Span<byte> candidate = stackalloc byte[P256CoordinateSize];
        Span<byte> counterByte = stackalloc byte[1];
        byte[]? sk = null;

        try
        {
            for (var counter = 0; counter <= 255; counter++)
            {
                counterByte[0] = (byte)counter;
                LabeledExpand(hkdf, HashAlgorithmName.SHA256, kemSuiteId, dkpPrk, LabelCandidate, counterByte, candidate);

                // P-256 bitmask = 0xFF (no masking needed; candidate is 32 bytes).
                if (IsValidNistScalar(candidate, P256Order))
                {
                    sk = candidate.ToArray();
                    using var ecdh = ImportP256PrivateKey(sk);
                    var pk = ExportUncompressedP256PublicKey(ecdh);
                    return new HpkeKeyPair(HpkeKemId.DhkemP256HkdfSha256, sk, pk);
                }
            }

            throw new CryptographicException("DHKEM(P-256, HKDF-SHA256) DeriveKeyPair failed to find a valid scalar within 256 iterations.");
        }
        catch
        {
            if (sk != null) SecureMemoryOperations.SecureClear(sk);
            throw;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(candidate);
        }
    }

    private static (byte[] SharedSecret, byte[] Enc) EncapP256(
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> ikmE,
        SecurityPolicyOptions activePolicy)
    {
        ValidateUncompressedP256Point(recipientPublicKey);

        using var ephemeral = DeriveKeyPairCore(HpkeKemId.DhkemP256HkdfSha256, ikmE, activePolicy);
        var skE = ephemeral.PrivateKey;
        var enc = ephemeral.PublicKey;
        byte[]? dh = null;
        Span<byte> kemContext = stackalloc byte[P256UncompressedPublicKeySize * 2];

        try
        {
            dh = ComputeP256Dh(skE, recipientPublicKey);

            enc.CopyTo(kemContext.Slice(0, P256UncompressedPublicKeySize));
            recipientPublicKey.CopyTo(kemContext.Slice(P256UncompressedPublicKeySize, P256UncompressedPublicKeySize));

            var sharedSecret = ExtractAndExpand(HpkeKemId.DhkemP256HkdfSha256, dh, kemContext, activePolicy);
            return (sharedSecret, enc);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skE);
            if (dh != null) SecureMemoryOperations.SecureClear(dh);
            SecureMemoryOperations.SecureClear(kemContext);
        }
    }

    private static byte[] DecapP256(
        ReadOnlySpan<byte> encapsulatedKey,
        ReadOnlySpan<byte> recipientPrivateKey,
        SecurityPolicyOptions activePolicy)
    {
        ValidateUncompressedP256Point(encapsulatedKey);
        ValidateP256PrivateScalar(recipientPrivateKey);

        byte[]? dh = null;
        Span<byte> kemContext = stackalloc byte[P256UncompressedPublicKeySize * 2];

        try
        {
            using var recipient = ImportP256PrivateKey(recipientPrivateKey);
            var pkRm = ExportUncompressedP256PublicKey(recipient);

            using var ephemeralPeer = ImportP256PublicKey(encapsulatedKey);
            dh = recipient.DeriveRawSecretAgreement(ephemeralPeer.PublicKey);

            encapsulatedKey.CopyTo(kemContext.Slice(0, P256UncompressedPublicKeySize));
            pkRm.CopyTo(kemContext.Slice(P256UncompressedPublicKeySize, P256UncompressedPublicKeySize));

            return ExtractAndExpand(HpkeKemId.DhkemP256HkdfSha256, dh, kemContext, activePolicy);
        }
        finally
        {
            if (dh != null) SecureMemoryOperations.SecureClear(dh);
            SecureMemoryOperations.SecureClear(kemContext);
        }
    }

    private static byte[] ComputeP256Dh(ReadOnlySpan<byte> privateScalar, ReadOnlySpan<byte> peerUncompressedPoint)
    {
        using var local = ImportP256PrivateKey(privateScalar);
        using var peer = ImportP256PublicKey(peerUncompressedPoint);
        return local.DeriveRawSecretAgreement(peer.PublicKey);
    }

    private static void ValidateUncompressedP256Point(ReadOnlySpan<byte> point)
    {
        if (point.Length != P256UncompressedPublicKeySize || point[0] != 0x04)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                $"P-256 public key must be a {P256UncompressedPublicKeySize}-byte uncompressed SEC1 point starting with 0x04.");
        }

        var x = point.Slice(1, P256CoordinateSize);
        var y = point.Slice(1 + P256CoordinateSize, P256CoordinateSize);
        NistCurveMath.ValidatePointOnCurve(x, y, 256);
    }

    private static void ValidateP256PrivateScalar(ReadOnlySpan<byte> scalar)
    {
        if (scalar.Length != P256CoordinateSize || !IsValidNistScalar(scalar, P256Order))
        {
            throw new ArgumentException("P-256 private key must be a 32-byte non-zero scalar strictly less than the curve order.", nameof(scalar));
        }
    }

    private static ECDiffieHellman ImportP256PublicKey(ReadOnlySpan<byte> uncompressedPoint)
    {
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = uncompressedPoint.Slice(1, P256CoordinateSize).ToArray(),
                Y = uncompressedPoint.Slice(1 + P256CoordinateSize, P256CoordinateSize).ToArray()
            }
        };

        return ECDiffieHellman.Create(parameters);
    }

    private static ECDiffieHellman ImportP256PrivateKey(ReadOnlySpan<byte> scalar)
    {
        var ecParams = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = scalar.ToArray()
        };

        byte[]? sec1Der = null;
        try
        {
            sec1Der = Asn1KeyCodec.EncodeEcdsaSec1PrivateKey(ecParams, 256);
            var ecdh = ECDiffieHellman.Create();
            try
            {
                ecdh.ImportECPrivateKey(sec1Der, out _);
                return ecdh;
            }
            catch
            {
                ecdh.Dispose();
                throw;
            }
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref ecParams);
            if (sec1Der != null)
            {
                SecureMemoryOperations.SecureClear(sec1Der);
            }
        }
    }

    private static byte[] ExportUncompressedP256PublicKey(ECDiffieHellman ecdh)
    {
        var parameters = ecdh.ExportParameters(includePrivateParameters: false);
        var x = parameters.Q.X ?? throw new CryptographicException("Failed to export P-256 public key X coordinate.");
        var y = parameters.Q.Y ?? throw new CryptographicException("Failed to export P-256 public key Y coordinate.");

        var uncompressed = new byte[P256UncompressedPublicKeySize];
        uncompressed[0] = 0x04;
        CopyLeftPadded(x, uncompressed.AsSpan(1, P256CoordinateSize));
        CopyLeftPadded(y, uncompressed.AsSpan(1 + P256CoordinateSize, P256CoordinateSize));
        return uncompressed;
    }

    private static void CopyLeftPadded(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        destination.Clear();
        source.CopyTo(destination.Slice(destination.Length - source.Length));
    }

    internal static bool IsValidNistScalar(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> order)
    {
        if (scalar.Length != order.Length)
        {
            return false;
        }

        byte nonZero = 0;
        for (var i = 0; i < scalar.Length; i++)
        {
            nonZero |= scalar[i];
        }

        if (nonZero == 0)
        {
            return false;
        }

        // Check scalar < order (big-endian)
        for (var i = 0; i < scalar.Length; i++)
        {
            if (scalar[i] < order[i])
            {
                return true;
            }

            if (scalar[i] > order[i])
            {
                return false;
            }
        }

        // Equal to order is invalid
        return false;
    }
#endif

    // ─────────────────────────────────────────────────────────────────────────
    // RFC 9180 Section 4: LabeledExtract, LabeledExpand, ExtractAndExpand
    // ─────────────────────────────────────────────────────────────────────────

    private static byte[] ExtractAndExpand(
        HpkeKemId kem,
        ReadOnlySpan<byte> dh,
        ReadOnlySpan<byte> kemContext,
        SecurityPolicyOptions activePolicy)
    {
        Span<byte> kemSuiteId = stackalloc byte[5];
        BuildKemSuiteId(kem, kemSuiteId);

        var hkdf = new HkdfCore(activePolicy);
        Span<byte> eaePrk = stackalloc byte[Sha256HashSize];
        var sharedSecret = new byte[Sha256HashSize];

        try
        {
            LabeledExtract(hkdf, HashAlgorithmName.SHA256, kemSuiteId, [], LabelEaePrk, dh, eaePrk);
            LabeledExpand(hkdf, HashAlgorithmName.SHA256, kemSuiteId, eaePrk, LabelSharedSecret, kemContext, sharedSecret);
            return sharedSecret;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            throw;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(eaePrk);
        }
    }

    private static void LabeledExtract(
        HkdfCore hkdf,
        HashAlgorithmName hashAlgorithm,
        ReadOnlySpan<byte> suiteId,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> label,
        ReadOnlySpan<byte> ikm,
        Span<byte> destination)
    {
        var totalLen = VersionLabel.Length + suiteId.Length + label.Length + ikm.Length;
        var labeledIkm = new byte[totalLen];
        try
        {
            var offset = 0;
            VersionLabel.CopyTo(labeledIkm.AsSpan(offset));
            offset += VersionLabel.Length;
            suiteId.CopyTo(labeledIkm.AsSpan(offset));
            offset += suiteId.Length;
            label.CopyTo(labeledIkm.AsSpan(offset));
            offset += label.Length;
            ikm.CopyTo(labeledIkm.AsSpan(offset));

            _ = hkdf.Extract(labeledIkm, salt, destination, hashAlgorithm);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(labeledIkm);
        }
    }

    private static void LabeledExpand(
        HkdfCore hkdf,
        HashAlgorithmName hashAlgorithm,
        ReadOnlySpan<byte> suiteId,
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> label,
        ReadOnlySpan<byte> info,
        Span<byte> destination)
    {
        var outputLength = destination.Length;
        if (outputLength <= 0 || outputLength > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(destination), $"HPKE LabeledExpand length {outputLength} is out of range.");
        }

        var totalLen = 2 + VersionLabel.Length + suiteId.Length + label.Length + info.Length;
        var labeledInfo = new byte[totalLen];
        try
        {
            BinaryPrimitives.WriteUInt16BigEndian(labeledInfo.AsSpan(0, 2), (ushort)outputLength);
            var offset = 2;
            VersionLabel.CopyTo(labeledInfo.AsSpan(offset));
            offset += VersionLabel.Length;
            suiteId.CopyTo(labeledInfo.AsSpan(offset));
            offset += suiteId.Length;
            label.CopyTo(labeledInfo.AsSpan(offset));
            offset += label.Length;
            info.CopyTo(labeledInfo.AsSpan(offset));

            hkdf.Expand(prk, labeledInfo, destination, hashAlgorithm);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(labeledInfo);
        }
    }

    private static void BuildKemSuiteId(HpkeKemId kem, Span<byte> destination)
    {
        KemSuitePrefix.CopyTo(destination.Slice(0, 3));
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(3, 2), (ushort)kem);
    }

    private static void BuildHpkeSuiteId(HpkeCipherSuite suite, Span<byte> destination)
    {
        HpkeSuitePrefix.CopyTo(destination.Slice(0, 4));
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4, 2), (ushort)suite.Kem);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(6, 2), (ushort)suite.Kdf);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(8, 2), (ushort)suite.Aead);
    }

    private static HashAlgorithmName GetKdfHashAlgorithm(HpkeKdfId kdf) => kdf switch
    {
        HpkeKdfId.HkdfSha256 => HashAlgorithmName.SHA256,
        _ => throw new NotSupportedException($"Unsupported HPKE KDF identifier: 0x{(ushort)kdf:X4}.")
    };

    private static int GetKemNsk(HpkeKemId kem) => kem switch
    {
        HpkeKemId.DhkemP256HkdfSha256 or HpkeKemId.DhkemX25519HkdfSha256 => 32,
        _ => throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)kem:X4}.")
    };

    private static void ValidateKemPolicyAndPlatform(HpkeKemId kem, SecurityPolicyOptions activePolicy)
    {
        switch (kem)
        {
            case HpkeKemId.DhkemX25519HkdfSha256:
                activePolicy.ValidateKeyAgreement("X25519");
                break;
            case HpkeKemId.DhkemP256HkdfSha256:
#if NETSTANDARD
                throw CreateP256PlatformNotSupportedException();
#else
                activePolicy.ValidateKeyAgreement("ECDH-P256");
                break;
#endif
            default:
                throw new NotSupportedException($"Unsupported HPKE KEM identifier: 0x{(ushort)kem:X4}.");
        }
    }

    private static void ValidateSuitePolicyAndPlatform(HpkeCipherSuite suite, SecurityPolicyOptions activePolicy)
    {
        ValidateKemPolicyAndPlatform(suite.Kem, activePolicy);

        if (suite.Kdf != HpkeKdfId.HkdfSha256)
        {
            throw new NotSupportedException($"Unsupported HPKE KDF identifier: 0x{(ushort)suite.Kdf:X4}.");
        }

        activePolicy.ValidateHash("SHA256");

        switch (suite.Aead)
        {
            case HpkeAeadId.ChaCha20Poly1305:
                activePolicy.ValidateSymmetric("CHACHA20-POLY1305");
                break;
            case HpkeAeadId.Aes128Gcm:
#if NETSTANDARD
                throw CreateAesGcmPlatformNotSupportedException();
#else
                activePolicy.ValidateSymmetric("AES-GCM");
                activePolicy.ValidateKeySize("AES-GCM", 128);
                break;
#endif
            case HpkeAeadId.Aes256Gcm:
#if NETSTANDARD
                throw CreateAesGcmPlatformNotSupportedException();
#else
                activePolicy.ValidateSymmetric("AES-GCM");
                activePolicy.ValidateKeySize("AES-GCM", 256);
                break;
#endif
            default:
                throw new NotSupportedException($"Unsupported HPKE AEAD identifier: 0x{(ushort)suite.Aead:X4}.");
        }
    }

#if NETSTANDARD
    private static PlatformNotSupportedException CreateP256PlatformNotSupportedException() =>
        new("HPKE DHKEM(P-256, HKDF-SHA256) is not supported on .NET Standard 2.0/2.1. Use .NET 8.0+ or DHKEM(X25519, HKDF-SHA256) with ChaCha20-Poly1305.");

    private static PlatformNotSupportedException CreateAesGcmPlatformNotSupportedException() =>
        new("HPKE with AES-GCM is not supported on .NET Standard 2.0/2.1 because BCL AesGcm is unavailable. Use ChaCha20-Poly1305 or .NET 8.0+.");
#endif
}
