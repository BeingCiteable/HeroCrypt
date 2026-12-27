using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.MessageExchange;

/// <summary>
/// Fluent builder for hybrid classical + post-quantum authenticated encryption
/// combining X-Wing (X25519 + ML-KEM-768) with an AEAD cipher (AES-256-GCM, ChaCha20-Poly1305, or XChaCha20-Poly1305)
/// across all target frameworks and operating systems.
/// </summary>
/// <remarks>
/// <para>
/// This protocol provides quantum-resistant confidentiality while preserving full classical
/// X25519 security: an attacker must break <b>both</b> ML-KEM-768 and X25519 to recover the
/// payload encryption key.
/// </para>
/// <para>
/// The derived 32-byte payload key binds the envelope version, hybrid KEM scheme (<c>X-Wing</c>),
/// combiner mode (<c>SHA3-256</c> or <c>HKDF-SHA256</c>), and AEAD cipher name via HKDF-SHA256
/// domain separation, preventing algorithm or combiner downgrade attacks.
/// </para>
/// <para>
/// Like <c>HybridEncryptionBuilder</c>, this envelope provides confidentiality and integrity
/// for the payload and associated data, but does not authenticate the sender or prevent replay.
/// </para>
/// </remarks>
public sealed class HybridPqcEncryptionBuilder
{
    internal const int CurrentVersion = 1;
    internal const string SchemeName = "X-Wing";
    private const string Sha3CombinerName = "SHA3-256";
    private const string HkdfCombinerName = "HKDF-SHA256";

    private EncryptionAlgorithm algorithm = EncryptionAlgorithm.AesGcm;
    private XWingCombinerMode combinerMode = XWingCombinerMode.Auto;
    private SecurityPolicyOptions? securityPolicy;

    /// <summary>
    /// Sets the symmetric AEAD cipher used for payload encryption (defaults to <see cref="EncryptionAlgorithm.AesGcm"/>).
    /// </summary>
    /// <param name="value">One of <see cref="EncryptionAlgorithm.AesGcm"/>, <see cref="EncryptionAlgorithm.ChaCha20Poly1305"/>, or <see cref="EncryptionAlgorithm.XChaCha20Poly1305"/>.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HybridPqcEncryptionBuilder WithEncryptionAlgorithm(EncryptionAlgorithm value)
    {
        ValidateAlgorithm(value);
        algorithm = value;
        return this;
    }

    /// <summary>
    /// Sets the X-Wing key combiner mode (defaults to <see cref="XWingCombinerMode.Auto"/>).
    /// </summary>
    /// <param name="mode">The combiner mode to use.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HybridPqcEncryptionBuilder WithCombinerMode(XWingCombinerMode mode)
    {
        _ = XWingCore.ResolveCombinerMode(mode);
        combinerMode = mode;
        return this;
    }

    /// <summary>
    /// Sets an explicit security policy for operations performed by this builder.
    /// </summary>
    /// <param name="policy">The security policy to enforce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HybridPqcEncryptionBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        PqcPemHelper.ThrowIfNull(policy);

        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Generates a new X-Wing hybrid key pair (ML-KEM-768 + X25519).
    /// </summary>
    /// <returns>A disposable <see cref="XWingCore.XWingKeyPair"/>.</returns>
    public XWingCore.XWingKeyPair GenerateKeyPair()
    {
        return new XWingCore(securityPolicy ?? SecurityPolicy.CurrentPolicy).GenerateKeyPair(combinerMode);
    }

    /// <summary>
    /// Encrypts UTF-8 text to a recipient's raw 1216-byte X-Wing public key.
    /// </summary>
    /// <param name="plaintext">The text to encrypt.</param>
    /// <param name="recipientPublicKey">The recipient's 1216-byte X-Wing public key.</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns>A portable <see cref="HybridPqcEncryptionEnvelope"/>.</returns>
    public HybridPqcEncryptionEnvelope Encrypt(string plaintext, ReadOnlySpan<byte> recipientPublicKey, byte[]? associatedData = null)
    {
        PqcPemHelper.ThrowIfNull(plaintext);

        var bytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            var envelope = Encrypt(bytes.AsSpan(), recipientPublicKey, associatedData is null ? ReadOnlySpan<byte>.Empty : associatedData.AsSpan());
            envelope.IsText = true;
            return envelope;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(bytes);
        }
    }

    /// <summary>
    /// Encrypts UTF-8 text to a recipient's PEM-encoded X-Wing public key (<c>XWING PUBLIC KEY</c>).
    /// </summary>
    /// <param name="plaintext">The text to encrypt.</param>
    /// <param name="recipientPublicKeyPem">The recipient's PEM-encoded X-Wing public key.</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns>A portable <see cref="HybridPqcEncryptionEnvelope"/>.</returns>
    public HybridPqcEncryptionEnvelope Encrypt(string plaintext, string recipientPublicKeyPem, byte[]? associatedData = null)
    {
        var rawPublicKey = XWingCore.ImportPublicKeyPem(recipientPublicKeyPem);
        return Encrypt(plaintext, rawPublicKey, associatedData);
    }

    /// <summary>
    /// Encrypts binary data to a recipient's raw 1216-byte X-Wing public key.
    /// </summary>
    /// <param name="data">The plaintext bytes to encrypt.</param>
    /// <param name="recipientPublicKey">The recipient's 1216-byte X-Wing public key.</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns>A portable <see cref="HybridPqcEncryptionEnvelope"/>.</returns>
    public HybridPqcEncryptionEnvelope Encrypt(byte[] data, ReadOnlySpan<byte> recipientPublicKey, byte[]? associatedData = null)
    {
        PqcPemHelper.ThrowIfNull(data);

        return Encrypt(data.AsSpan(), recipientPublicKey, associatedData is null ? ReadOnlySpan<byte>.Empty : associatedData.AsSpan());
    }

    /// <summary>
    /// Encrypts binary data to a recipient's PEM-encoded X-Wing public key (<c>XWING PUBLIC KEY</c>).
    /// </summary>
    /// <param name="data">The plaintext bytes to encrypt.</param>
    /// <param name="recipientPublicKeyPem">The recipient's PEM-encoded X-Wing public key.</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns>A portable <see cref="HybridPqcEncryptionEnvelope"/>.</returns>
    public HybridPqcEncryptionEnvelope Encrypt(byte[] data, string recipientPublicKeyPem, byte[]? associatedData = null)
    {
        var rawPublicKey = XWingCore.ImportPublicKeyPem(recipientPublicKeyPem);
        return Encrypt(data, rawPublicKey, associatedData);
    }

    /// <summary>
    /// Encrypts a plaintext span to a recipient's raw 1216-byte X-Wing public key.
    /// </summary>
    /// <param name="data">The plaintext bytes to encrypt.</param>
    /// <param name="recipientPublicKey">The recipient's 1216-byte X-Wing public key.</param>
    /// <param name="associatedData">Optional additional authenticated data.</param>
    /// <returns>A portable <see cref="HybridPqcEncryptionEnvelope"/>.</returns>
    public HybridPqcEncryptionEnvelope Encrypt(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> associatedData = default)
    {
        var activePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        var selectedAlgorithm = algorithm;
        ValidateAlgorithm(selectedAlgorithm);
        ValidateSymmetricPolicy(activePolicy, selectedAlgorithm);

        var xwing = new XWingCore(activePolicy);
        using var encapsulation = xwing.Encapsulate(recipientPublicKey, combinerMode);

        var combinerName = ToCombinerName(encapsulation.CombinerMode);
        var payloadKey = DerivePayloadKey(encapsulation.SharedSecret, CurrentVersion, SchemeName, combinerName, selectedAlgorithm, activePolicy);
        try
        {
            var (ciphertext, nonce) = EncryptPayload(data, payloadKey, associatedData, selectedAlgorithm, activePolicy);

            return new HybridPqcEncryptionEnvelope
            {
                Version = CurrentVersion,
                Scheme = SchemeName,
                Combiner = combinerName,
                Algorithm = selectedAlgorithm.ToString(),
                EncapsulatedKey = Convert.ToBase64String(encapsulation.Ciphertext),
                Nonce = Convert.ToBase64String(nonce),
                Ciphertext = Convert.ToBase64String(ciphertext),
                AssociatedData = associatedData.IsEmpty ? null : ToBase64(associatedData),
                IsText = false
            };
        }
        finally
        {
            SecureMemoryOperations.SecureClear(payloadKey);
        }
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to UTF-8 text using an <see cref="XWingCore.XWingKeyPair"/>.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="keyPair">The recipient's X-Wing key pair.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted UTF-8 string.</returns>
    public static string DecryptToString(
        HybridPqcEncryptionEnvelope envelope,
        XWingCore.XWingKeyPair keyPair,
        SecurityPolicyOptions? policy = null)
    {
        var data = DecryptToBytes(envelope, keyPair, policy);
        try
        {
            return Encoding.UTF8.GetString(data);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(data);
        }
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to UTF-8 text using the recipient's 32-byte X-Wing private seed.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="recipientSeed">The recipient's 32-byte X-Wing private seed.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted UTF-8 string.</returns>
    public static string DecryptToString(
        HybridPqcEncryptionEnvelope envelope,
        ReadOnlySpan<byte> recipientSeed,
        SecurityPolicyOptions? policy = null)
    {
        var data = DecryptToBytes(envelope, recipientSeed, policy);
        try
        {
            return Encoding.UTF8.GetString(data);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(data);
        }
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to UTF-8 text using the recipient's <c>XWING PRIVATE KEY</c> PEM string.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="recipientPrivateKeyPem">The recipient's PEM-encoded X-Wing private seed.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted UTF-8 string.</returns>
    public static string DecryptToString(
        HybridPqcEncryptionEnvelope envelope,
        string recipientPrivateKeyPem,
        SecurityPolicyOptions? policy = null)
    {
        var data = DecryptToBytes(envelope, recipientPrivateKeyPem, policy);
        try
        {
            return Encoding.UTF8.GetString(data);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(data);
        }
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to raw bytes using the recipient's 32-byte X-Wing private seed.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="recipientSeed">The recipient's 32-byte X-Wing private seed.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted plaintext bytes.</returns>
    public static byte[] DecryptToBytes(
        HybridPqcEncryptionEnvelope envelope,
        ReadOnlySpan<byte> recipientSeed,
        SecurityPolicyOptions? policy = null)
    {
        PqcPemHelper.ThrowIfNull(envelope);

        var activePolicy = policy ?? SecurityPolicy.CurrentPolicy;
        var combiner = ParseCombinerName(envelope.Combiner);
        using var keyPair = new XWingCore(activePolicy).ImportSeed(recipientSeed, combiner);
        return DecryptToBytes(envelope, keyPair, activePolicy);
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to raw bytes using the recipient's <c>XWING PRIVATE KEY</c> PEM string.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="recipientPrivateKeyPem">The recipient's PEM-encoded X-Wing private seed.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted plaintext bytes.</returns>
    public static byte[] DecryptToBytes(
        HybridPqcEncryptionEnvelope envelope,
        string recipientPrivateKeyPem,
        SecurityPolicyOptions? policy = null)
    {
        PqcPemHelper.ThrowIfNull(envelope);

        var activePolicy = policy ?? SecurityPolicy.CurrentPolicy;
        var combiner = ParseCombinerName(envelope.Combiner);
        using var keyPair = new XWingCore(activePolicy).ImportPrivateKeyPem(recipientPrivateKeyPem, combiner);
        return DecryptToBytes(envelope, keyPair, activePolicy);
    }

    /// <summary>
    /// Decrypts a hybrid PQC envelope to raw bytes using an <see cref="XWingCore.XWingKeyPair"/>.
    /// </summary>
    /// <param name="envelope">The envelope to decrypt.</param>
    /// <param name="keyPair">The recipient's X-Wing key pair.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The decrypted plaintext bytes.</returns>
    public static byte[] DecryptToBytes(
        HybridPqcEncryptionEnvelope envelope,
        XWingCore.XWingKeyPair keyPair,
        SecurityPolicyOptions? policy = null)
    {
        PqcPemHelper.ThrowIfNull(envelope);
        PqcPemHelper.ThrowIfNull(keyPair);

        if (envelope.Version != CurrentVersion)
        {
            throw new CryptographicException($"Unsupported hybrid PQC envelope version: {envelope.Version}.");
        }

        if (!string.Equals(envelope.Scheme, SchemeName, StringComparison.Ordinal))
        {
            throw new ArgumentException($"Unsupported hybrid PQC scheme '{envelope.Scheme}'. Expected '{SchemeName}'.", nameof(envelope));
        }

        var combiner = ParseCombinerName(envelope.Combiner);
        if (keyPair.CombinerMode != combiner)
        {
            throw new CryptographicException(
                $"Envelope combiner '{envelope.Combiner}' does not match key pair combiner '{ToCombinerName(keyPair.CombinerMode)}'.");
        }

        var alg = ParseAlgorithmName(envelope.Algorithm);
        var activePolicy = policy ?? SecurityPolicy.CurrentPolicy;
        ValidateSymmetricPolicy(activePolicy, alg);

        var encapsulatedKey = DecodeBase64Field(envelope.EncapsulatedKey, nameof(envelope.EncapsulatedKey));
        var nonce = DecodeBase64Field(envelope.Nonce, nameof(envelope.Nonce));
        var ciphertext = DecodeBase64Field(envelope.Ciphertext, nameof(envelope.Ciphertext));
        var aad = envelope.AssociatedData is null
            ? []
            : DecodeBase64Field(envelope.AssociatedData, nameof(envelope.AssociatedData));

        var sharedSecret = keyPair.Decapsulate(encapsulatedKey);
        byte[]? payloadKey = null;
        try
        {
            payloadKey = DerivePayloadKey(sharedSecret, envelope.Version, envelope.Scheme, envelope.Combiner, alg, activePolicy);
            return DecryptPayload(ciphertext, payloadKey, nonce, aad, alg, activePolicy);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            if (payloadKey != null)
            {
                SecureMemoryOperations.SecureClear(payloadKey);
            }
        }
    }

    private static string ToBase64(ReadOnlySpan<byte> data)
    {
#if NETSTANDARD2_0
        return Convert.ToBase64String(data.ToArray());
#else
        return Convert.ToBase64String(data);
#endif
    }

    private static byte[] DerivePayloadKey(
        ReadOnlySpan<byte> sharedSecret,
        int version,
        string scheme,
        string combinerName,
        EncryptionAlgorithm algorithm,
        SecurityPolicyOptions policy)
    {
        var info = Encoding.UTF8.GetBytes($"HeroCrypt-HybridPqc-v{version}|{scheme}|{combinerName}|{algorithm}");
        return new HkdfCore(policy).DeriveKey(sharedSecret, [], info, 32, HashAlgorithmName.SHA256);
    }

    private static (byte[] Ciphertext, byte[] Nonce) EncryptPayload(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> aad,
        EncryptionAlgorithm algorithm,
        SecurityPolicyOptions policy)
    {
        if (algorithm == EncryptionAlgorithm.AesGcm)
        {
            var result = new AesGcmCore(policy).Encrypt(plaintext, key, associatedData: aad);
            return (result.Ciphertext, result.Nonce);
        }

        if (algorithm == EncryptionAlgorithm.ChaCha20Poly1305)
        {
            var result = new ChaCha20Poly1305Core(policy).Encrypt(plaintext, key, associatedData: aad);
            return (result.Ciphertext, result.Nonce);
        }

        if (algorithm == EncryptionAlgorithm.XChaCha20Poly1305)
        {
            var result = new XChaCha20Poly1305Core(policy).Encrypt(plaintext, key, associatedData: aad);
            return (result.Ciphertext, result.Nonce);
        }

        throw new ArgumentException("Unsupported hybrid PQC AEAD algorithm.", nameof(algorithm));
    }

    private static byte[] DecryptPayload(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad,
        EncryptionAlgorithm algorithm,
        SecurityPolicyOptions policy)
    {
        return algorithm switch
        {
            EncryptionAlgorithm.AesGcm => new AesGcmCore(policy).Decrypt(ciphertext, key, nonce, aad),
            EncryptionAlgorithm.ChaCha20Poly1305 => new ChaCha20Poly1305Core(policy).Decrypt(ciphertext, key, nonce, aad),
            EncryptionAlgorithm.XChaCha20Poly1305 => new XChaCha20Poly1305Core(policy).Decrypt(ciphertext, key, nonce, aad),
            _ => throw new ArgumentException("Unsupported hybrid PQC AEAD algorithm.", nameof(algorithm))
        };
    }

    private static void ValidateAlgorithm(EncryptionAlgorithm value)
    {
        if (value is not (EncryptionAlgorithm.AesGcm or EncryptionAlgorithm.ChaCha20Poly1305 or EncryptionAlgorithm.XChaCha20Poly1305))
        {
            throw new ArgumentException(
                "Hybrid PQC encryption supports AES-GCM, ChaCha20-Poly1305, and XChaCha20-Poly1305 only.",
                nameof(value));
        }
    }

    private static void ValidateSymmetricPolicy(SecurityPolicyOptions policy, EncryptionAlgorithm algorithm)
    {
        var name = algorithm switch
        {
            EncryptionAlgorithm.AesGcm => "AES-GCM",
            EncryptionAlgorithm.ChaCha20Poly1305 => "CHACHA20-POLY1305",
            EncryptionAlgorithm.XChaCha20Poly1305 => "XCHACHA20-POLY1305",
            _ => throw new ArgumentException("Unsupported hybrid PQC AEAD algorithm.", nameof(algorithm))
        };
        policy.ValidateSymmetric(name);
    }

    private static EncryptionAlgorithm ParseAlgorithmName(string? name)
    {
        return name switch
        {
            nameof(EncryptionAlgorithm.AesGcm) => EncryptionAlgorithm.AesGcm,
            nameof(EncryptionAlgorithm.ChaCha20Poly1305) => EncryptionAlgorithm.ChaCha20Poly1305,
            nameof(EncryptionAlgorithm.XChaCha20Poly1305) => EncryptionAlgorithm.XChaCha20Poly1305,
            _ => throw new ArgumentException("Envelope algorithm must name a supported AEAD cipher exactly.", nameof(name))
        };
    }

    private static string ToCombinerName(XWingCombinerMode mode)
    {
        return mode switch
        {
            XWingCombinerMode.Sha3_256 => Sha3CombinerName,
            XWingCombinerMode.HkdfSha256 => HkdfCombinerName,
            _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Expected a resolved X-Wing combiner mode.")
        };
    }

    private static XWingCombinerMode ParseCombinerName(string? name)
    {
        return name switch
        {
            Sha3CombinerName => XWingCombinerMode.Sha3_256,
            HkdfCombinerName => XWingCombinerMode.HkdfSha256,
            _ => throw new ArgumentException($"Unsupported or missing X-Wing combiner '{name}'.", nameof(name))
        };
    }

    private static byte[] DecodeBase64Field(string? value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ArgumentException($"Envelope field '{fieldName}' cannot be null or empty.", fieldName);
        }

        try
        {
            return Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new CryptographicException($"Envelope field '{fieldName}' contains invalid Base64.", ex);
        }
    }
}

/// <summary>
/// Represents a portable hybrid classical + post-quantum encryption envelope
/// (X-Wing encapsulated key + AEAD ciphertext and nonce).
/// </summary>
public sealed class HybridPqcEncryptionEnvelope
{
    /// <summary>
    /// Envelope format version (currently <c>1</c>).
    /// </summary>
    public int Version { get; init; } = 1;

    /// <summary>
    /// Hybrid KEM scheme identifier (currently <c>X-Wing</c>).
    /// </summary>
    public string Scheme { get; init; } = "X-Wing";

    /// <summary>
    /// Key combiner identifier (<c>SHA3-256</c> or <c>HKDF-SHA256</c>).
    /// </summary>
    public string Combiner { get; init; } = string.Empty;

    /// <summary>
    /// Exact name of the AEAD symmetric algorithm (<c>AesGcm</c>, <c>ChaCha20Poly1305</c>, or <c>XChaCha20Poly1305</c>).
    /// </summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>
    /// Base64-encoded X-Wing encapsulated key ciphertext (1120 bytes: ML-KEM-768 ciphertext || X25519 ephemeral public key).
    /// </summary>
    public string EncapsulatedKey { get; init; } = string.Empty;

    /// <summary>
    /// Base64-encoded AEAD nonce.
    /// </summary>
    public string Nonce { get; init; } = string.Empty;

    /// <summary>
    /// Base64-encoded AEAD ciphertext including authentication tag.
    /// </summary>
    public string Ciphertext { get; init; } = string.Empty;

    /// <summary>
    /// Optional Base64-encoded additional authenticated data.
    /// </summary>
    public string? AssociatedData { get; init; }

    /// <summary>
    /// Unauthenticated display hint indicating whether the original payload was UTF-8 text.
    /// Do not use this field for authorization or content validation.
    /// </summary>
    public bool IsText { get; set; }
}
