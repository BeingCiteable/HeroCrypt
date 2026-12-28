using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ecies;

/// <summary>
/// Fluent builder for Elliptic Curve Integrated Encryption Scheme (ECIES) hybrid encryption
/// over NIST P-256 (HKDF-SHA256 + AES-256-GCM) and NIST P-384 (HKDF-SHA384 + AES-256-GCM).
/// </summary>
/// <example>
/// <code>
/// using var ecies = EciesBuilder.Create().WithP256();
/// using var recipientKeys = ecies.GenerateKeyPair();
///
/// var encrypted = ecies
///     .WithRecipientPublicKey(recipientKeys.PublicKey)
///     .WithAssociatedData("header")
///     .Encrypt("Hello, ECIES!"u8);
///
/// var plaintext = ecies
///     .WithRecipientPrivateKey(recipientKeys.PrivateKey)
///     .Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, encrypted.Nonce);
/// </code>
/// </example>
public sealed class EciesBuilder : IDisposable
{
    private readonly SecurityPolicyOptions? initialPolicy;
    private SecurityPolicyOptions? securityPolicy;
    private EciesCurve curve = EciesCurve.P256;
    private byte[]? recipientPublicKey;
    private byte[]? recipientPrivateKey;
    private byte[]? associatedData;
    private byte[]? sharedInfo;
    private byte[]? nonce;
    private bool disposed;

    private EciesBuilder(SecurityPolicyOptions? policy = null)
    {
        initialPolicy = policy;
        securityPolicy = policy;
    }

    /// <summary>
    /// Creates a new <see cref="EciesBuilder"/> instance defaulting to <see cref="EciesCurve.P256"/>.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, resolves <see cref="SecurityPolicy.CurrentPolicy"/> at operation time.</param>
    /// <returns>A new <see cref="EciesBuilder"/> instance.</returns>
    public static EciesBuilder Create(SecurityPolicyOptions? policy = null) => new(policy);

    /// <summary>
    /// Selects the NIST elliptic curve for ECIES operations.
    /// </summary>
    /// <param name="curve">The NIST curve (<see cref="EciesCurve.P256"/> or <see cref="EciesCurve.P384"/>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithCurve(EciesCurve curve)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        this.curve = curve;
        return this;
    }

    /// <summary>
    /// Configures ECIES to use NIST P-256 with HKDF-SHA256 and AES-256-GCM.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithP256() => WithCurve(EciesCurve.P256);

    /// <summary>
    /// Configures ECIES to use NIST P-384 with HKDF-SHA384 and AES-256-GCM.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithP384() => WithCurve(EciesCurve.P384);

    /// <summary>
    /// Sets custom security policy options for operations performed by this builder.
    /// </summary>
    /// <param name="policy">The security policy options.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(policy);
        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Sets the recipient's uncompressed SEC1 public key (<c>0x04 || X || Y</c>) for encryption.
    /// </summary>
    /// <param name="publicKey">The uncompressed SEC1 public key (65 bytes for P-256, 97 bytes for P-384).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithRecipientPublicKey(byte[] publicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(publicKey);
        return WithRecipientPublicKey(publicKey.AsSpan());
    }

    /// <summary>
    /// Sets the recipient's uncompressed SEC1 public key (<c>0x04 || X || Y</c>) for encryption.
    /// </summary>
    /// <param name="publicKey">The uncompressed SEC1 public key (65 bytes for P-256, 97 bytes for P-384).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithRecipientPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearRecipientPublicKey();
        recipientPublicKey = publicKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the recipient's raw big-endian private scalar for decryption.
    /// </summary>
    /// <param name="privateKey">The raw private scalar (32 bytes for P-256, 48 bytes for P-384).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithRecipientPrivateKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(privateKey);
        return WithRecipientPrivateKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Sets the recipient's raw big-endian private scalar for decryption.
    /// </summary>
    /// <param name="privateKey">The raw private scalar (32 bytes for P-256, 48 bytes for P-384).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithRecipientPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearRecipientPrivateKey();
        recipientPrivateKey = privateKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets optional additional authenticated data (AAD) for AES-256-GCM authentication.
    /// </summary>
    /// <param name="associatedData">The associated data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithAssociatedData(byte[]? associatedData)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearAssociatedData();
        this.associatedData = associatedData != null ? [.. associatedData] : null;
        return this;
    }

    /// <summary>
    /// Sets optional additional authenticated data (AAD) for AES-256-GCM authentication.
    /// </summary>
    /// <param name="associatedData">The associated data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearAssociatedData();
        this.associatedData = associatedData.IsEmpty ? null : associatedData.ToArray();
        return this;
    }

    /// <summary>
    /// Sets optional UTF-8 encoded additional authenticated data (AAD).
    /// </summary>
    /// <param name="associatedData">The associated data string.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithAssociatedData(string associatedData)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(associatedData);
        return WithAssociatedData(Encoding.UTF8.GetBytes(associatedData));
    }

    /// <summary>
    /// Sets optional application context info bound into the HKDF key derivation.
    /// </summary>
    /// <param name="sharedInfo">The shared info bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithSharedInfo(byte[]? sharedInfo)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearSharedInfo();
        this.sharedInfo = sharedInfo != null ? [.. sharedInfo] : null;
        return this;
    }

    /// <summary>
    /// Sets optional application context info bound into the HKDF key derivation.
    /// </summary>
    /// <param name="sharedInfo">The shared info bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithSharedInfo(ReadOnlySpan<byte> sharedInfo)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearSharedInfo();
        this.sharedInfo = sharedInfo.IsEmpty ? null : sharedInfo.ToArray();
        return this;
    }

    /// <summary>
    /// Sets optional UTF-8 encoded application context info bound into the HKDF key derivation.
    /// </summary>
    /// <param name="sharedInfo">The shared info string.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithSharedInfo(string sharedInfo)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(sharedInfo);
        return WithSharedInfo(Encoding.UTF8.GetBytes(sharedInfo));
    }

    /// <summary>
    /// Sets an explicit 12-byte AES-256-GCM nonce for encryption. If omitted, a random CSPRNG nonce is generated.
    /// </summary>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithNonce(byte[] nonce)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(nonce);
        return WithNonce(nonce.AsSpan());
    }

    /// <summary>
    /// Sets an explicit 12-byte AES-256-GCM nonce for encryption. If omitted, a random CSPRNG nonce is generated.
    /// </summary>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public EciesBuilder WithNonce(ReadOnlySpan<byte> nonce)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearNonce();
        this.nonce = nonce.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a new random key pair for the configured NIST curve.
    /// </summary>
    /// <returns>A disposable <see cref="EciesKeyPair"/>.</returns>
    public EciesKeyPair GenerateKeyPair()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return CreateCore().GenerateKeyPair(curve);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> to the configured recipient public key.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <returns>The <see cref="EciesEncryptionResult"/> containing ciphertext, nonce, and ephemeral public key.</returns>
    public EciesEncryptionResult Encrypt(byte[] plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(plaintext);
        return Encrypt(plaintext.AsSpan());
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> to the configured recipient public key.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <returns>The <see cref="EciesEncryptionResult"/> containing ciphertext, nonce, and ephemeral public key.</returns>
    public EciesEncryptionResult Encrypt(ReadOnlySpan<byte> plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPublicKey == null)
        {
            throw new InvalidOperationException("Recipient public key must be set using WithRecipientPublicKey().");
        }

        return CreateCore().Encrypt(
            plaintext,
            recipientPublicKey,
            curve,
            associatedData ?? ReadOnlySpan<byte>.Empty,
            sharedInfo ?? ReadOnlySpan<byte>.Empty,
            nonce ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Decrypts and authenticates an ECIES ciphertext using the configured recipient private key.
    /// </summary>
    /// <param name="ciphertext">The ciphertext including the 16-byte AES-256-GCM tag.</param>
    /// <param name="ephemeralPublicKey">The sender's ephemeral uncompressed SEC1 public key.</param>
    /// <param name="nonce">The 12-byte AES-256-GCM nonce.</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] Decrypt(byte[] ciphertext, byte[] ephemeralPublicKey, byte[] nonce)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(ciphertext);
        ArgumentHelper.ThrowIfNull(ephemeralPublicKey);
        ArgumentHelper.ThrowIfNull(nonce);
        return Decrypt(ciphertext.AsSpan(), ephemeralPublicKey.AsSpan(), nonce.AsSpan());
    }

    /// <summary>
    /// Decrypts and authenticates an ECIES ciphertext using the configured recipient private key.
    /// </summary>
    /// <param name="ciphertext">The ciphertext including the 16-byte AES-256-GCM tag.</param>
    /// <param name="ephemeralPublicKey">The sender's ephemeral uncompressed SEC1 public key.</param>
    /// <param name="nonce">The 12-byte AES-256-GCM nonce.</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> nonce)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPrivateKey == null)
        {
            throw new InvalidOperationException("Recipient private key must be set using WithRecipientPrivateKey().");
        }

        return CreateCore().Decrypt(
            ciphertext,
            ephemeralPublicKey,
            nonce,
            recipientPrivateKey,
            curve,
            associatedData ?? ReadOnlySpan<byte>.Empty,
            sharedInfo ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Securely clears all copied keys, nonces, shared info, and associated data from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            ClearRecipientPublicKey();
            ClearRecipientPrivateKey();
            ClearAssociatedData();
            ClearSharedInfo();
            ClearNonce();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }

    private EciesCore CreateCore() => new(securityPolicy ?? initialPolicy);

    private void ClearRecipientPublicKey()
    {
        if (recipientPublicKey != null)
        {
            SecureMemoryOperations.SecureClear(recipientPublicKey);
            recipientPublicKey = null;
        }
    }

    private void ClearRecipientPrivateKey()
    {
        if (recipientPrivateKey != null)
        {
            SecureMemoryOperations.SecureClear(recipientPrivateKey);
            recipientPrivateKey = null;
        }
    }

    private void ClearAssociatedData()
    {
        if (associatedData != null)
        {
            SecureMemoryOperations.SecureClear(associatedData);
            associatedData = null;
        }
    }

    private void ClearSharedInfo()
    {
        if (sharedInfo != null)
        {
            SecureMemoryOperations.SecureClear(sharedInfo);
            sharedInfo = null;
        }
    }

    private void ClearNonce()
    {
        if (nonce != null)
        {
            SecureMemoryOperations.SecureClear(nonce);
            nonce = null;
        }
    }
}
