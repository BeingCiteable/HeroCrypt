using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hpke;

/// <summary>
/// Fluent builder for RFC 9180 Hybrid Public Key Encryption (HPKE) Base mode operations,
/// supporting single-shot <c>Seal</c>/<c>Open</c> and stateful sender/recipient contexts.
/// </summary>
/// <example>
/// <code>
/// using var hpke = HpkeBuilder.Create().WithX25519ChaCha20Poly1305();
/// using var recipientKeys = hpke.GenerateKeyPair();
///
/// var sealedResult = hpke
///     .WithRecipientPublicKey(recipientKeys.PublicKey)
///     .WithInfo("app-context")
///     .WithAssociatedData("aad")
///     .Seal("Hello, HPKE!"u8);
///
/// var plaintext = hpke
///     .WithRecipientPrivateKey(recipientKeys.PrivateKey)
///     .Open(sealedResult.EncapsulatedKey, sealedResult.Ciphertext);
/// </code>
/// </example>
public sealed class HpkeBuilder : IDisposable
{
    private readonly SecurityPolicyOptions? initialPolicy;
    private SecurityPolicyOptions? securityPolicy;
    private HpkeCipherSuite suite = HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305;
    private byte[]? recipientPublicKey;
    private byte[]? recipientPrivateKey;
    private byte[]? info;
    private byte[]? associatedData;
    private bool disposed;

    private HpkeBuilder(SecurityPolicyOptions? policy = null)
    {
        initialPolicy = policy;
        securityPolicy = policy;
    }

    /// <summary>
    /// Creates a new <see cref="HpkeBuilder"/> instance defaulting to
    /// <see cref="HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305"/>.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, resolves <see cref="SecurityPolicy.CurrentPolicy"/> at operation time.</param>
    /// <returns>A new <see cref="HpkeBuilder"/> instance.</returns>
    public static HpkeBuilder Create(SecurityPolicyOptions? policy = null) => new(policy);

    /// <summary>
    /// Sets the HPKE ciphersuite.
    /// </summary>
    /// <param name="suite">The RFC 9180 HPKE ciphersuite.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithSuite(HpkeCipherSuite suite)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        this.suite = suite;
        return this;
    }

    /// <summary>
    /// Configures the ciphersuite to <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305</c>.
    /// Supported on all target frameworks including .NET Standard 2.0/2.1.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithX25519ChaCha20Poly1305() => WithSuite(HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305);

    /// <summary>
    /// Configures the ciphersuite to <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM</c>.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithX25519Aes128Gcm() => WithSuite(HpkeCipherSuite.X25519HkdfSha256Aes128Gcm);

    /// <summary>
    /// Configures the ciphersuite to <c>DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM</c>.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithX25519Aes256Gcm() => WithSuite(HpkeCipherSuite.X25519HkdfSha256Aes256Gcm);

    /// <summary>
    /// Configures the ciphersuite to <c>DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM</c>.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithP256Aes128Gcm() => WithSuite(HpkeCipherSuite.P256HkdfSha256Aes128Gcm);

    /// <summary>
    /// Sets custom security policy options for operations performed by this builder.
    /// </summary>
    /// <param name="policy">The security policy options.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(policy);
        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Sets the recipient's serialized public key (<c>pkR</c>) for sender setup or sealing.
    /// </summary>
    /// <param name="publicKey">The serialized public key (32 bytes for X25519, 65-byte uncompressed SEC1 for P-256).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithRecipientPublicKey(byte[] publicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(publicKey);
        return WithRecipientPublicKey(publicKey.AsSpan());
    }

    /// <summary>
    /// Sets the recipient's serialized public key (<c>pkR</c>) for sender setup or sealing.
    /// </summary>
    /// <param name="publicKey">The serialized public key (32 bytes for X25519, 65-byte uncompressed SEC1 for P-256).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithRecipientPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearRecipientPublicKey();
        recipientPublicKey = publicKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the recipient's serialized private key (<c>skR</c>) for recipient setup or opening.
    /// </summary>
    /// <param name="privateKey">The serialized 32-byte private key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithRecipientPrivateKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(privateKey);
        return WithRecipientPrivateKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Sets the recipient's serialized private key (<c>skR</c>) for recipient setup or opening.
    /// </summary>
    /// <param name="privateKey">The serialized 32-byte private key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithRecipientPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearRecipientPrivateKey();
        recipientPrivateKey = privateKey.ToArray();
        return this;
    }

    /// <summary>
    /// Sets optional application-supplied context information (<c>info</c>) bound into the HPKE key schedule.
    /// </summary>
    /// <param name="info">The context info bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithInfo(byte[]? info)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearInfo();
        this.info = info != null ? [.. info] : null;
        return this;
    }

    /// <summary>
    /// Sets optional application-supplied context information (<c>info</c>) bound into the HPKE key schedule.
    /// </summary>
    /// <param name="info">The context info bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithInfo(ReadOnlySpan<byte> info)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearInfo();
        this.info = info.IsEmpty ? null : info.ToArray();
        return this;
    }

    /// <summary>
    /// Sets optional UTF-8 encoded application-supplied context information (<c>info</c>).
    /// </summary>
    /// <param name="info">The context info string.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithInfo(string info)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(info);
        return WithInfo(Encoding.UTF8.GetBytes(info));
    }

    /// <summary>
    /// Sets optional additional authenticated data (AAD) for single-shot <see cref="Seal(ReadOnlySpan{byte})"/> and <see cref="Open(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
    /// </summary>
    /// <param name="associatedData">The associated data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithAssociatedData(byte[]? associatedData)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearAssociatedData();
        this.associatedData = associatedData != null ? [.. associatedData] : null;
        return this;
    }

    /// <summary>
    /// Sets optional additional authenticated data (AAD) for single-shot <see cref="Seal(ReadOnlySpan{byte})"/> and <see cref="Open(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
    /// </summary>
    /// <param name="associatedData">The associated data bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public HpkeBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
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
    public HpkeBuilder WithAssociatedData(string associatedData)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(associatedData);
        return WithAssociatedData(Encoding.UTF8.GetBytes(associatedData));
    }

    /// <summary>
    /// Generates a new random key pair for the configured ciphersuite's KEM.
    /// </summary>
    /// <returns>A disposable <see cref="HpkeKeyPair"/>.</returns>
    public HpkeKeyPair GenerateKeyPair()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return CreateCore().GenerateKeyPair(suite.Kem);
    }

    /// <summary>
    /// Deterministically derives a key pair for the configured ciphersuite's KEM per RFC 9180 Section 7.1.3.
    /// </summary>
    /// <param name="ikm">Input keying material.</param>
    /// <returns>A disposable <see cref="HpkeKeyPair"/>.</returns>
    public HpkeKeyPair DeriveKeyPair(ReadOnlySpan<byte> ikm)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return CreateCore().DeriveKeyPair(suite.Kem, ikm);
    }

    /// <summary>
    /// Establishes a stateful RFC 9180 Base mode sender context using the configured recipient public key and info.
    /// </summary>
    /// <returns>A disposable <see cref="HpkeSenderContext"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no recipient public key has been configured.</exception>
    public HpkeSenderContext SetupSender()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPublicKey == null)
        {
            throw new InvalidOperationException("Recipient public key must be set using WithRecipientPublicKey().");
        }

        return CreateCore().SetupBaseSender(suite, recipientPublicKey, info ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Establishes a stateful RFC 9180 Base mode recipient context using the configured recipient private key and info.
    /// </summary>
    /// <param name="encapsulatedKey">The serialized encapsulated key (<c>enc</c>) received from the sender.</param>
    /// <returns>A disposable <see cref="HpkeRecipientContext"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no recipient private key has been configured.</exception>
    public HpkeRecipientContext SetupRecipient(ReadOnlySpan<byte> encapsulatedKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPrivateKey == null)
        {
            throw new InvalidOperationException("Recipient private key must be set using WithRecipientPrivateKey().");
        }

        return CreateCore().SetupBaseRecipient(suite, encapsulatedKey, recipientPrivateKey, info ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode encryption (<c>SealBase</c>).
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <returns>The <see cref="HpkeSealResult"/> containing the encapsulated key and ciphertext.</returns>
    public HpkeSealResult Seal(byte[] plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(plaintext);
        return Seal(plaintext.AsSpan());
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode encryption (<c>SealBase</c>).
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <returns>The <see cref="HpkeSealResult"/> containing the encapsulated key and ciphertext.</returns>
    public HpkeSealResult Seal(ReadOnlySpan<byte> plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPublicKey == null)
        {
            throw new InvalidOperationException("Recipient public key must be set using WithRecipientPublicKey().");
        }

        return CreateCore().SealBase(
            suite,
            recipientPublicKey,
            plaintext,
            info ?? ReadOnlySpan<byte>.Empty,
            associatedData ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode decryption (<c>OpenBase</c>).
    /// </summary>
    /// <param name="encapsulatedKey">The serialized encapsulated key (<c>enc</c>).</param>
    /// <param name="ciphertext">The authenticated ciphertext including the AEAD tag (<c>ct</c>).</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] Open(byte[] encapsulatedKey, byte[] ciphertext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(encapsulatedKey);
        ArgumentHelper.ThrowIfNull(ciphertext);
        return Open(encapsulatedKey.AsSpan(), ciphertext.AsSpan());
    }

    /// <summary>
    /// Performs single-shot RFC 9180 Base mode decryption (<c>OpenBase</c>).
    /// </summary>
    /// <param name="encapsulatedKey">The serialized encapsulated key (<c>enc</c>).</param>
    /// <param name="ciphertext">The authenticated ciphertext including the AEAD tag (<c>ct</c>).</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] Open(ReadOnlySpan<byte> encapsulatedKey, ReadOnlySpan<byte> ciphertext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (recipientPrivateKey == null)
        {
            throw new InvalidOperationException("Recipient private key must be set using WithRecipientPrivateKey().");
        }

        return CreateCore().OpenBase(
            suite,
            encapsulatedKey,
            recipientPrivateKey,
            ciphertext,
            info ?? ReadOnlySpan<byte>.Empty,
            associatedData ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Securely clears all copied keys, info, and associated data from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            ClearRecipientPublicKey();
            ClearRecipientPrivateKey();
            ClearInfo();
            ClearAssociatedData();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }

    private HpkeCore CreateCore() => new(securityPolicy ?? initialPolicy);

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

    private void ClearInfo()
    {
        if (info != null)
        {
            SecureMemoryOperations.SecureClear(info);
            info = null;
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
}
