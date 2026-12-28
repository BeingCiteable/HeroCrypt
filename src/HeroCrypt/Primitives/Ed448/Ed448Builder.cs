using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed448;

/// <summary>
/// Fluent builder for Ed448 digital signature operations according to RFC 8032 §5.2.
/// </summary>
/// <example>
/// <code>
/// // Generate a key pair
/// using var builder = Ed448Builder.Create();
/// var (privateKey, publicKey) = builder.GenerateKeyPair();
///
/// // Sign a message (with optional context up to 255 bytes)
/// using var signer = Ed448Builder.Create()
///     .WithPrivateKey(privateKey)
///     .WithMessage(message)
///     .WithContext(context);
/// var signature = signer.Sign();
///
/// // Verify a signature
/// using var verifier = Ed448Builder.Create()
///     .WithPublicKey(publicKey)
///     .WithMessage(message)
///     .WithContext(context)
///     .WithSignature(signature);
/// bool isValid = verifier.Verify();
/// </code>
/// </example>
public sealed class Ed448Builder : IDisposable
{
    private const int PrivateKeySize = Ed448Core.PRIVATE_KEY_SIZE;
    private const int PublicKeySize = Ed448Core.PUBLIC_KEY_SIZE;
    private const int SignatureSize = Ed448Core.SIGNATURE_SIZE;

    private readonly Ed448Core core;
    private byte[]? privateKey;
    private byte[]? publicKey;
    private byte[]? message;
    private byte[]? context;
    private byte[]? signature;
    private bool disposed;

    private Ed448Builder(SecurityPolicyOptions? policy = null)
    {
        core = new Ed448Core(policy);
    }

    /// <summary>
    /// Creates a new Ed448 builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static Ed448Builder Create() => new();

    /// <summary>
    /// Creates a new Ed448 builder with an explicit security policy.
    /// </summary>
    /// <param name="policy">The security policy for cryptographic validation.</param>
    /// <returns>A new builder instance.</returns>
    public static Ed448Builder Create(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfNull(policy);
        return new Ed448Builder(policy);
    }

    /// <summary>
    /// Sets the private key for signing or key derivation operations.
    /// Accepts a 57-byte raw seed, a 114-byte expanded key (using only the first 57 bytes),
    /// or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c> (OID <c>1.3.101.113</c>).
    /// </summary>
    /// <param name="privateKey">The private key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithPrivateKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        return WithPrivateKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Sets the private key for signing or key derivation operations.
    /// Accepts a 57-byte raw seed, a 114-byte expanded key (using only the first 57 bytes),
    /// or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c> (OID <c>1.3.101.113</c>).
    /// </summary>
    /// <param name="privateKey">The private key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        var extracted = new byte[PrivateKeySize];
        try
        {
            Ed448Core.ExtractSeed(privateKey, extracted);
            ClearPrivateKey();
            this.privateKey = extracted;
            extracted = [];
            return this;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(extracted);
        }
    }

    /// <summary>
    /// Sets the public key for signature verification operations.
    /// Accepts a 57-byte raw public key or a 69-byte canonical RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    /// <param name="publicKey">The public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithPublicKey(byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(publicKey);
        return WithPublicKey(publicKey.AsSpan());
    }

    /// <summary>
    /// Sets the public key for signature verification operations.
    /// Accepts a 57-byte raw public key or a 69-byte canonical RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    /// <param name="publicKey">The public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        var extracted = new byte[PublicKeySize];
        Ed448Core.ExtractPublicKey(publicKey, extracted);
        ClearPublicKey();
        this.publicKey = extracted;
        return this;
    }

    /// <summary>
    /// Sets the message to be signed or verified.
    /// </summary>
    /// <param name="message">The message bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithMessage(byte[]? message)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearMessage();
        this.message = message != null ? [.. message] : null;
        return this;
    }

    /// <summary>
    /// Sets the message to be signed or verified.
    /// </summary>
    /// <param name="message">The message bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithMessage(ReadOnlySpan<byte> message)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearMessage();
        this.message = message.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the optional RFC 8032 §5.2 domain separation context (0–255 bytes).
    /// </summary>
    /// <param name="context">The optional context bytes, or <see langword="null"/> for an empty context.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithContext(byte[]? context)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (context != null)
        {
            Ed448Core.ValidateContext(context);
        }

        ClearContext();
        this.context = context != null ? [.. context] : null;
        return this;
    }

    /// <summary>
    /// Sets the optional RFC 8032 §5.2 domain separation context (0–255 bytes).
    /// </summary>
    /// <param name="context">The context bytes (maximum 255 bytes).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithContext(ReadOnlySpan<byte> context)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        Ed448Core.ValidateContext(context);
        ClearContext();
        this.context = context.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the 114-byte signature to be verified.
    /// </summary>
    /// <param name="signature">The 114-byte Ed448 signature.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithSignature(byte[] signature)
    {
        ArgumentHelper.ThrowIfNull(signature);
        return WithSignature(signature.AsSpan());
    }

    /// <summary>
    /// Sets the 114-byte signature to be verified.
    /// </summary>
    /// <param name="signature">The 114-byte Ed448 signature.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed448Builder WithSignature(ReadOnlySpan<byte> signature)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (signature.Length != SignatureSize)
        {
            throw new ArgumentException($"Signature must be {SignatureSize} bytes, but was {signature.Length} bytes.", nameof(signature));
        }

        ClearSignature();
        this.signature = signature.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a new Ed448 key pair.
    /// </summary>
    /// <returns>A tuple containing the private key seed (57 bytes) and public key (57 bytes).</returns>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return core.GenerateKeyPair();
    }

    /// <summary>
    /// Derives the 57-byte public key from the configured private key.
    /// </summary>
    /// <returns>The 57-byte public key.</returns>
    public byte[] DerivePublicKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return core.DerivePublicKey(privateKey!);
    }

    /// <summary>
    /// Signs the configured message using the private key and optional context.
    /// </summary>
    /// <returns>The 114-byte Ed448 signature.</returns>
    public byte[] Sign()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        ValidateMessage();
        return core.Sign(message!, privateKey!, context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Verifies the configured signature against the message, optional context, and public key.
    /// </summary>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePublicKey();
        ValidateMessage();
        ValidateSignature();
        return core.Verify(message!, signature!, publicKey!, context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Exports the configured private key in canonical 73-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
    /// <returns>The 73-byte RFC 8410 DER PKCS#8 private key.</returns>
    public byte[] ExportPkcs8PrivateKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return Ed448Core.ExportPkcs8PrivateKey(privateKey!);
    }

    /// <summary>
    /// Exports the configured private key in 114-byte expanded format (<c>seed || publicKey</c>).
    /// </summary>
    /// <returns>The 114-byte expanded private key.</returns>
    public byte[] ExportExpandedPrivateKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return Ed448Core.ExportExpandedPrivateKey(privateKey!);
    }

    /// <summary>
    /// Exports the public key (or derives it from the configured private key) in canonical 69-byte RFC 8410 DER SPKI format.
    /// </summary>
    /// <returns>The 69-byte RFC 8410 DER SubjectPublicKeyInfo.</returns>
    public byte[] ExportSubjectPublicKeyInfo()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (publicKey != null)
        {
            return Ed448Core.ExportSubjectPublicKeyInfo(publicKey);
        }

        if (privateKey != null)
        {
            var derived = core.DerivePublicKey(privateKey);
            return Ed448Core.ExportSubjectPublicKeyInfo(derived);
        }

        throw new InvalidOperationException("Public key or private key has not been set.");
    }

    /// <summary>
    /// Exports an Ed448 private key in canonical 73-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
    /// <param name="privateKey">57-byte seed, 114-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 73-byte RFC 8410 DER PKCS#8 private key.</returns>
    public static byte[] ExportPkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
        => Ed448Core.ExportPkcs8PrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed448 private key in 114-byte expanded format (<c>seed || publicKey</c>).
    /// </summary>
    /// <param name="privateKey">57-byte seed, 114-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 114-byte expanded private key.</returns>
    public static byte[] ExportExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
        => Ed448Core.ExportExpandedPrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed448 public key in canonical 69-byte RFC 8410 DER SubjectPublicKeyInfo format.
    /// </summary>
    /// <param name="publicKey">57-byte raw public key or 69-byte RFC 8410 DER SPKI.</param>
    /// <returns>The 69-byte RFC 8410 DER SubjectPublicKeyInfo.</returns>
    public static byte[] ExportSubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
        => Ed448Core.ExportSubjectPublicKeyInfo(publicKey);

    private void ValidatePrivateKey()
    {
        if (privateKey == null)
        {
            throw new InvalidOperationException("Private key has not been set. Use WithPrivateKey() first.");
        }
    }

    private void ValidatePublicKey()
    {
        if (publicKey == null)
        {
            throw new InvalidOperationException("Public key has not been set. Use WithPublicKey() first.");
        }
    }

    private void ValidateMessage()
    {
        if (message == null)
        {
            throw new InvalidOperationException("Message has not been set. Use WithMessage() first.");
        }
    }

    private void ValidateSignature()
    {
        if (signature == null)
        {
            throw new InvalidOperationException("Signature has not been set. Use WithSignature() first.");
        }
    }

    private void ClearPrivateKey()
    {
        if (privateKey != null)
        {
            SecureMemoryOperations.SecureClear(privateKey);
            privateKey = null;
        }
    }

    private void ClearPublicKey()
    {
        if (publicKey != null)
        {
            SecureMemoryOperations.SecureClear(publicKey);
            publicKey = null;
        }
    }

    private void ClearMessage()
    {
        if (message != null)
        {
            SecureMemoryOperations.SecureClear(message);
            message = null;
        }
    }

    private void ClearContext()
    {
        if (context != null)
        {
            SecureMemoryOperations.SecureClear(context);
            context = null;
        }
    }

    private void ClearSignature()
    {
        if (signature != null)
        {
            SecureMemoryOperations.SecureClear(signature);
            signature = null;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            ClearPrivateKey();
            ClearPublicKey();
            ClearMessage();
            ClearContext();
            ClearSignature();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
