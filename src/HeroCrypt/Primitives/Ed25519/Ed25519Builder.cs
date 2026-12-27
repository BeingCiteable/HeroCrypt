using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed25519;

/// <summary>
/// Fluent builder for Ed25519 digital signature operations.
/// Provides high-security elliptic curve signatures according to RFC 8032.
/// </summary>
/// <example>
/// <code>
/// // Generate a key pair
/// using var builder = Ed25519Builder.Create();
/// var (privateKey, publicKey) = builder.GenerateKeyPair();
///
/// // Sign a message
/// using var signer = Ed25519Builder.Create()
///     .WithPrivateKey(privateKey)
///     .WithMessage(message);
/// var signature = signer.Sign();
///
/// // Verify a signature
/// using var verifier = Ed25519Builder.Create()
///     .WithPublicKey(publicKey)
///     .WithMessage(message)
///     .WithSignature(signature);
/// bool isValid = verifier.Verify();
///
/// // Derive public key from private key
/// using var deriver = Ed25519Builder.Create()
///     .WithPrivateKey(privateKey);
/// var derivedPublicKey = deriver.DerivePublicKey();
/// </code>
/// </example>
public sealed class Ed25519Builder : IDisposable
{
    private const int PrivateKeySize = Ed25519Core.PRIVATE_KEY_SIZE;
    private const int PublicKeySize = Ed25519Core.PUBLIC_KEY_SIZE;
    private const int SignatureSize = Ed25519Core.SIGNATURE_SIZE;

    private readonly Ed25519Core core;
    private byte[]? privateKey;
    private byte[]? publicKey;
    private byte[]? message;
    private byte[]? signature;
    private bool disposed;

    private Ed25519Builder(SecurityPolicyOptions? policy = null)
    {
        core = new Ed25519Core(policy);
    }

    /// <summary>
    /// Creates a new Ed25519 builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static Ed25519Builder Create() => new();

    /// <summary>
    /// Creates a new Ed25519 builder with an explicit security policy.
    /// </summary>
    /// <param name="policy">The security policy for cryptographic validation.</param>
    /// <returns>A new builder instance.</returns>
    public static Ed25519Builder Create(SecurityPolicyOptions policy) => new(policy);

    /// <summary>
    /// Sets the private key for signing or key derivation operations.
    /// Accepts a 32-byte raw seed, a 64-byte expanded key (using only the first 32 bytes),
    /// or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </summary>
    /// <param name="privateKey">The private key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If privateKey is null.</exception>
    /// <exception cref="ArgumentException">If privateKey length is unsupported.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">If DER PKCS#8 encoding is invalid.</exception>
    public Ed25519Builder WithPrivateKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        return WithPrivateKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Sets the private key for signing or key derivation operations.
    /// Accepts a 32-byte raw seed, a 64-byte expanded key (using only the first 32 bytes),
    /// or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </summary>
    /// <param name="privateKey">The private key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">If privateKey length is unsupported.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">If DER PKCS#8 encoding is invalid.</exception>
    public Ed25519Builder WithPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        var extracted = new byte[PrivateKeySize];
        try
        {
            Ed25519Core.ExtractSeed(privateKey, extracted);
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
    /// Accepts a 32-byte raw public key or a 44-byte canonical RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    /// <param name="publicKey">The public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If publicKey is null.</exception>
    /// <exception cref="ArgumentException">If publicKey length is unsupported.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">If DER SPKI encoding is invalid.</exception>
    public Ed25519Builder WithPublicKey(byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(publicKey);
        return WithPublicKey(publicKey.AsSpan());
    }

    /// <summary>
    /// Sets the public key for signature verification operations.
    /// Accepts a 32-byte raw public key or a 44-byte canonical RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    /// <param name="publicKey">The public key bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">If publicKey length is unsupported.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">If DER SPKI encoding is invalid.</exception>
    public Ed25519Builder WithPublicKey(ReadOnlySpan<byte> publicKey)
    {
        var extracted = new byte[PublicKeySize];
        Ed25519Core.ExtractPublicKey(publicKey, extracted);
        ClearPublicKey();
        this.publicKey = extracted;
        return this;
    }

    /// <summary>
    /// Sets the message to be signed or verified.
    /// </summary>
    /// <param name="message">The message bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed25519Builder WithMessage(byte[]? message)
    {
        ClearMessage();
        this.message = message != null ? [.. message] : null;
        return this;
    }

    /// <summary>
    /// Sets the message to be signed or verified.
    /// </summary>
    /// <param name="message">The message bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Ed25519Builder WithMessage(ReadOnlySpan<byte> message)
    {
        ClearMessage();
        this.message = message.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the signature to be verified.
    /// </summary>
    /// <param name="signature">The 64-byte signature.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If signature is null.</exception>
    /// <exception cref="ArgumentException">If signature is not 64 bytes.</exception>
    public Ed25519Builder WithSignature(byte[] signature)
    {
        ArgumentHelper.ThrowIfNull(signature);
        if (signature.Length != SignatureSize)
        {
            throw new ArgumentException($"Signature must be {SignatureSize} bytes, but was {signature.Length} bytes.", nameof(signature));
        }

        ClearSignature();
        this.signature = [.. signature];
        return this;
    }

    /// <summary>
    /// Sets the signature to be verified.
    /// </summary>
    /// <param name="signature">The 64-byte signature.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">If signature is not 64 bytes.</exception>
    public Ed25519Builder WithSignature(ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureSize)
        {
            throw new ArgumentException($"Signature must be {SignatureSize} bytes, but was {signature.Length} bytes.", nameof(signature));
        }

        ClearSignature();
        this.signature = signature.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a new Ed25519 key pair.
    /// </summary>
    /// <returns>A tuple containing the private key seed (32 bytes) and public key (32 bytes).</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        return core.GenerateKeyPair();
    }

    /// <summary>
    /// Derives the public key from the private key.
    /// </summary>
    /// <returns>The 32-byte public key.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If private key is not set.</exception>
    public byte[] DerivePublicKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return core.DerivePublicKey(privateKey!);
    }

    /// <summary>
    /// Signs the message using the private key.
    /// </summary>
    /// <returns>The 64-byte signature.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If private key or message is not set.</exception>
    public byte[] Sign()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        ValidateMessage();
        return core.Sign(message!, privateKey!);
    }

    /// <summary>
    /// Verifies the signature against the message using the public key.
    /// </summary>
    /// <returns>True if the signature is valid, false otherwise.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If public key, message, or signature is not set.</exception>
    public bool Verify()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePublicKey();
        ValidateMessage();
        ValidateSignature();
        return core.Verify(message!, signature!, publicKey!);
    }

    /// <summary>
    /// Exports the configured private key in canonical 48-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
    /// <returns>The 48-byte RFC 8410 DER PKCS#8 private key.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If private key is not set.</exception>
    public byte[] ExportPkcs8PrivateKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return Ed25519Core.ExportPkcs8PrivateKey(privateKey!);
    }

    /// <summary>
    /// Exports the configured private key in 64-byte expanded format (<c>seed || publicKey</c>).
    /// </summary>
    /// <returns>The 64-byte expanded private key.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If private key is not set.</exception>
    public byte[] ExportExpandedPrivateKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePrivateKey();
        return Ed25519Core.ExportExpandedPrivateKey(privateKey!);
    }

    /// <summary>
    /// Exports the public key (or derives it from the configured private key) in canonical 44-byte RFC 8410 DER SPKI format.
    /// </summary>
    /// <returns>The 44-byte RFC 8410 DER SubjectPublicKeyInfo.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If neither public key nor private key is set.</exception>
    public byte[] ExportSubjectPublicKeyInfo()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (publicKey != null)
        {
            return Ed25519Core.ExportSubjectPublicKeyInfo(publicKey);
        }

        if (privateKey != null)
        {
            var derived = core.DerivePublicKey(privateKey);
            return Ed25519Core.ExportSubjectPublicKeyInfo(derived);
        }

        throw new InvalidOperationException("Public key or private key has not been set.");
    }

    /// <summary>
    /// Exports an Ed25519 private key in canonical 48-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
    /// <param name="privateKey">32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 48-byte RFC 8410 DER PKCS#8 private key.</returns>
    public static byte[] ExportPkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
        => Ed25519Core.ExportPkcs8PrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed25519 private key in 64-byte expanded format (<c>seed || publicKey</c>).
    /// </summary>
    /// <param name="privateKey">32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 64-byte expanded private key.</returns>
    public static byte[] ExportExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
        => Ed25519Core.ExportExpandedPrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed25519 public key in canonical 44-byte RFC 8410 DER SubjectPublicKeyInfo format.
    /// </summary>
    /// <param name="publicKey">32-byte raw public key or 44-byte RFC 8410 DER SPKI.</param>
    /// <returns>The 44-byte RFC 8410 DER SubjectPublicKeyInfo.</returns>
    public static byte[] ExportSubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
        => Ed25519Core.ExportSubjectPublicKeyInfo(publicKey);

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
            ClearSignature();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
