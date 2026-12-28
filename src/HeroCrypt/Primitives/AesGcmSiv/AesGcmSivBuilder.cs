using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesGcmSiv;

/// <summary>
/// Fluent builder for AES-GCM-SIV AEAD encryption operations (RFC 8452).
/// Provides nonce-misuse-resistant authenticated encryption with 128-bit or 256-bit keys.
/// </summary>
/// <example>
/// <code>
/// using var builder = AesGcmSivBuilder.Create()
///     .WithKey(key)
///     .WithRandomNonce()
///     .WithAssociatedData(aad);
/// var ciphertext = builder.Encrypt(plaintext);
/// var nonce = builder.GetNonce();
///
/// using var decryptor = AesGcmSivBuilder.Create()
///     .WithKey(key)
///     .WithNonce(nonce)
///     .WithAssociatedData(aad);
/// var plaintext = decryptor.Decrypt(ciphertext);
/// </code>
/// </example>
public sealed class AesGcmSivBuilder : IDisposable
{
    private readonly AesGcmSivCore core;
    private byte[]? key;
    private byte[]? nonce;
    private byte[]? associatedData;
    private bool disposed;

    private AesGcmSivBuilder(SecurityPolicyOptions? policy = null)
    {
        core = new AesGcmSivCore(policy);
    }

    /// <summary>
    /// Creates a new AES-GCM-SIV builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static AesGcmSivBuilder Create() => new();

    /// <summary>
    /// Sets the encryption key (16 bytes for AES-128-GCM-SIV or 32 bytes for AES-256-GCM-SIV).
    /// </summary>
    /// <param name="key">The 16-byte or 32-byte encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="key"/> is null.</exception>
    public AesGcmSivBuilder WithKey(byte[] key)
    {
        ArgumentHelper.ThrowIfNull(key);
        ClearKey();
        this.key = [.. key];
        return this;
    }

    /// <summary>
    /// Sets the encryption key (16 bytes for AES-128-GCM-SIV or 32 bytes for AES-256-GCM-SIV).
    /// </summary>
    /// <param name="key">The 16-byte or 32-byte encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesGcmSivBuilder WithKey(ReadOnlySpan<byte> key)
    {
        ClearKey();
        this.key = key.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the 12-byte nonce.
    /// </summary>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="nonce"/> is null.</exception>
    public AesGcmSivBuilder WithNonce(byte[] nonce)
    {
        ArgumentHelper.ThrowIfNull(nonce);
        ClearNonce();
        this.nonce = [.. nonce];
        return this;
    }

    /// <summary>
    /// Sets the 12-byte nonce.
    /// </summary>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesGcmSivBuilder WithNonce(ReadOnlySpan<byte> nonce)
    {
        ClearNonce();
        this.nonce = nonce.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a cryptographically secure 12-byte random nonce and sets it.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public AesGcmSivBuilder WithRandomNonce()
    {
        ClearNonce();
        nonce = new byte[AesGcmSivCore.NonceSize];
        SecureRandomNumberGenerator.Fill(nonce);
        return this;
    }

    /// <summary>
    /// Sets the associated data for authentication.
    /// </summary>
    /// <param name="associatedData">The associated data to authenticate (not encrypted).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesGcmSivBuilder WithAssociatedData(byte[]? associatedData)
    {
        ClearAssociatedData();
        this.associatedData = associatedData != null ? [.. associatedData] : null;
        return this;
    }

    /// <summary>
    /// Sets the associated data for authentication.
    /// </summary>
    /// <param name="associatedData">The associated data to authenticate (not encrypted).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesGcmSivBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
    {
        ClearAssociatedData();
        this.associatedData = associatedData.IsEmpty ? null : associatedData.ToArray();
        return this;
    }

    /// <summary>
    /// Encrypts the plaintext and returns the ciphertext followed by the 16-byte authentication tag.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The ciphertext followed by the 16-byte tag.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    /// <exception cref="ArgumentNullException">If <paramref name="plaintext"/> is null.</exception>
    public byte[] Encrypt(byte[] plaintext)
    {
        ArgumentHelper.ThrowIfNull(plaintext);
        return Encrypt(plaintext.AsSpan());
    }

    /// <summary>
    /// Encrypts the plaintext and returns the ciphertext followed by the 16-byte authentication tag.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The ciphertext followed by the 16-byte tag.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidateState();

        var result = core.Encrypt(plaintext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty);
        return result.Ciphertext;
    }

    /// <summary>
    /// Decrypts the ciphertext and verifies the 16-byte authentication tag.
    /// </summary>
    /// <param name="ciphertext">The ciphertext followed by the 16-byte authentication tag.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    /// <exception cref="ArgumentNullException">If <paramref name="ciphertext"/> is null.</exception>
    /// <exception cref="CryptographicException">If authentication fails.</exception>
    public byte[] Decrypt(byte[] ciphertext)
    {
        ArgumentHelper.ThrowIfNull(ciphertext);
        return Decrypt(ciphertext.AsSpan());
    }

    /// <summary>
    /// Decrypts the ciphertext and verifies the 16-byte authentication tag.
    /// </summary>
    /// <param name="ciphertext">The ciphertext followed by the 16-byte authentication tag.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    /// <exception cref="CryptographicException">If authentication fails.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidateState();

        return core.Decrypt(ciphertext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Gets a copy of the configured or generated nonce.
    /// </summary>
    /// <returns>A copy of the 12-byte nonce.</returns>
    /// <exception cref="InvalidOperationException">If nonce is not set.</exception>
    public byte[] GetNonce()
    {
        if (nonce == null)
        {
            throw new InvalidOperationException("Nonce has not been set. Use WithNonce() or WithRandomNonce() first.");
        }

        return [.. nonce];
    }

    private void ValidateState()
    {
        if (key == null)
        {
            throw new InvalidOperationException("Key has not been set. Use WithKey() first.");
        }

        if (nonce == null)
        {
            throw new InvalidOperationException("Nonce has not been set. Use WithNonce() or WithRandomNonce() first.");
        }

        if (nonce.Length == 0)
        {
            throw new InvalidOperationException("AES-GCM-SIV nonce cannot be empty. Configure a 12-byte nonce.");
        }
    }

    private void ClearKey()
    {
        if (key != null)
        {
            SecureMemoryOperations.SecureClear(key);
            key = null;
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

    private void ClearAssociatedData()
    {
        if (associatedData != null)
        {
            SecureMemoryOperations.SecureClear(associatedData);
            associatedData = null;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            ClearKey();
            ClearNonce();
            ClearAssociatedData();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
