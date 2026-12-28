using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesEax;

/// <summary>
/// Fluent builder for AES-EAX AEAD encryption operations (Bellare-Rogaway-Wagner).
/// Supports 128/192/256-bit keys, variable-length nonces, and configurable tag sizes (1-16 bytes).
/// </summary>
/// <example>
/// <code>
/// using var builder = AesEaxBuilder.Create()
///     .WithKey(key)
///     .WithRandomNonce()
///     .WithAssociatedData(aad);
/// var ciphertext = builder.Encrypt(plaintext);
/// var nonce = builder.GetNonce();
///
/// using var decryptor = AesEaxBuilder.Create()
///     .WithKey(key)
///     .WithNonce(nonce)
///     .WithAssociatedData(aad);
/// var plaintext = decryptor.Decrypt(ciphertext);
/// </code>
/// </example>
public sealed class AesEaxBuilder : IDisposable
{
    private readonly AesEaxCore core;
    private byte[]? key;
    private byte[]? nonce;
    private byte[]? associatedData;
    private int tagSize = AesEaxCore.DefaultTagSize;
    private bool disposed;

    private AesEaxBuilder(SecurityPolicyOptions? policy = null)
    {
        core = new AesEaxCore(policy);
    }

    /// <summary>
    /// Creates a new AES-EAX builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static AesEaxBuilder Create() => new();

    /// <summary>
    /// Sets the AES encryption key (16, 24, or 32 bytes for AES-128/192/256).
    /// </summary>
    /// <param name="key">The encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="key"/> is null.</exception>
    public AesEaxBuilder WithKey(byte[] key)
    {
        ArgumentHelper.ThrowIfNull(key);
        ClearKey();
        this.key = [.. key];
        return this;
    }

    /// <summary>
    /// Sets the AES encryption key (16, 24, or 32 bytes for AES-128/192/256).
    /// </summary>
    /// <param name="key">The encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesEaxBuilder WithKey(ReadOnlySpan<byte> key)
    {
        ClearKey();
        this.key = key.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the nonce (any non-empty length; 16 bytes recommended).
    /// </summary>
    /// <param name="nonce">The nonce bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="nonce"/> is null.</exception>
    public AesEaxBuilder WithNonce(byte[] nonce)
    {
        ArgumentHelper.ThrowIfNull(nonce);
        ClearNonce();
        this.nonce = [.. nonce];
        return this;
    }

    /// <summary>
    /// Sets the nonce (any non-empty length; 16 bytes recommended).
    /// </summary>
    /// <param name="nonce">The nonce bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesEaxBuilder WithNonce(ReadOnlySpan<byte> nonce)
    {
        ClearNonce();
        this.nonce = nonce.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a cryptographically secure random nonce and sets it.
    /// </summary>
    /// <param name="nonceSize">The nonce length in bytes (default is 16).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="nonceSize"/> is not positive.</exception>
    public AesEaxBuilder WithRandomNonce(int nonceSize = AesEaxCore.DefaultNonceSize)
    {
        ArgumentHelper.ThrowIfNegativeOrZero(nonceSize);
        ClearNonce();
        nonce = new byte[nonceSize];
        SecureRandomNumberGenerator.Fill(nonce);
        return this;
    }

    /// <summary>
    /// Sets the authentication tag length in bytes (1-16, default 16).
    /// </summary>
    /// <param name="tagSize">The desired tag size in bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="tagSize"/> is outside 1..16.</exception>
    public AesEaxBuilder WithTagSize(int tagSize)
    {
        if (tagSize is < AesEaxCore.MinTagSize or > AesEaxCore.MaxTagSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tagSize),
                tagSize,
                $"Tag size must be between {AesEaxCore.MinTagSize} and {AesEaxCore.MaxTagSize} bytes.");
        }

        this.tagSize = tagSize;
        return this;
    }

    /// <summary>
    /// Sets the associated data (header) for authentication.
    /// </summary>
    /// <param name="associatedData">The associated data to authenticate (not encrypted).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesEaxBuilder WithAssociatedData(byte[]? associatedData)
    {
        ClearAssociatedData();
        this.associatedData = associatedData != null ? [.. associatedData] : null;
        return this;
    }

    /// <summary>
    /// Sets the associated data (header) for authentication.
    /// </summary>
    /// <param name="associatedData">The associated data to authenticate (not encrypted).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AesEaxBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
    {
        ClearAssociatedData();
        this.associatedData = associatedData.IsEmpty ? null : associatedData.ToArray();
        return this;
    }

    /// <summary>
    /// Encrypts the plaintext and returns the ciphertext followed by the authentication tag.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The ciphertext followed by the authentication tag.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    /// <exception cref="ArgumentNullException">If <paramref name="plaintext"/> is null.</exception>
    public byte[] Encrypt(byte[] plaintext)
    {
        ArgumentHelper.ThrowIfNull(plaintext);
        return Encrypt(plaintext.AsSpan());
    }

    /// <summary>
    /// Encrypts the plaintext and returns the ciphertext followed by the authentication tag.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The ciphertext followed by the authentication tag.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidateState();

        var result = core.Encrypt(plaintext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty, tagSize);
        return result.Ciphertext;
    }

    /// <summary>
    /// Decrypts the ciphertext and verifies the authentication tag.
    /// </summary>
    /// <param name="ciphertext">The ciphertext followed by the authentication tag.</param>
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
    /// Decrypts the ciphertext and verifies the authentication tag.
    /// </summary>
    /// <param name="ciphertext">The ciphertext followed by the authentication tag.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="InvalidOperationException">If key or nonce is not set.</exception>
    /// <exception cref="CryptographicException">If authentication fails.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidateState();

        return core.Decrypt(ciphertext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty, tagSize);
    }

    /// <summary>
    /// Gets a copy of the configured or generated nonce.
    /// </summary>
    /// <returns>A copy of the nonce bytes.</returns>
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
            throw new InvalidOperationException("AES-EAX nonce cannot be empty. Configure a non-empty nonce.");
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
