using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ascon;

/// <summary>
/// Fluent builder for Ascon-128 and Ascon-128a (Ascon v1.2) lightweight AEAD encryption operations.
/// </summary>
/// <example>
/// <code>
/// using var builder = AsconBuilder.Create()
///     .WithAscon128()
///     .WithKey(key)
///     .WithRandomNonce()
///     .WithAssociatedData(aad);
/// var ciphertext = builder.Encrypt(plaintext);
/// var nonce = builder.GetNonce();
///
/// using var decryptor = AsconBuilder.Create()
///     .WithAscon128()
///     .WithKey(key)
///     .WithNonce(nonce)
///     .WithAssociatedData(aad);
/// var plaintext = decryptor.Decrypt(ciphertext);
/// </code>
/// </example>
public sealed class AsconBuilder : IDisposable
{
    private readonly AsconCore core;
    private AsconVariant variant = AsconVariant.Ascon128;
    private byte[]? key;
    private byte[]? nonce;
    private byte[]? associatedData;
    private bool disposed;

    private AsconBuilder(SecurityPolicyOptions? policy = null)
    {
        core = new AsconCore(policy);
    }

    /// <summary>
    /// Creates a new Ascon builder instance (defaults to <see cref="AsconVariant.Ascon128"/>).
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static AsconBuilder Create() => new();

    /// <summary>
    /// Selects the Ascon cipher variant.
    /// </summary>
    /// <param name="variant">The Ascon variant (<see cref="AsconVariant.Ascon128"/> or <see cref="AsconVariant.Ascon128a"/>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithVariant(AsconVariant variant)
    {
        this.variant = variant;
        return this;
    }

    /// <summary>
    /// Configures the builder to use Ascon-128 (64-bit rate, pb=6).
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithAscon128() => WithVariant(AsconVariant.Ascon128);

    /// <summary>
    /// Configures the builder to use Ascon-128a (128-bit rate, pb=8).
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithAscon128a() => WithVariant(AsconVariant.Ascon128a);

    /// <summary>
    /// Sets the 16-byte encryption key.
    /// </summary>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="key"/> is null.</exception>
    public AsconBuilder WithKey(byte[] key)
    {
        ArgumentHelper.ThrowIfNull(key);
        ClearKey();
        this.key = [.. key];
        return this;
    }

    /// <summary>
    /// Sets the 16-byte encryption key.
    /// </summary>
    /// <param name="key">The 16-byte encryption key.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithKey(ReadOnlySpan<byte> key)
    {
        ClearKey();
        this.key = key.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the 16-byte nonce.
    /// </summary>
    /// <param name="nonce">The 16-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">If <paramref name="nonce"/> is null.</exception>
    public AsconBuilder WithNonce(byte[] nonce)
    {
        ArgumentHelper.ThrowIfNull(nonce);
        ClearNonce();
        this.nonce = [.. nonce];
        return this;
    }

    /// <summary>
    /// Sets the 16-byte nonce.
    /// </summary>
    /// <param name="nonce">The 16-byte nonce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithNonce(ReadOnlySpan<byte> nonce)
    {
        ClearNonce();
        this.nonce = nonce.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a cryptographically secure 16-byte random nonce and sets it.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithRandomNonce()
    {
        ClearNonce();
        nonce = new byte[AsconCore.NonceSize];
        SecureRandomNumberGenerator.Fill(nonce);
        return this;
    }

    /// <summary>
    /// Sets the associated data for authentication.
    /// </summary>
    /// <param name="associatedData">The associated data to authenticate (not encrypted).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public AsconBuilder WithAssociatedData(byte[]? associatedData)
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
    public AsconBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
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

        var result = core.Encrypt(plaintext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty, variant);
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

        return core.Decrypt(ciphertext, key!, nonce!, associatedData ?? ReadOnlySpan<byte>.Empty, variant);
    }

    /// <summary>
    /// Gets a copy of the configured or generated nonce.
    /// </summary>
    /// <returns>A copy of the 16-byte nonce.</returns>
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
            throw new InvalidOperationException("Ascon nonce cannot be empty. Configure a 16-byte nonce.");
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
