using System.Security.Cryptography;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.AesCbcHmac;
using HeroCrypt.Primitives.AesCcm;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.AesGcmSiv;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Primitives.Ascon;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.MLKem;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Fluent builder for decryption operations.
/// </summary>
/// <remarks>
/// <para>
/// This builder implements <see cref="IDisposable"/> to securely clear sensitive key material
/// from memory when the builder is no longer needed. It is recommended to use this builder
/// within a <c>using</c> statement.
/// </para>
/// <para>
/// This class is thread-safe. All public methods can be safely called from multiple threads concurrently.
/// </para>
/// <example>
/// <para><b>Basic decryption with AES-GCM:</b></para>
/// <code>
/// using var builder = HeroCryptBuilder.Decrypt()
///     .WithAesGcm()
///     .WithKey(key)
///     .WithNonce(encryptionResult.Nonce);
/// byte[] plaintext = builder.Decrypt(encryptionResult.Ciphertext);
/// </code>
/// </example>
/// <example>
/// <para><b>Using FromEncryptionResult for simplified workflow:</b></para>
/// <code>
/// using var builder = HeroCryptBuilder.Decrypt()
///     .FromEncryptionResult(result)
///     .WithAesGcm()
///     .WithKey(key);
/// string message = builder.DecryptToString(result.Ciphertext);
/// </code>
/// </example>
/// <example>
/// <para><b>Decryption from text-encoded data (from storage/transmission):</b></para>
/// <code>
/// // Load from stored Base64 values
/// using var builder = HeroCryptBuilder.Decrypt()
///     .WithChaCha20Poly1305()
///     .WithKeyFromBase64(storedKeyBase64)
///     .WithNonceFromBase64(storedNonceBase64);
/// string message = builder.DecryptFromBase64ToString(storedCiphertextBase64);
/// </code>
/// </example>
/// </remarks>
public sealed class DecryptionBuilder : IDisposable
{
    private readonly SyncLock syncLock = SyncLock.Create();
    private EncryptionAlgorithm algorithm = EncryptionAlgorithm.AesGcm;
    private byte[]? key;
    private byte[]? nonce;
    private byte[]? associatedData;
    private byte[]? encapsulatedKey;
    private bool disposed;
    private SecurityPolicyOptions? securityPolicy;

    private void ThrowIfDisposed()
    {
#if NETSTANDARD
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(DecryptionBuilder));
        }
#else
        ObjectDisposedException.ThrowIf(disposed, this);
#endif
    }

    private void ClearKey()
    {
        if (key == null) return;
        SecureMemoryOperations.SecureClear(key);
        key = null;
    }

    private void ClearNonce()
    {
        if (nonce == null) return;
        SecureMemoryOperations.SecureClear(nonce);
        nonce = null;
    }

    private void ClearAssociatedData()
    {
        if (associatedData == null) return;
        SecureMemoryOperations.SecureClear(associatedData);
        associatedData = null;
    }

    private void ClearEncapsulatedKey()
    {
        if (encapsulatedKey == null) return;
        SecureMemoryOperations.SecureClear(encapsulatedKey);
        encapsulatedKey = null;
    }

    /// <summary>
    /// Releases all resources used by this builder and securely clears sensitive key material.
    /// </summary>
    public void Dispose()
    {
        using (syncLock.EnterScope())
        {
            if (disposed) return;
            ClearKey();
            ClearNonce();
            ClearAssociatedData();
            ClearEncapsulatedKey();
            disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Sets the encryption algorithm to use.
    /// </summary>
    public DecryptionBuilder WithAlgorithm(EncryptionAlgorithm algorithm)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            this.algorithm = algorithm;
            return this;
        }
    }

    /// <summary>
    /// Use AES-GCM for decryption.
    /// </summary>
    public DecryptionBuilder WithAesGcm() => WithAlgorithm(EncryptionAlgorithm.AesGcm);

    /// <summary>
    /// Use AES-CCM for decryption.
    /// </summary>
    public DecryptionBuilder WithAesCcm() => WithAlgorithm(EncryptionAlgorithm.AesCcm);

    /// <summary>
    /// Use AES-OCB for decryption (high-performance AEAD).
    /// </summary>
    public DecryptionBuilder WithAesOcb() => WithAlgorithm(EncryptionAlgorithm.AesOcb);

    /// <summary>
    /// Use AES-SIV for decryption (nonce-misuse resistant).
    /// </summary>
    public DecryptionBuilder WithAesSiv() => WithAlgorithm(EncryptionAlgorithm.AesSiv);

    /// <summary>
    /// Use AES-GCM-SIV (RFC 8452) for nonce-misuse-resistant decryption.
    /// </summary>
    public DecryptionBuilder WithAesGcmSiv() => WithAlgorithm(EncryptionAlgorithm.AesGcmSiv);

    /// <summary>
    /// Use Ascon-128 (v1.2) lightweight AEAD for decryption.
    /// </summary>
    public DecryptionBuilder WithAscon128() => WithAlgorithm(EncryptionAlgorithm.Ascon128);

    /// <summary>
    /// Use Ascon-128a (v1.2) high-throughput lightweight AEAD for decryption.
    /// </summary>
    public DecryptionBuilder WithAscon128a() => WithAlgorithm(EncryptionAlgorithm.Ascon128a);

    /// <summary>
    /// Use legacy AES-256-CBC + HMAC-SHA256 (RFC 7518 Section 5.2.2 Encrypt-then-MAC) for decryption.
    /// </summary>
    /// <remarks>
    /// Expects a 64-byte split key (first 32 bytes HMAC-SHA256 MAC key, last 32 bytes AES-256-CBC key),
    /// a 16-byte IV supplied via <see cref="WithNonce(byte[])"/>, and ciphertext formatted as <c>C || Tag</c>
    /// (PKCS#7-padded CBC ciphertext followed by the full 32-byte HMAC-SHA256 tag).
    /// </remarks>
    public DecryptionBuilder WithAesCbcHmacSha256() => WithAlgorithm(EncryptionAlgorithm.AesCbcHmacSha256);

    /// <summary>
    /// Use ChaCha20-Poly1305 for decryption.
    /// </summary>
    public DecryptionBuilder WithChaCha20Poly1305() => WithAlgorithm(EncryptionAlgorithm.ChaCha20Poly1305);

    /// <summary>
    /// Use XChaCha20-Poly1305 for decryption.
    /// </summary>
    public DecryptionBuilder WithXChaCha20Poly1305() => WithAlgorithm(EncryptionAlgorithm.XChaCha20Poly1305);

    /// <summary>
    /// Use RSA-OAEP with SHA-256 for decryption.
    /// </summary>
    public DecryptionBuilder WithRsaOaep() => WithAlgorithm(EncryptionAlgorithm.RsaOaepSha256);

    /// <summary>
    /// Use ECIES with NIST P-256, HKDF-SHA256, and AES-256-GCM for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithEciesP256() => WithAlgorithm(EncryptionAlgorithm.EciesP256);

    /// <summary>
    /// Use ECIES with NIST P-384, HKDF-SHA384, and AES-256-GCM for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithEciesP384() => WithAlgorithm(EncryptionAlgorithm.EciesP384);

    /// <summary>
    /// Use RFC 9180 HPKE with DHKEM(X25519, HKDF-SHA256) and ChaCha20-Poly1305 for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithHpkeX25519ChaCha20Poly1305() => WithAlgorithm(EncryptionAlgorithm.HpkeX25519ChaCha20Poly1305);

    /// <summary>
    /// Use RFC 9180 HPKE with DHKEM(X25519, HKDF-SHA256) and AES-128-GCM for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithHpkeX25519AesGcm128() => WithAlgorithm(EncryptionAlgorithm.HpkeX25519AesGcm128);

    /// <summary>
    /// Use RFC 9180 HPKE with DHKEM(X25519, HKDF-SHA256) and AES-256-GCM for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithHpkeX25519AesGcm256() => WithAlgorithm(EncryptionAlgorithm.HpkeX25519AesGcm256);

    /// <summary>
    /// Use RFC 9180 HPKE with DHKEM(P-256, HKDF-SHA256) and AES-128-GCM for hybrid decryption.
    /// </summary>
    public DecryptionBuilder WithHpkeP256AesGcm128() => WithAlgorithm(EncryptionAlgorithm.HpkeP256AesGcm128);

    /// <summary>
    /// Sets custom security policy options for this decryption operation using a configuration function.
    /// </summary>
    /// <param name="configure">
    /// A function that receives the default <see cref="SecurityPolicyOptions"/> and returns modified options.
    /// Use the <c>with</c> syntax to override only the properties you need.
    /// </param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="ArgumentNullException">If <paramref name="configure"/> is null.</exception>
    public DecryptionBuilder WithSecurityPolicy(Func<SecurityPolicyOptions, SecurityPolicyOptions> configure)
    {
#if !NETSTANDARD
        ArgumentNullException.ThrowIfNull(configure);
#else
        if (configure == null) throw new ArgumentNullException(nameof(configure));
#endif

        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            securityPolicy = configure(SecurityPolicy.CurrentPolicy);
            return this;
        }
    }

    /// <summary>
    /// Sets custom security policy options directly for this decryption operation.
    /// </summary>
    /// <param name="options">The security policy options to use.</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    public DecryptionBuilder WithSecurityPolicy(SecurityPolicyOptions options)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            securityPolicy = options;
            return this;
        }
    }

    /// <summary>
    /// Sets the decryption key.
    /// </summary>
    public DecryptionBuilder WithKey(byte[] key)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearKey();
            this.key = [.. key];
            return this;
        }
    }

    /// <summary>
    /// Sets the decryption key from a read-only span.
    /// </summary>
    /// <param name="key">The decryption key. A copy is made internally.</param>
    /// <returns>This builder for method chaining.</returns>
    public DecryptionBuilder WithKey(ReadOnlySpan<byte> key)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearKey();
            this.key = key.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the decryption key from a hexadecimal string.
    /// </summary>
    /// <param name="hexKey">The key as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid hexadecimal.</exception>
    /// <remarks>
    /// This is a convenience method for using keys that have been stored as hex strings.
    /// Commonly used with keys retrieved from <c>EncryptionBuilder.GetKeyAsHex()</c>.
    /// </remarks>
    /// <seealso cref="WithKeyFromBase64"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public DecryptionBuilder WithKeyFromHex(string hexKey)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromHexString(hexKey);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the decryption key from a Base64-encoded string.
    /// </summary>
    /// <param name="base64Key">The key as a Base64-encoded string.</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <remarks>
    /// This is a convenience method for using keys that have been stored as Base64 strings.
    /// Commonly used with keys retrieved from <c>EncryptionBuilder.GetKeyAsBase64()</c>.
    /// </remarks>
    /// <seealso cref="WithKeyFromHex"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public DecryptionBuilder WithKeyFromBase64(string base64Key)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromBase64String(base64Key);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the decryption key from a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="base64UrlKey">The key as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid URL-safe Base64.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for using keys that have been stored as URL-safe Base64 strings.
    /// Commonly used with keys retrieved from <c>EncryptionBuilder.GetKeyAsBase64Url()</c>.
    /// </para>
    /// <para>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// </para>
    /// </remarks>
    /// <seealso cref="WithKeyFromHex"/>
    /// <seealso cref="WithKeyFromBase64"/>
    public DecryptionBuilder WithKeyFromBase64Url(string base64UrlKey)
    {
        ThrowIfDisposed();
        var keyBytes = TextEncodings.FromBase64Url(base64UrlKey);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the nonce used during encryption.
    /// </summary>
    public DecryptionBuilder WithNonce(byte[] nonce)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearNonce();
            this.nonce = [.. nonce];
            return this;
        }
    }

    /// <summary>
    /// Sets the nonce used during encryption from a read-only span.
    /// </summary>
    /// <param name="nonce">The nonce/IV. A copy is made internally.</param>
    /// <returns>This builder for method chaining.</returns>
    public DecryptionBuilder WithNonce(ReadOnlySpan<byte> nonce)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearNonce();
            this.nonce = nonce.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the nonce from a hexadecimal string.
    /// </summary>
    /// <param name="hexNonce">The nonce as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid hexadecimal.</exception>
    /// <remarks>
    /// This is a convenience method for using nonces that have been stored as hex strings.
    /// </remarks>
    /// <seealso cref="WithNonceFromBase64"/>
    /// <seealso cref="WithNonceFromBase64Url"/>
    public DecryptionBuilder WithNonceFromHex(string hexNonce)
    {
        ThrowIfDisposed();
        var nonceBytes = Convert.FromHexString(hexNonce);
        return WithNonce(nonceBytes);
    }

    /// <summary>
    /// Sets the nonce from a Base64-encoded string.
    /// </summary>
    /// <param name="base64Nonce">The nonce as a Base64-encoded string.</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <remarks>
    /// This is a convenience method for using nonces that have been stored as Base64 strings.
    /// </remarks>
    /// <seealso cref="WithNonceFromHex"/>
    /// <seealso cref="WithNonceFromBase64Url"/>
    public DecryptionBuilder WithNonceFromBase64(string base64Nonce)
    {
        ThrowIfDisposed();
        var nonceBytes = Convert.FromBase64String(base64Nonce);
        return WithNonce(nonceBytes);
    }

    /// <summary>
    /// Sets the nonce from a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="base64UrlNonce">The nonce as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid URL-safe Base64.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for using nonces that have been stored as URL-safe Base64 strings.
    /// </para>
    /// <para>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// </para>
    /// </remarks>
    /// <seealso cref="WithNonceFromHex"/>
    /// <seealso cref="WithNonceFromBase64"/>
    public DecryptionBuilder WithNonceFromBase64Url(string base64UrlNonce)
    {
        ThrowIfDisposed();
        var nonceBytes = TextEncodings.FromBase64Url(base64UrlNonce);
        return WithNonce(nonceBytes);
    }

    /// <summary>
    /// Sets optional authenticated associated data (for AEAD).
    /// </summary>
    public DecryptionBuilder WithAssociatedData(byte[] associatedData)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearAssociatedData();
            this.associatedData = [.. associatedData];
            return this;
        }
    }

    /// <summary>
    /// Sets optional authenticated associated data (for AEAD) from a read-only span.
    /// </summary>
    /// <param name="associatedData">The associated data. A copy is made internally.</param>
    /// <returns>This builder for method chaining.</returns>
    public DecryptionBuilder WithAssociatedData(ReadOnlySpan<byte> associatedData)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearAssociatedData();
            this.associatedData = associatedData.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets optional authenticated associated data from a string (UTF-8 encoded).
    /// </summary>
    /// <param name="associatedData">The associated data as a string (will be UTF-8 encoded).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <remarks>
    /// Use the same string value that was used during encryption to authenticate the data.
    /// </remarks>
    public DecryptionBuilder WithAssociatedData(string associatedData)
    {
        return WithAssociatedData(System.Text.Encoding.UTF8.GetBytes(associatedData));
    }

    /// <summary>
    /// Sets the encapsulated key for hybrid encryption.
    /// </summary>
    public DecryptionBuilder WithEncapsulatedKey(byte[] encapsulatedKey)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearEncapsulatedKey();
            this.encapsulatedKey = [.. encapsulatedKey];
            return this;
        }
    }

    /// <summary>
    /// Sets the encapsulated key for hybrid encryption from a read-only span.
    /// </summary>
    /// <param name="encapsulatedKey">The encapsulated key bytes. A copy is made internally.</param>
    /// <returns>This builder for method chaining.</returns>
    public DecryptionBuilder WithEncapsulatedKey(ReadOnlySpan<byte> encapsulatedKey)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearEncapsulatedKey();
            this.encapsulatedKey = encapsulatedKey.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the encapsulated key for hybrid encryption from a hexadecimal string.
    /// </summary>
    /// <param name="hexEncapsulatedKey">The encapsulated key as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid hexadecimal.</exception>
    /// <remarks>
    /// This is a convenience method for using encapsulated keys that have been stored as hex strings.
    /// Commonly used with keys from <c>EncryptionResult.EncapsulatedKeyAsHex</c>.
    /// </remarks>
    public DecryptionBuilder WithEncapsulatedKeyFromHex(string hexEncapsulatedKey)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromHexString(hexEncapsulatedKey);
        return WithEncapsulatedKey(keyBytes);
    }

    /// <summary>
    /// Sets the encapsulated key for hybrid encryption from a Base64-encoded string.
    /// </summary>
    /// <param name="base64EncapsulatedKey">The encapsulated key as a Base64-encoded string.</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <remarks>
    /// This is a convenience method for using encapsulated keys that have been stored as Base64 strings.
    /// Commonly used with keys from <c>EncryptionResult.EncapsulatedKeyAsBase64</c>.
    /// </remarks>
    public DecryptionBuilder WithEncapsulatedKeyFromBase64(string base64EncapsulatedKey)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromBase64String(base64EncapsulatedKey);
        return WithEncapsulatedKey(keyBytes);
    }

    /// <summary>
    /// Sets the encapsulated key for hybrid encryption from a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="base64UrlEncapsulatedKey">The encapsulated key as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>This builder for method chaining.</returns>
    /// <exception cref="ObjectDisposedException">If the builder has been disposed.</exception>
    /// <exception cref="FormatException">Thrown if the string is not valid URL-safe Base64.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for using encapsulated keys that have been stored as URL-safe Base64 strings.
    /// Commonly used with keys from <c>EncryptionResult.EncapsulatedKeyAsBase64Url</c>.
    /// </para>
    /// <para>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// </para>
    /// </remarks>
    public DecryptionBuilder WithEncapsulatedKeyFromBase64Url(string base64UrlEncapsulatedKey)
    {
        ThrowIfDisposed();
        var keyBytes = TextEncodings.FromBase64Url(base64UrlEncapsulatedKey);
        return WithEncapsulatedKey(keyBytes);
    }

    /// <summary>
    /// Configures the decryption builder from an encryption result.
    /// </summary>
    /// <param name="result">The encryption result containing the nonce and optional encapsulated key.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// <para>
    /// This method sets the nonce and encapsulated key (if present) from the encryption result,
    /// simplifying the decryption workflow. You still need to:
    /// </para>
    /// <list type="bullet">
    /// <item>Set the algorithm using <see cref="WithAlgorithm"/> (or use the default AES-GCM)</item>
    /// <item>Set the decryption key using <see cref="WithKey(byte[])"/></item>
    /// <item>Set associated data if any was used during encryption</item>
    /// </list>
    /// <para>
    /// Example usage:
    /// </para>
    /// <code>
    /// var decrypted = HeroCryptBuilder.Decrypt()
    ///     .FromEncryptionResult(result)
    ///     .WithAlgorithm(algorithm)
    ///     .WithKey(key)
    ///     .Decrypt(result.Ciphertext);
    /// </code>
    /// </remarks>
    public DecryptionBuilder FromEncryptionResult(EncryptionResult result)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            // Set nonce
            ClearNonce();
            nonce = [.. result.Nonce];

            // Set encapsulated key if present (for hybrid encryption)
            if (result.EncapsulatedKey != null)
            {
                ClearEncapsulatedKey();
                encapsulatedKey = [.. result.EncapsulatedKey];
            }

            return this;
        }
    }

    /// <summary>
    /// Decrypts the ciphertext and returns the plaintext.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(byte[] ciphertext)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            InputValidator.ValidateByteArray(ciphertext, nameof(ciphertext));
            return DecryptSpanCore(ciphertext, hasExplicitNonce: false, explicitNonce: default);
        }
    }

    /// <summary>
    /// Decrypts the ciphertext span using the configured nonce and returns the plaintext.
    /// </summary>
    /// <param name="ciphertext">The ciphertext bytes to decrypt.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            if (ciphertext.IsEmpty)
                throw new ArgumentException("Ciphertext cannot be empty.", nameof(ciphertext));

            return DecryptSpanCore(ciphertext, hasExplicitNonce: false, explicitNonce: default);
        }
    }

    /// <summary>
    /// Decrypts the ciphertext span using the provided nonce without mutating the builder's stored nonce.
    /// </summary>
    /// <param name="ciphertext">The ciphertext bytes to decrypt.</param>
    /// <param name="nonce">The nonce bytes used during encryption.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            if (ciphertext.IsEmpty)
                throw new ArgumentException("Ciphertext cannot be empty.", nameof(ciphertext));

            return DecryptSpanCore(ciphertext, hasExplicitNonce: true, explicitNonce: nonce);
        }
    }

    /// <summary>
    /// Attempts to decrypt <paramref name="ciphertext"/> into <paramref name="plaintextDestination"/>.
    /// </summary>
    /// <param name="ciphertext">The ciphertext bytes to decrypt.</param>
    /// <param name="plaintextDestination">The span to receive the decrypted plaintext.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, contains the number of plaintext bytes written; otherwise, 0.</param>
    /// <returns><see langword="true"/> if authentication succeeded and <paramref name="plaintextDestination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public bool TryDecrypt(ReadOnlySpan<byte> ciphertext, Span<byte> plaintextDestination, out int bytesWritten)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (ciphertext.IsEmpty)
            {
                bytesWritten = 0;
                return false;
            }

            byte[] plaintext;
            try
            {
                plaintext = DecryptSpanCore(ciphertext, hasExplicitNonce: false, explicitNonce: default);
            }
            catch (CryptographicException)
            {
                bytesWritten = 0;
                return false;
            }

            try
            {
                if (plaintextDestination.Length < plaintext.Length)
                {
                    bytesWritten = 0;
                    return false;
                }

                plaintext.CopyTo(plaintextDestination);
                bytesWritten = plaintext.Length;
                return true;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }
        }
    }

    private byte[] DecryptSpanCore(ReadOnlySpan<byte> ciphertext, bool hasExplicitNonce, ReadOnlySpan<byte> explicitNonce)
    {
        if (key == null)
            throw new InvalidOperationException("Decryption key must be set using WithKey()");

        InputValidator.ValidateByteArray(key, nameof(key));

        var isNoExternalNonceAlgorithm = algorithm is EncryptionAlgorithm.RsaOaepSha256
            or EncryptionAlgorithm.RsaOaepSha384
            or EncryptionAlgorithm.RsaOaepSha512
            or EncryptionAlgorithm.RsaPkcs1v15
            or EncryptionAlgorithm.HpkeX25519ChaCha20Poly1305
            or EncryptionAlgorithm.HpkeX25519AesGcm128
            or EncryptionAlgorithm.HpkeX25519AesGcm256
            or EncryptionAlgorithm.HpkeP256AesGcm128;

        ReadOnlySpan<byte> nonceSpan;
        if (hasExplicitNonce)
        {
            if (algorithm != EncryptionAlgorithm.AesSiv && !isNoExternalNonceAlgorithm && explicitNonce.IsEmpty)
                throw new ArgumentException("Nonce cannot be empty.", nameof(explicitNonce));
            nonceSpan = explicitNonce;
        }
        else if (algorithm == EncryptionAlgorithm.AesSiv)
        {
            if (nonce != null)
            {
                InputValidator.ValidateByteArray(nonce, nameof(nonce), allowEmpty: true);
            }
            nonceSpan = nonce ?? [];
        }
        else if (!isNoExternalNonceAlgorithm)
        {
            if (nonce == null)
                throw new InvalidOperationException("Nonce must be set using WithNonce()");

            InputValidator.ValidateByteArray(nonce, nameof(nonce));
            nonceSpan = nonce;
        }
        else
        {
            nonceSpan = default;
        }

        if (associatedData != null)
            InputValidator.ValidateByteArray(associatedData, nameof(associatedData), allowEmpty: true);

        if (encapsulatedKey != null)
            InputValidator.ValidateByteArray(encapsulatedKey, nameof(encapsulatedKey));

        var aad = associatedData ?? [];

        return algorithm switch
        {
            EncryptionAlgorithm.AesGcm => DecryptAesGcm(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.AesCcm => DecryptAesCcm(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.AesOcb => DecryptAesOcb(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.AesSiv => DecryptAesSiv(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.ChaCha20Poly1305 => DecryptChaCha20Poly1305(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.XChaCha20Poly1305 => DecryptXChaCha20Poly1305(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.RsaOaepSha256 => DecryptRsa(ciphertext.ToArray(), key, RSAEncryptionPadding.OaepSHA256),
            EncryptionAlgorithm.RsaOaepSha384 => DecryptRsa(ciphertext.ToArray(), key, RSAEncryptionPadding.OaepSHA384),
            EncryptionAlgorithm.RsaOaepSha512 => DecryptRsa(ciphertext.ToArray(), key, RSAEncryptionPadding.OaepSHA512),
            EncryptionAlgorithm.RsaPkcs1v15 => DecryptRsa(ciphertext.ToArray(), key, RSAEncryptionPadding.Pkcs1),
            EncryptionAlgorithm.X25519ChaCha20Poly1305 => DecryptX25519ChaCha20Poly1305(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey),
            EncryptionAlgorithm.X25519XChaCha20Poly1305 => DecryptX25519XChaCha20Poly1305(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey),
            EncryptionAlgorithm.X25519AesGcm => DecryptX25519AesGcm(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey),
            EncryptionAlgorithm.AesGcmSiv => DecryptAesGcmSiv(ciphertext, key, nonceSpan, aad),
            EncryptionAlgorithm.Ascon128 => DecryptAscon(ciphertext, key, nonceSpan, aad, AsconVariant.Ascon128),
            EncryptionAlgorithm.Ascon128a => DecryptAscon(ciphertext, key, nonceSpan, aad, AsconVariant.Ascon128a),
            EncryptionAlgorithm.EciesP256 => DecryptEcies(ciphertext, key, nonceSpan, aad, encapsulatedKey, EciesCurve.P256),
            EncryptionAlgorithm.EciesP384 => DecryptEcies(ciphertext, key, nonceSpan, aad, encapsulatedKey, EciesCurve.P384),
            EncryptionAlgorithm.HpkeX25519ChaCha20Poly1305 => DecryptHpke(ciphertext, key, aad, encapsulatedKey, HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305),
            EncryptionAlgorithm.HpkeX25519AesGcm128 => DecryptHpke(ciphertext, key, aad, encapsulatedKey, HpkeCipherSuite.X25519HkdfSha256Aes128Gcm),
            EncryptionAlgorithm.HpkeX25519AesGcm256 => DecryptHpke(ciphertext, key, aad, encapsulatedKey, HpkeCipherSuite.X25519HkdfSha256Aes256Gcm),
            EncryptionAlgorithm.HpkeP256AesGcm128 => DecryptHpke(ciphertext, key, aad, encapsulatedKey, HpkeCipherSuite.P256HkdfSha256Aes128Gcm),
            EncryptionAlgorithm.AesCbcHmacSha256 => DecryptAesCbcHmacSha256(ciphertext, key, nonceSpan, aad),
#if NET10_0_OR_GREATER
            EncryptionAlgorithm.MLKem768AesGcm => DecryptMLKemAesGcm(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey, MLKemCore.SecurityLevel.MLKem768),
            EncryptionAlgorithm.MLKem1024AesGcm => DecryptMLKemAesGcm(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey, MLKemCore.SecurityLevel.MLKem1024),
            EncryptionAlgorithm.MLKem768ChaCha20Poly1305 => DecryptMLKemChaCha20Poly1305(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey, MLKemCore.SecurityLevel.MLKem768),
            EncryptionAlgorithm.MLKem1024ChaCha20Poly1305 => DecryptMLKemChaCha20Poly1305(ciphertext.ToArray(), key, nonceSpan.ToArray(), aad, encapsulatedKey, MLKemCore.SecurityLevel.MLKem1024),
#endif
            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported")
        };
    }

    /// <summary>
    /// Decrypts the ciphertext and returns the plaintext as a UTF-8 string.
    /// </summary>
    /// <param name="ciphertext">The encrypted data to decrypt.</param>
    /// <returns>The decrypted plaintext as a UTF-8 string.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    /// <exception cref="System.Text.DecoderFallbackException">Thrown if the decrypted bytes are not valid UTF-8.</exception>
    /// <remarks>
    /// This is a convenience method for decrypting data that was originally encrypted as a UTF-8 string.
    /// The decrypted bytes are converted to a string using UTF-8 encoding.
    /// </remarks>
    public string DecryptToString(byte[] ciphertext)
    {
        var plaintext = Decrypt(ciphertext);
        return System.Text.Encoding.UTF8.GetString(plaintext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a hexadecimal string.
    /// </summary>
    /// <param name="hexCiphertext">The ciphertext as a hexadecimal string (case-insensitive).</param>
    /// <returns>The decrypted plaintext as bytes.</returns>
    /// <exception cref="FormatException">Thrown if the string is not valid hexadecimal.</exception>
    /// <remarks>
    /// This is a convenience method for decrypting ciphertext that has been encoded as hex.
    /// Use this when receiving ciphertext from APIs or databases that store data as hex strings.
    /// </remarks>
    /// <seealso cref="DecryptFromBase64"/>
    /// <seealso cref="DecryptFromBase64Url"/>
    /// <seealso cref="DecryptFromHexToString"/>
    public byte[] DecryptFromHex(string hexCiphertext)
    {
        var ciphertext = Convert.FromHexString(hexCiphertext);
        return Decrypt(ciphertext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a hexadecimal string and returns the result as a UTF-8 string.
    /// </summary>
    /// <param name="hexCiphertext">The ciphertext as a hexadecimal string (case-insensitive).</param>
    /// <returns>The decrypted plaintext as a UTF-8 string.</returns>
    /// <exception cref="FormatException">Thrown if the input is not valid hexadecimal.</exception>
    /// <exception cref="System.Text.DecoderFallbackException">Thrown if the decrypted bytes are not valid UTF-8.</exception>
    public string DecryptFromHexToString(string hexCiphertext)
    {
        var plaintext = DecryptFromHex(hexCiphertext);
        return System.Text.Encoding.UTF8.GetString(plaintext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a Base64-encoded string.
    /// </summary>
    /// <param name="base64Ciphertext">The ciphertext as a Base64-encoded string.</param>
    /// <returns>The decrypted plaintext as bytes.</returns>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <remarks>
    /// This is a convenience method for decrypting ciphertext that has been encoded as Base64.
    /// Use this when receiving ciphertext from APIs or storage that use Base64 encoding.
    /// </remarks>
    /// <seealso cref="DecryptFromHex"/>
    /// <seealso cref="DecryptFromBase64Url"/>
    /// <seealso cref="DecryptFromBase64ToString"/>
    public byte[] DecryptFromBase64(string base64Ciphertext)
    {
        var ciphertext = Convert.FromBase64String(base64Ciphertext);
        return Decrypt(ciphertext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a Base64-encoded string and returns the result as a UTF-8 string.
    /// </summary>
    /// <param name="base64Ciphertext">The ciphertext as a Base64-encoded string.</param>
    /// <returns>The decrypted plaintext as a UTF-8 string.</returns>
    /// <exception cref="FormatException">Thrown if the input is not valid Base64.</exception>
    /// <exception cref="System.Text.DecoderFallbackException">Thrown if the decrypted bytes are not valid UTF-8.</exception>
    public string DecryptFromBase64ToString(string base64Ciphertext)
    {
        var plaintext = DecryptFromBase64(base64Ciphertext);
        return System.Text.Encoding.UTF8.GetString(plaintext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="base64UrlCiphertext">The ciphertext as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>The decrypted plaintext as bytes.</returns>
    /// <exception cref="FormatException">Thrown if the string is not valid URL-safe Base64.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for decrypting ciphertext that has been encoded as URL-safe Base64.
    /// </para>
    /// <para>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// </para>
    /// </remarks>
    /// <seealso cref="DecryptFromHex"/>
    /// <seealso cref="DecryptFromBase64"/>
    /// <seealso cref="DecryptFromBase64UrlToString"/>
    public byte[] DecryptFromBase64Url(string base64UrlCiphertext)
    {
        var ciphertext = TextEncodings.FromBase64Url(base64UrlCiphertext);
        return Decrypt(ciphertext);
    }

    /// <summary>
    /// Decrypts ciphertext provided as a URL-safe Base64-encoded string and returns the result as a UTF-8 string.
    /// </summary>
    /// <param name="base64UrlCiphertext">The ciphertext as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>The decrypted plaintext as a UTF-8 string.</returns>
    /// <exception cref="FormatException">Thrown if the input is not valid URL-safe Base64.</exception>
    /// <exception cref="System.Text.DecoderFallbackException">Thrown if the decrypted bytes are not valid UTF-8.</exception>
    /// <example>
    /// <para><b>Complete round-trip workflow with URL-safe Base64:</b></para>
    /// <code>
    /// // Encryption
    /// using var encryptor = HeroCryptBuilder.Encrypt()
    ///     .WithAesGcm()
    ///     .WithRandomKey();
    ///
    /// var result = encryptor.Encrypt("Hello, World!");
    /// var keyHex = encryptor.GetKeyAsHex();
    ///
    /// // Store/transmit as URL-safe strings (ideal for APIs)
    /// var payload = new { c = result.CiphertextAsBase64Url, n = result.NonceAsBase64Url };
    ///
    /// // Decryption
    /// var plaintext = HeroCryptBuilder.Decrypt()
    ///     .WithAesGcm()
    ///     .WithKeyFromHex(keyHex)
    ///     .WithNonceFromBase64Url(payload.n)
    ///     .DecryptFromBase64UrlToString(payload.c);
    /// </code>
    /// </example>
    public string DecryptFromBase64UrlToString(string base64UrlCiphertext)
    {
        var plaintext = DecryptFromBase64Url(base64UrlCiphertext);
        return System.Text.Encoding.UTF8.GetString(plaintext);
    }

    private byte[] DecryptAesGcm(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        return new AesGcmCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptAesCcm(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        effectivePolicy.ValidateSymmetric("AES-CCM");
        if (key.Length is 16 or 24 or 32)
        {
            effectivePolicy.ValidateKeySize("AES-CCM", key.Length * 8);
        }

        return new AesCcmCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptAesOcb(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new AesOcbCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptAesSiv(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        effectivePolicy.ValidateSymmetric("AES-SIV");
        if (key.Length is 32 or 48 or 64)
        {
            effectivePolicy.ValidateKeySize("AES-SIV", key.Length * 4);
        }

        return new AesSivCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptChaCha20Poly1305(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        return new ChaCha20Poly1305Core(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptXChaCha20Poly1305(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        return new XChaCha20Poly1305Core(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptAesGcmSiv(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new AesGcmSivCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptAscon(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, AsconVariant variant)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new AsconCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad, variant);
    }

    private byte[] DecryptAesCbcHmacSha256(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new AesCbcHmacCore(effectivePolicy).Decrypt(ciphertext, key, nonce, aad);
    }

    private byte[] DecryptHpke(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> recipientPrivateKey, ReadOnlySpan<byte> aad, byte[]? encapsulatedKey, HpkeCipherSuite suite)
    {
        if (encapsulatedKey == null)
            throw new InvalidOperationException("Encapsulated key must be set using WithEncapsulatedKey() or FromEncryptionResult()");

        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new HpkeCore(effectivePolicy).OpenBase(
            suite,
            encapsulatedKey,
            recipientPrivateKey,
            ciphertext,
            associatedData: aad);
    }

    private byte[] DecryptEcies(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> recipientPrivateKey, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, byte[]? ephemeralPublicKey, EciesCurve curve)
    {
        if (ephemeralPublicKey == null)
            throw new InvalidOperationException("Encapsulated key must be set using WithEncapsulatedKey() or FromEncryptionResult()");

        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        return new EciesCore(effectivePolicy).Decrypt(
            ciphertext,
            ephemeralPublicKey,
            nonce,
            recipientPrivateKey,
            curve,
            associatedData: aad);
    }

#if NETSTANDARD
    private static byte[] DecryptRsa(byte[] ciphertext, byte[] privateKeyBytes, RSAEncryptionPadding padding)
    {
        _ = ciphertext;
        _ = privateKeyBytes;
        _ = padding;
        throw new PlatformNotSupportedException("RSA key import is not supported on .NET Standard 2.0.");
    }

    private byte[] DecryptX25519ChaCha20Poly1305(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.ChaCha20Poly1305);
    }

    private byte[] DecryptX25519XChaCha20Poly1305(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.XChaCha20Poly1305);
    }

    private byte[] DecryptX25519AesGcm(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.AesGcm);
    }

    private byte[] DecryptX25519Hybrid(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey, HybridCipherType cipher)
    {
        _ = ciphertext;
        _ = privateKey;
        _ = nonce;
        _ = aad;
        _ = ephemeralPublicKey;
        _ = cipher;
        throw new PlatformNotSupportedException("X25519 hybrid decryption is not supported on .NET Standard 2.0.");
    }
#else
    private byte[] DecryptRsa(byte[] ciphertext, byte[] privateKeyBytes, RSAEncryptionPadding padding)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        if (padding == RSAEncryptionPadding.Pkcs1)
        {
            effectivePolicy.ValidateSymmetric("RSA-PKCS1V15");
        }

        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);
        effectivePolicy.ValidateKeySize("RSA", rsa.KeySize);

        return rsa.Decrypt(ciphertext, padding);
    }

    private byte[] DecryptX25519ChaCha20Poly1305(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.ChaCha20Poly1305);
    }

    private byte[] DecryptX25519XChaCha20Poly1305(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.XChaCha20Poly1305);
    }

    private byte[] DecryptX25519AesGcm(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey)
    {
        return DecryptX25519Hybrid(ciphertext, privateKey, nonce, aad, ephemeralPublicKey, HybridCipherType.AesGcm);
    }

    private byte[] DecryptX25519Hybrid(byte[] ciphertext, byte[] privateKey, byte[] nonce, byte[] aad, byte[]? ephemeralPublicKey, HybridCipherType cipher)
    {
        if (ephemeralPublicKey == null)
            throw new InvalidOperationException("Encapsulated key must be set using WithEncapsulatedKey() or FromEncryptionResult()");

        // Compute shared secret via X25519 key agreement
        var curve = new Curve25519Core((securityPolicy ?? SecurityPolicy.CurrentPolicy));
        var sharedSecret = curve.ComputeSharedSecret(privateKey, ephemeralPublicKey);

        try
        {
            // Derive symmetric key using HKDF
            var hkdf = new HkdfCore((securityPolicy ?? SecurityPolicy.CurrentPolicy));
            var symmetricKey = hkdf.DeriveKey(
                sharedSecret,
                salt: [],
                info: System.Text.Encoding.UTF8.GetBytes("X25519-Hybrid-Encryption"),
                length: 32,
                HashAlgorithmName.SHA256);

            try
            {
                // Decrypt with the selected AEAD cipher
                return cipher switch
                {
                    HybridCipherType.ChaCha20Poly1305 => new ChaCha20Poly1305Core((securityPolicy ?? SecurityPolicy.CurrentPolicy)).Decrypt(ciphertext, symmetricKey, nonce, aad),
                    HybridCipherType.XChaCha20Poly1305 => new XChaCha20Poly1305Core((securityPolicy ?? SecurityPolicy.CurrentPolicy)).Decrypt(ciphertext, symmetricKey, nonce, aad),
                    HybridCipherType.AesGcm => new AesGcmCore((securityPolicy ?? SecurityPolicy.CurrentPolicy)).Decrypt(ciphertext, symmetricKey, nonce, aad),
                    _ => throw new NotSupportedException($"Cipher {cipher} is not supported")
                };
            }
            finally
            {
                SecureMemoryOperations.SecureClear(symmetricKey);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
        }
    }
#endif

#if NET10_0_OR_GREATER
    private byte[] DecryptMLKemAesGcm(byte[] ciphertext, byte[] secretKeyPemBytes, byte[] nonce, byte[] aad, byte[]? encapsulatedKey, MLKemCore.SecurityLevel level)
    {
        if (encapsulatedKey == null)
            throw new InvalidOperationException("Encapsulated key must be set using WithEncapsulatedKey() or FromEncryptionResult()");

        var activePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        var secretKeyPem = System.Text.Encoding.UTF8.GetString(secretKeyPemBytes);

        using var importedKey = new MLKemCore(activePolicy).ImportPrivateKey(secretKeyPem, level);
        var sharedSecret = importedKey.Decapsulate(encapsulatedKey);

        try
        {
            return new AesGcmCore(activePolicy).Decrypt(ciphertext, sharedSecret, nonce, aad);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
        }
    }

    private byte[] DecryptMLKemChaCha20Poly1305(byte[] ciphertext, byte[] secretKeyPemBytes, byte[] nonce, byte[] aad, byte[]? encapsulatedKey, MLKemCore.SecurityLevel level)
    {
        if (encapsulatedKey == null)
            throw new InvalidOperationException("Encapsulated key must be set using WithEncapsulatedKey() or FromEncryptionResult()");

        var activePolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
        var secretKeyPem = System.Text.Encoding.UTF8.GetString(secretKeyPemBytes);

        using var importedKey = new MLKemCore(activePolicy).ImportPrivateKey(secretKeyPem, level);
        var sharedSecret = importedKey.Decapsulate(encapsulatedKey);

        try
        {
            return new ChaCha20Poly1305Core(activePolicy).Decrypt(ciphertext, sharedSecret, nonce, aad);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
        }
    }
#endif
}
