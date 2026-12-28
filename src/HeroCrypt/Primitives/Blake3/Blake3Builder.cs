using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Blake3;

/// <summary>
/// Fluent builder for BLAKE3 cryptographic hash, keyed MAC, and key derivation operations.
/// </summary>
/// <example>
/// <code>
/// // Standard 32-byte BLAKE3 hash
/// using var hasher = Blake3Builder.Create();
/// var hash = hasher.ComputeHash(data);
///
/// // Extendable output (XOF)
/// using var xof = Blake3Builder.Create()
///     .WithOutputLength(64);
/// var expanded = xof.ComputeHash(data);
///
/// // Keyed hashing (32-byte key MAC mode)
/// using var mac = Blake3Builder.Create()
///     .WithKey(key32);
/// var tag = mac.ComputeHash(data);
///
/// // Key derivation mode
/// using var kdf = Blake3Builder.Create()
///     .WithDeriveKeyContext("my-app 2026-01-01 session key")
///     .WithOutputLength(32);
/// var derivedKey = kdf.ComputeHash(inputKeyMaterial);
/// </code>
/// </example>
public sealed class Blake3Builder : IDisposable
{
    private readonly SecurityPolicyOptions securityPolicy;
    private int outputLength = Blake3Core.DefaultDigestSize;
    private byte[]? key;
    private byte[]? deriveKeyContext;
    private bool disposed;

    private Blake3Builder(SecurityPolicyOptions? securityPolicy = null)
    {
        this.securityPolicy = securityPolicy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Creates a new BLAKE3 builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static Blake3Builder Create() => new();

    /// <summary>
    /// Sets the output length in bytes (arbitrary positive length via BLAKE3 XOF mode).
    /// </summary>
    /// <param name="outputLength">The desired output length in bytes (must be positive, default: 32).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public Blake3Builder WithOutputLength(int outputLength)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                $"Output length must be positive, but was {outputLength} bytes.");
        }

        this.outputLength = outputLength;
        return this;
    }

    /// <summary>
    /// Configures BLAKE3 keyed hashing (MAC) mode with a 32-byte key.
    /// </summary>
    /// <param name="key">The secret key (must be exactly 32 bytes).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes.</exception>
    public Blake3Builder WithKey(byte[] key)
    {
        ArgumentHelper.ThrowIfNull(key);
        return WithKey(key.AsSpan());
    }

    /// <summary>
    /// Configures BLAKE3 keyed hashing (MAC) mode with a 32-byte key.
    /// </summary>
    /// <param name="key">The secret key (must be exactly 32 bytes).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes.</exception>
    public Blake3Builder WithKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != Blake3Core.KeySize)
        {
            throw new ArgumentException(
                $"BLAKE3 key must be exactly {Blake3Core.KeySize} bytes, but was {key.Length} bytes.",
                nameof(key));
        }

        ClearDeriveKeyContext();
        ClearKey();
        this.key = key.ToArray();
        return this;
    }

    /// <summary>
    /// Generates a random 32-byte key and configures BLAKE3 keyed hashing (MAC) mode.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public Blake3Builder WithRandomKey()
    {
        ClearDeriveKeyContext();
        ClearKey();
        key = new byte[Blake3Core.KeySize];
        SecureRandomNumberGenerator.Fill(key);
        return this;
    }

    /// <summary>
    /// Configures BLAKE3 key derivation mode with a UTF-8 context string.
    /// </summary>
    /// <param name="context">
    /// The application-specific context string. Per the BLAKE3 specification, this should be hardcoded,
    /// globally unique, and application-specific.
    /// </param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="context"/> is null.</exception>
    public Blake3Builder WithDeriveKeyContext(string context)
    {
        ArgumentHelper.ThrowIfNull(context);
        ClearKey();
        ClearDeriveKeyContext();
        deriveKeyContext = Encoding.UTF8.GetBytes(context);
        return this;
    }

    /// <summary>
    /// Configures BLAKE3 key derivation mode with UTF-8 encoded context bytes.
    /// </summary>
    /// <param name="context">The UTF-8 encoded application-specific context bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public Blake3Builder WithDeriveKeyContext(ReadOnlySpan<byte> context)
    {
        ClearKey();
        ClearDeriveKeyContext();
        deriveKeyContext = context.ToArray();
        return this;
    }

    /// <summary>
    /// Computes the BLAKE3 output for the given input data.
    /// </summary>
    /// <param name="input">The input data (or key material in derive-key mode).</param>
    /// <returns>The computed BLAKE3 output bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the builder has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="input"/> is null.</exception>
    public byte[] ComputeHash(byte[] input)
    {
        ArgumentHelper.ThrowIfNull(input);
        return ComputeHash(input.AsSpan());
    }

    /// <summary>
    /// Computes the BLAKE3 output for the given input span.
    /// </summary>
    /// <param name="input">The input data (or key material in derive-key mode).</param>
    /// <returns>The computed BLAKE3 output bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the builder has been disposed.</exception>
    public byte[] ComputeHash(ReadOnlySpan<byte> input)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        securityPolicy.ValidateHash("BLAKE3");

        if (key != null)
        {
            return Blake3Core.HashKeyed(key, input, outputLength);
        }

        if (deriveKeyContext != null)
        {
            return Blake3Core.DeriveKey(deriveKeyContext, input, outputLength);
        }

        return Blake3Core.Hash(input, outputLength);
    }

    /// <summary>
    /// Attempts to compute the BLAKE3 output directly into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data (or key material in derive-key mode).</param>
    /// <param name="destination">The buffer to receive the output bytes.</param>
    /// <param name="bytesWritten">
    /// When this method returns, contains the number of bytes written to <paramref name="destination"/>,
    /// or <c>0</c> if <paramref name="destination"/> is shorter than the configured output length.
    /// </param>
    /// <returns>
    /// <see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.
    /// </returns>
    /// <exception cref="ObjectDisposedException">Thrown if the builder has been disposed.</exception>
    public bool TryComputeHash(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        securityPolicy.ValidateHash("BLAKE3");

        if (key != null)
        {
            return Blake3Core.TryHashKeyed(key, data, destination, outputLength, out bytesWritten);
        }

        if (deriveKeyContext != null)
        {
            return Blake3Core.TryDeriveKey(deriveKeyContext, data, destination, outputLength, out bytesWritten);
        }

        return Blake3Core.TryHash(data, destination, outputLength, out bytesWritten);
    }

    /// <summary>
    /// Gets a copy of the key configured for keyed mode, or <see langword="null"/> if not in keyed mode.
    /// </summary>
    /// <returns>A copy of the 32-byte key, or <see langword="null"/>.</returns>
    public byte[]? GetKey()
    {
        return key != null ? [.. key] : null;
    }

    private void ClearKey()
    {
        if (key != null)
        {
            SecureMemoryOperations.SecureClear(key);
            key = null;
        }
    }

    private void ClearDeriveKeyContext()
    {
        if (deriveKeyContext != null)
        {
            SecureMemoryOperations.SecureClear(deriveKeyContext);
            deriveKeyContext = null;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            ClearKey();
            ClearDeriveKeyContext();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
