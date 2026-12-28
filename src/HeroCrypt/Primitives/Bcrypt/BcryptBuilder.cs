using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Bcrypt;

/// <summary>
/// Fluent builder for OpenBSD bcrypt password hashing and verification operations.
/// </summary>
/// <example>
/// <code>
/// // Hash a password with default $2b$ version and random 16-byte salt
/// using var builder = BcryptBuilder.Create()
///     .WithPassword("correct horse battery staple")
///     .WithCost(12);
/// string mcfHash = builder.Hash();
///
/// // Verify a password against a stored MCF hash ($2a$, $2b$, or $2y$)
/// bool isValid = BcryptBuilder.Verify("correct horse battery staple", mcfHash);
/// </code>
/// </example>
public sealed class BcryptBuilder : IDisposable
{
    private byte[]? password;
    private byte[]? salt;
    private int cost = BcryptCore.DefaultCost;
    private BcryptVersion version = BcryptVersion.V2b;
    private SecurityPolicyOptions? securityPolicy;
    private bool disposed;

    private BcryptBuilder(SecurityPolicyOptions? policy = null)
    {
        securityPolicy = policy;
    }

    /// <summary>
    /// Creates a new bcrypt builder instance.
    /// </summary>
    /// <returns>A new builder instance.</returns>
    public static BcryptBuilder Create() => new();

    /// <summary>
    /// Creates a new bcrypt builder instance with an explicit security policy.
    /// </summary>
    /// <param name="policy">The security policy to enforce.</param>
    /// <returns>A new builder instance.</returns>
    public static BcryptBuilder Create(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfNull(policy);
        return new BcryptBuilder(policy);
    }

    /// <summary>
    /// Sets the security policy for bcrypt operations.
    /// </summary>
    /// <param name="policy">The security policy to enforce.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfNull(policy);
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Sets the password bytes to hash or verify.
    /// Passwords longer than 72 bytes are truncated to 72 bytes per the OpenBSD bcrypt specification.
    /// </summary>
    /// <param name="password">The password bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithPassword(byte[] password)
    {
        ArgumentHelper.ThrowIfNull(password);
        return WithPassword(password.AsSpan());
    }

    /// <summary>
    /// Sets the password bytes to hash or verify.
    /// Passwords longer than 72 bytes are truncated to 72 bytes per the OpenBSD bcrypt specification.
    /// </summary>
    /// <param name="password">The password bytes.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithPassword(ReadOnlySpan<byte> password)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearPassword();
        this.password = password.ToArray();
        return this;
    }

    /// <summary>
    /// Sets the password as a UTF-8 encoded string.
    /// UTF-8 encodings longer than 72 bytes are truncated to 72 bytes per the OpenBSD bcrypt specification.
    /// </summary>
    /// <param name="password">The password string.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithPassword(string password)
    {
        ArgumentHelper.ThrowIfNull(password);
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearPassword();
        this.password = Encoding.UTF8.GetBytes(password);
        return this;
    }

    /// <summary>
    /// Sets the exact 16-byte salt.
    /// </summary>
    /// <param name="salt">The 16-byte salt.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithSalt(byte[] salt)
    {
        ArgumentHelper.ThrowIfNull(salt);
        return WithSalt(salt.AsSpan());
    }

    /// <summary>
    /// Sets the exact 16-byte salt.
    /// </summary>
    /// <param name="salt">The 16-byte salt.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithSalt(ReadOnlySpan<byte> salt)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (salt.Length != BcryptCore.SaltSize)
        {
            throw new ArgumentException($"Salt must be exactly {BcryptCore.SaltSize} bytes, but was {salt.Length} bytes.", nameof(salt));
        }

        ClearSalt();
        this.salt = salt.ToArray();
        return this;
    }

    /// <summary>
    /// Generates and sets a cryptographically secure random 16-byte salt.
    /// </summary>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithRandomSalt()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ClearSalt();
        salt = BcryptCore.GenerateRandomSalt();
        return this;
    }

    /// <summary>
    /// Sets the logarithmic cost factor (4–31; default: 10).
    /// </summary>
    /// <param name="cost">The cost factor (number of Eksblowfish rounds is <c>2^cost</c>).</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithCost(int cost)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (cost < BcryptCore.MinCost || cost > BcryptCore.MaxCost)
        {
            throw new ArgumentOutOfRangeException(
                nameof(cost),
                cost,
                $"Cost factor must be between {BcryptCore.MinCost} and {BcryptCore.MaxCost}.");
        }

        this.cost = cost;
        return this;
    }

    /// <summary>
    /// Sets the Modular Crypt Format (MCF) version identifier (default: <see cref="BcryptVersion.V2b"/>).
    /// </summary>
    /// <param name="version">The bcrypt version identifier.</param>
    /// <returns>The builder instance for method chaining.</returns>
    public BcryptBuilder WithVersion(BcryptVersion version)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (version is not BcryptVersion.V2b and not BcryptVersion.V2a and not BcryptVersion.V2y)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, "Unsupported bcrypt version.");
        }

        this.version = version;
        return this;
    }

    /// <summary>
    /// Gets a copy of the configured 16-byte salt.
    /// </summary>
    /// <returns>A copy of the 16-byte salt.</returns>
    public byte[] GetSalt()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        if (salt == null)
        {
            throw new InvalidOperationException("Salt has not been set. Use WithSalt() or WithRandomSalt() first.");
        }

        return [.. salt];
    }

    /// <summary>
    /// Computes the 60-character bcrypt Modular Crypt Format (MCF) hash string.
    /// If no salt has been configured, a random 16-byte salt is automatically generated.
    /// </summary>
    /// <returns>The 60-character MCF hash string (e.g. <c>$2b$10$...</c>).</returns>
    public string Hash()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePassword();

        salt ??= BcryptCore.GenerateRandomSalt();
        var core = new BcryptCore(SecurityPolicy.GetEffective(securityPolicy));
        return core.Hash(password!, salt, cost, version);
    }

    /// <summary>
    /// Computes the raw 23-byte bcrypt digest for the configured password, salt, and cost factor.
    /// </summary>
    /// <returns>The 23-byte raw bcrypt digest.</returns>
    public byte[] DeriveKey()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ValidatePassword();
        ValidateSalt();

        var core = new BcryptCore(SecurityPolicy.GetEffective(securityPolicy));
        return core.ComputeRawHash(password!, salt!, cost);
    }

    /// <summary>
    /// Verifies the configured password against a stored bcrypt MCF hash (<c>$2a$</c>, <c>$2b$</c>, or <c>$2y$</c>) in constant time.
    /// </summary>
    /// <param name="mcfHash">The stored 60-character bcrypt MCF hash string.</param>
    /// <returns><see langword="true"/> if the password matches; otherwise <see langword="false"/>.</returns>
    public bool Verify(string mcfHash)
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
        ArgumentHelper.ThrowIfNull(mcfHash);
        ValidatePassword();

        var core = new BcryptCore(SecurityPolicy.GetEffective(securityPolicy));
        return core.Verify(password!, mcfHash);
    }

    /// <summary>
    /// Verifies a UTF-8 password string against a stored bcrypt MCF hash (<c>$2a$</c>, <c>$2b$</c>, or <c>$2y$</c>) in constant time.
    /// </summary>
    /// <param name="password">The password string to verify.</param>
    /// <param name="mcfHash">The stored 60-character bcrypt MCF hash string.</param>
    /// <param name="policy">Optional security policy; defaults to <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if the password matches; otherwise <see langword="false"/>.</returns>
    public static bool Verify(string password, string mcfHash, SecurityPolicyOptions? policy = null)
    {
        var core = new BcryptCore(policy);
        return core.Verify(password, mcfHash);
    }

    /// <summary>
    /// Verifies password bytes against a stored bcrypt MCF hash (<c>$2a$</c>, <c>$2b$</c>, or <c>$2y$</c>) in constant time.
    /// </summary>
    /// <param name="password">The password bytes to verify.</param>
    /// <param name="mcfHash">The stored 60-character bcrypt MCF hash string.</param>
    /// <param name="policy">Optional security policy; defaults to <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if the password matches; otherwise <see langword="false"/>.</returns>
    public static bool Verify(ReadOnlySpan<byte> password, string mcfHash, SecurityPolicyOptions? policy = null)
    {
        var core = new BcryptCore(policy);
        return core.Verify(password, mcfHash);
    }

    private void ValidatePassword()
    {
        if (password == null)
        {
            throw new InvalidOperationException("Password has not been set. Use WithPassword() first.");
        }
    }

    private void ValidateSalt()
    {
        if (salt == null)
        {
            throw new InvalidOperationException("Salt has not been set. Use WithSalt() or WithRandomSalt() first.");
        }
    }

    private void ClearPassword()
    {
        if (password != null)
        {
            SecureMemoryOperations.SecureClear(password);
            password = null;
        }
    }

    private void ClearSalt()
    {
        if (salt != null)
        {
            SecureMemoryOperations.SecureClear(salt);
            salt = null;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            ClearPassword();
            ClearSalt();
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}
