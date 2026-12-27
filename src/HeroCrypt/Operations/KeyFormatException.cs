using System.Security.Cryptography;

namespace HeroCrypt.Operations;

/// <summary>
/// Categorizes why a cryptographic key failed format, encoding, or security policy validation.
/// </summary>
public enum KeyValidationFailureReason
{
    /// <summary>
    /// The key encoding is malformed, truncated, uses an unexpected algorithm OID,
    /// includes explicit curve parameters, or violates the required ASN.1 DER structure.
    /// </summary>
    MalformedEncoding,

    /// <summary>
    /// The key buffer contains unexpected trailing bytes after the canonical ASN.1 DER structure.
    /// </summary>
    TrailingBytes,

    /// <summary>
    /// The key size is below the minimum required security threshold (for example, an RSA modulus below 2048 bits).
    /// </summary>
    WeakKeySize,

    /// <summary>
    /// The elliptic curve OID or key size encoded in the key does not match the expected curve.
    /// </summary>
    CurveMismatch,

    /// <summary>
    /// An elliptic curve point uses a non-canonical encoding (for example, an Ed25519 point with
    /// <c>y &gt;= p</c> or <c>x == 0</c> with sign bit 1, or a compressed/hybrid ECDSA point).
    /// </summary>
    NonCanonicalPoint
}

/// <summary>
/// Exception thrown when a cryptographic key fails strict format, DER encoding, or security validation.
/// </summary>
/// <remarks>
/// Derives from <see cref="CryptographicException"/> so existing callers catching
/// <see cref="CryptographicException"/> remain compatible while callers that need structured error
/// handling can inspect <see cref="FailureReason"/> without parsing exception messages.
/// </remarks>
public sealed class KeyFormatException : CryptographicException
{
    /// <summary>
    /// Initializes a new instance of the <see cref="KeyFormatException"/> class with a specific failure reason and message.
    /// </summary>
    /// <param name="failureReason">The structured reason describing why key validation failed.</param>
    /// <param name="message">The error message explaining the validation failure.</param>
    public KeyFormatException(KeyValidationFailureReason failureReason, string message)
        : base(message)
    {
        FailureReason = failureReason;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyFormatException"/> class with a specific failure reason, message, and inner exception.
    /// </summary>
    /// <param name="failureReason">The structured reason describing why key validation failed.</param>
    /// <param name="message">The error message explaining the validation failure.</param>
    /// <param name="innerException">The exception that caused the current exception.</param>
    public KeyFormatException(KeyValidationFailureReason failureReason, string message, Exception? innerException)
        : base(message, innerException)
    {
        FailureReason = failureReason;
    }

    /// <summary>
    /// Gets the structured reason why the key failed validation.
    /// </summary>
    public KeyValidationFailureReason FailureReason { get; }
}
