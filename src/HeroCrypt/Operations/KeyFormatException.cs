using System.Security.Cryptography;

namespace HeroCrypt.Operations;

/// <summary>
/// Categorizes why a cryptographic key failed format, encoding, or security policy validation.
/// </summary>
public enum KeyValidationFailureReason
{
    /// <summary>
    /// The key encoding is malformed, truncated, uses an unexpected algorithm OID,
    /// specifies explicit elliptic curve parameters instead of a named NIST curve OID,
    /// or violates the required ASN.1 DER structure.
    /// </summary>
    /// <remarks>
    /// Explicit EC curve parameters (an ASN.1 <c>SEQUENCE</c> of domain parameters in
    /// <c>AlgorithmIdentifier</c> or SEC1 <c>[0] parameters</c>) intentionally map to
    /// <see cref="MalformedEncoding"/> rather than <see cref="CurveMismatch"/> because
    /// HeroCrypt strictly requires named NIST curve OIDs (P-256, P-384, or P-521).
    /// </remarks>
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
    /// An elliptic curve point uses a non-canonical or invalid encoding (for example, an Ed25519 point with
    /// <c>y &gt;= p</c> or <c>x == 0</c> with sign bit 1, a compressed/hybrid ECDSA point, the all-zero point
    /// <c>(0, 0)</c>, coordinates <c>&gt;= p</c>, or an affine point that does not satisfy the NIST curve equation).
    /// </summary>
    NonCanonicalPoint
}

/// <summary>
/// Exception thrown when a cryptographic key fails strict format, DER encoding, or security validation.
/// </summary>
/// <remarks>
/// Derives from <see cref="CryptographicException"/> so existing callers catching
/// <see cref="CryptographicException"/> remain compatible while callers that need structured error
/// handling can inspect <see cref="FailureReason"/>, <see cref="ActualKeySizeBits"/>, and
/// <see cref="ExpectedKeySizeBits"/> without parsing exception messages.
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
    /// Initializes a new instance of the <see cref="KeyFormatException"/> class with structured key-size metadata.
    /// </summary>
    /// <param name="failureReason">The structured reason describing why key validation failed.</param>
    /// <param name="message">The error message explaining the validation failure.</param>
    /// <param name="actualKeySizeBits">The actual key or curve size in bits observed in the input, if known.</param>
    /// <param name="expectedKeySizeBits">The expected or minimum required key or curve size in bits, if applicable.</param>
    /// <param name="innerException">The optional exception that caused the current exception.</param>
    public KeyFormatException(
        KeyValidationFailureReason failureReason,
        string message,
        int? actualKeySizeBits,
        int? expectedKeySizeBits,
        Exception? innerException = null)
        : base(message, innerException)
    {
        FailureReason = failureReason;
        ActualKeySizeBits = actualKeySizeBits;
        ExpectedKeySizeBits = expectedKeySizeBits;
    }

    /// <summary>
    /// Gets the structured reason why the key failed validation.
    /// </summary>
    public KeyValidationFailureReason FailureReason { get; }

    /// <summary>
    /// Gets the actual key or curve size in bits observed in the rejected key, when known
    /// (for example, <c>1024</c> for a weak RSA key or <c>384</c> for a P-384 key supplied where P-256 was expected).
    /// </summary>
    public int? ActualKeySizeBits { get; }

    /// <summary>
    /// Gets the expected or minimum required key or curve size in bits, when applicable
    /// (for example, <c>2048</c> for RSA minimum key size or <c>256</c> when P-256 was expected).
    /// </summary>
    public int? ExpectedKeySizeBits { get; }
}
