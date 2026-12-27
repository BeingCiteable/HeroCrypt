#if NETSTANDARD2_0
using System.Buffers;
#endif
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed25519;

/// <summary>
/// RFC 8032 Ed25519 digital signature implementation.
/// </summary>
/// <remarks>
/// <para>
/// Ed25519 is an elliptic curve digital signature algorithm using Curve25519.
/// It provides high security (128-bit security level), fast signing and verification,
/// and small key/signature sizes.
/// </para>
/// <para>
/// This is a pure managed implementation based on the TweetNaCl reference.
/// </para>
/// </remarks>
internal sealed class Ed25519Core
{
    private static readonly Ed25519Impl SharedImpl = new();

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a Ed25519Core with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public Ed25519Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Size of Ed25519 signatures in bytes (64 bytes as per RFC 8032)
    /// </summary>
    public const int SIGNATURE_SIZE = 64;

    /// <summary>
    /// Size of Ed25519 public keys in bytes (32 bytes as per RFC 8032)
    /// </summary>
    public const int PUBLIC_KEY_SIZE = 32;

    /// <summary>
    /// Size of Ed25519 private keys (seeds) in bytes (32 bytes as per RFC 8032)
    /// </summary>
    public const int PRIVATE_KEY_SIZE = 32;

    /// <summary>
    /// Size of expanded Ed25519 private keys (seed || publicKey) in bytes (64 bytes)
    /// </summary>
    public const int EXPANDED_PRIVATE_KEY_SIZE = 64;

    /// <summary>
    /// Size of canonical RFC 8410 DER SubjectPublicKeyInfo for Ed25519 in bytes (44 bytes)
    /// </summary>
    public const int SPKI_PUBLIC_KEY_SIZE = 44;

    /// <summary>
    /// Size of canonical RFC 8410 DER PKCS#8 PrivateKeyInfo for Ed25519 in bytes (48 bytes)
    /// </summary>
    public const int PKCS8_PRIVATE_KEY_SIZE = 48;

    // RFC 8410 §4 SubjectPublicKeyInfo prefix: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING (33 bytes, 0 unused) }
    private static readonly byte[] SpkiPrefix =
    [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    ];

    // RFC 8410 §7 PKCS#8 PrivateKeyInfo prefix: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING (32) } }
    private static readonly byte[] Pkcs8Prefix =
    [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    ];

    // OID 1.3.101.112 (id-Ed25519) content bytes
    private static readonly byte[] Ed25519OidBytes = [0x2B, 0x65, 0x70];

    /// <summary>
    /// Generates a new Ed25519 key pair
    /// </summary>
    /// <returns>A tuple containing the private key (seed) and public key</returns>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("ED25519");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(privateKey);

        var publicKey = DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derives the public key from a private key (32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8).
    /// For 64-byte expanded keys, only the first 32 bytes (seed) are used.
    /// </summary>
    /// <param name="privateKey">The private key (32-byte seed, 64-byte expanded, or RFC 8410 DER PKCS#8).</param>
    /// <returns>The corresponding public key (32 bytes)</returns>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>
    /// Statelessly derives the public key from a private key using the current security policy.
    /// </summary>
    internal static byte[] DerivePublicKeyStateless(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>
    /// Signs a message using the private key (32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8).
    /// For 64-byte expanded keys, only the first 32 bytes (seed) are used.
    /// </summary>
    /// <param name="message">The message to sign</param>
    /// <param name="privateKey">The private key (32-byte seed, 64-byte expanded, or RFC 8410 DER PKCS#8).</param>
    /// <returns>The signature (64 bytes)</returns>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        return SignCore(message, privateKey);
    }

    /// <summary>
    /// Statelessly signs a message using the current security policy without allocating <see cref="Ed25519Core"/> or <see cref="Ed25519Impl"/>.
    /// </summary>
    internal static byte[] SignStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return SignCore(message, privateKey);
    }

    /// <summary>
    /// Verifies a signature against a message using the public key (32-byte raw or 44-byte RFC 8410 DER SPKI).
    /// Throws <see cref="ArgumentException"/> or <see cref="KeyFormatException"/> on invalid public key format
    /// or non-canonical public key encoding; returns <c>false</c> for invalid signatures.
    /// </summary>
    /// <param name="message">The message that was signed</param>
    /// <param name="signature">The signature to verify (64 bytes)</param>
    /// <param name="publicKey">The public key (32-byte raw or 44-byte RFC 8410 DER SPKI)</param>
    /// <returns>True if the signature is valid, false otherwise</returns>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        policy.ValidateSignature("ED25519");
        return VerifyCore(message, signature, publicKey);
    }

    /// <summary>
    /// Statelessly verifies a signature using the current security policy without allocating <see cref="Ed25519Core"/> or <see cref="Ed25519Impl"/>.
    /// </summary>
    internal static bool VerifyStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return VerifyCore(message, signature, publicKey);
    }

    /// <summary>
    /// Validates an Ed25519 public key format and canonical point encoding using the current security policy.
    /// </summary>
    internal static void ValidatePublicKeyStateless(ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        Span<byte> rawPublicKey = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractPublicKey(publicKey, rawPublicKey);
            if (!SharedImpl.IsCanonicalPublicKey(rawPublicKey))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.NonCanonicalPoint,
                    "Ed25519 public key is not a canonical point encoding.");
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
        }
    }

    private static byte[] DerivePublicKeyCore(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            return SharedImpl.DerivePublicKey(seed);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static byte[] SignCore(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            return SharedImpl.Sign(message, seed);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static bool VerifyCore(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        Span<byte> rawPublicKey = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractPublicKey(publicKey, rawPublicKey);
            if (!SharedImpl.IsCanonicalPublicKey(rawPublicKey))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.NonCanonicalPoint,
                    "Ed25519 public key is not a canonical point encoding.");
            }

            if (signature.Length != SIGNATURE_SIZE)
            {
                throw new ArgumentException("Signature must be 64 bytes", nameof(signature));
            }

            return SharedImpl.Verify(message, signature, rawPublicKey);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
        }
    }

    /// <summary>
    /// Exports an Ed25519 private key in canonical 48-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
    /// <param name="privateKey">32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 48-byte RFC 8410 DER PKCS#8 private key.</returns>
    public static byte[] ExportPkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            var pkcs8 = new byte[PKCS8_PRIVATE_KEY_SIZE];
            Pkcs8Prefix.CopyTo(pkcs8, 0);
            seed.CopyTo(pkcs8.AsSpan(Pkcs8Prefix.Length));
            return pkcs8;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Exports an Ed25519 private key in 64-byte expanded format (<c>seed || publicKey</c>).
    /// The public key suffix is always freshly derived from the seed.
    /// </summary>
    /// <param name="privateKey">32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8 key.</param>
    /// <returns>The 64-byte expanded private key.</returns>
    public static byte[] ExportExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        byte[] pub = [];
        try
        {
            ExtractSeed(privateKey, seed);
            pub = SharedImpl.DerivePublicKey(seed);
            var expanded = new byte[EXPANDED_PRIVATE_KEY_SIZE];
            seed.CopyTo(expanded);
            pub.CopyTo(expanded, PRIVATE_KEY_SIZE);
            return expanded;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(pub);
        }
    }

    /// <summary>
    /// Exports an Ed25519 public key in canonical 44-byte RFC 8410 DER SubjectPublicKeyInfo format.
    /// </summary>
    /// <param name="publicKey">32-byte raw public key or 44-byte RFC 8410 DER SPKI.</param>
    /// <returns>The 44-byte RFC 8410 DER SubjectPublicKeyInfo.</returns>
    public static byte[] ExportSubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
    {
        Span<byte> raw = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractPublicKey(publicKey, raw);
            if (!SharedImpl.IsCanonicalPublicKey(raw))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.NonCanonicalPoint,
                    "Ed25519 public key is not a canonical point encoding.");
            }

            var spki = new byte[SPKI_PUBLIC_KEY_SIZE];
            SpkiPrefix.CopyTo(spki, 0);
            raw.CopyTo(spki.AsSpan(SpkiPrefix.Length));
            return spki;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(raw);
        }
    }

    /// <summary>
    /// Strictly extracts the 32-byte Ed25519 seed from a 32-byte raw seed, 64-byte expanded key
    /// (ignoring the suffix bytes), or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </summary>
    internal static void ExtractSeed(ReadOnlySpan<byte> privateKey, Span<byte> seedDestination)
    {
        if (seedDestination.Length != PRIVATE_KEY_SIZE)
        {
            throw new ArgumentException("Seed destination must be 32 bytes.", nameof(seedDestination));
        }

        if (privateKey.Length == PRIVATE_KEY_SIZE)
        {
            privateKey.CopyTo(seedDestination);
            return;
        }

        if (privateKey.Length == EXPANDED_PRIVATE_KEY_SIZE)
        {
            // SECURITY: ALWAYS re-derive exclusively from the first 32 bytes (seed);
            // never trust or read the trailing 32 bytes.
            privateKey[..PRIVATE_KEY_SIZE].CopyTo(seedDestination);
            return;
        }

        if (privateKey.Length > 0 && privateKey[0] == 0x30)
        {
            ParseRfc8410Pkcs8PrivateKey(privateKey, seedDestination);
            return;
        }

        throw new ArgumentException(
            $"Ed25519 private key must be a 32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8 key (got {privateKey.Length} bytes).",
            nameof(privateKey));
    }

    /// <summary>
    /// Strictly extracts the 32-byte raw Ed25519 public key from a 32-byte raw key or
    /// canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    internal static void ExtractPublicKey(ReadOnlySpan<byte> publicKey, Span<byte> rawDestination)
    {
        if (rawDestination.Length != PUBLIC_KEY_SIZE)
        {
            throw new ArgumentException("Public key destination must be 32 bytes.", nameof(rawDestination));
        }

        if (publicKey.Length == PUBLIC_KEY_SIZE)
        {
            publicKey.CopyTo(rawDestination);
            return;
        }

        if (publicKey.Length == SPKI_PUBLIC_KEY_SIZE)
        {
            if (!publicKey[..SpkiPrefix.Length].SequenceEqual(SpkiPrefix))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "Invalid RFC 8410 Ed25519 SubjectPublicKeyInfo prefix, OID, or parameters.");
            }

            publicKey.Slice(SpkiPrefix.Length, PUBLIC_KEY_SIZE).CopyTo(rawDestination);
            return;
        }

        if (publicKey.Length > 0 && publicKey[0] == 0x30)
        {
            int outerOffset = 0;
            if (TryReadDerTlv(publicKey, ref outerOffset, 0x30, out _) && outerOffset < publicKey.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    $"RFC 8410 Ed25519 SubjectPublicKeyInfo contains trailing bytes ({publicKey.Length} bytes; expected {SPKI_PUBLIC_KEY_SIZE} bytes).");
            }

            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"Invalid RFC 8410 Ed25519 SubjectPublicKeyInfo length ({publicKey.Length} bytes; expected {SPKI_PUBLIC_KEY_SIZE} bytes with no trailing data).");
        }

        throw new ArgumentException(
            $"Ed25519 public key must be 32 raw bytes or a 44-byte RFC 8410 DER SubjectPublicKeyInfo (got {publicKey.Length} bytes).",
            nameof(publicKey));
    }

    private static void ParseRfc8410Pkcs8PrivateKey(ReadOnlySpan<byte> der, Span<byte> seedDestination)
    {
        int outerOffset = 0;
        if (!TryReadDerTlv(der, ref outerOffset, 0x30, out var pkiContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RFC 8410 Ed25519 PKCS#8 DER encoding.");
        }

        if (outerOffset != der.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "RFC 8410 Ed25519 PKCS#8 DER encoding contains trailing bytes.");
        }

        int offset = 0;
        // version INTEGER ::= 0
        if (!TryReadDerTlv(pkiContent, ref offset, 0x02, out var version) || version.Length != 1 || version[0] != 0x00)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RFC 8410 Ed25519 PKCS#8 version (expected 0).");
        }

        // algorithmIdentifier SEQUENCE { OID 1.3.101.112 } (parameters MUST be absent)
        if (!TryReadDerTlv(pkiContent, ref offset, 0x30, out var algIdContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Missing or invalid AlgorithmIdentifier in RFC 8410 Ed25519 PKCS#8 key.");
        }

        int algOffset = 0;
        if (!TryReadDerTlv(algIdContent, ref algOffset, 0x06, out var oid) ||
            !oid.SequenceEqual(Ed25519OidBytes) ||
            algOffset != algIdContent.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid Ed25519 OID or unexpected AlgorithmIdentifier parameters (RFC 8410 requires absent parameters).");
        }

        // privateKey OCTET STRING wrapping CurvePrivateKey OCTET STRING (exact 32 bytes)
        if (!TryReadDerTlv(pkiContent, ref offset, 0x04, out var wrappedKey))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid privateKey OCTET STRING in RFC 8410 Ed25519 PKCS#8 key.");
        }

        if (offset != pkiContent.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "RFC 8410 Ed25519 PKCS#8 PrivateKeyInfo contains trailing bytes.");
        }

        int innerOffset = 0;
        if (!TryReadDerTlv(wrappedKey, ref innerOffset, 0x04, out var rawSeed) ||
            rawSeed.Length != PRIVATE_KEY_SIZE)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid nested CurvePrivateKey OCTET STRING (expected exact 32 bytes).");
        }

        if (innerOffset != wrappedKey.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "Nested CurvePrivateKey OCTET STRING contains trailing bytes.");
        }

        rawSeed.CopyTo(seedDestination);
    }

    private static bool TryReadDerTlv(ReadOnlySpan<byte> input, ref int offset, byte expectedTag, out ReadOnlySpan<byte> content)
    {
        content = default;
        if (offset >= input.Length || input[offset] != expectedTag)
        {
            return false;
        }

        offset++;
        if (offset >= input.Length)
        {
            return false;
        }

        int len = input[offset++];
        if ((len & 0x80) != 0)
        {
            int numLenBytes = len & 0x7F;
            if (numLenBytes == 0 || numLenBytes > 4 || offset + numLenBytes > input.Length)
            {
                return false;
            }

            if (input[offset] == 0x00)
            {
                return false;
            }

            len = 0;
            for (int i = 0; i < numLenBytes; i++)
            {
                len = (len << 8) | input[offset++];
            }

            if (len < 128)
            {
                return false;
            }
        }

        if (len < 0 || offset + len > input.Length)
        {
            return false;
        }

        content = input.Slice(offset, len);
        offset += len;
        return true;
    }
}

/// <summary>
/// Ed25519 implementation based on TweetNaCl reference implementation.
/// Uses 64-bit limb representation for field elements.
/// </summary>
internal sealed partial class Ed25519Impl
{
    // Static readonly constants for Ed25519 curve (avoid allocation on every call)
    private static readonly long[] GfDConst =
    [
        0x78a3, 0x1359, 0x4dca, 0x75eb,
        0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7,
        0xfe73, 0x2b6f, 0x6cee, 0x5203
    ];

    private static readonly long[] GfD2Const =
    [
        0xf159, 0x26b2, 0x9b94, 0xebd6,
        0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e,
        0xfce7, 0x56df, 0xd9dc, 0x2406
    ];

    private static readonly long[] GfXConst =
    [
        0xd51a, 0x8f25, 0x2d60, 0xc956,
        0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
        0x53fe, 0xcd6e, 0x36d3, 0x2169
    ];

    private static readonly long[] GfYConst =
    [
        0x6658, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666
    ];

    private static readonly long[] GfIConst =
    [
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee,
        0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
        0xdf0b, 0x4fc1, 0x2480, 0x2b83
    ];

    // The group order L (as bytes)
    private static readonly byte[] L =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    /// <summary>
    /// Derives a public key from the given seed using Ed25519 curve operations.
    /// </summary>
    /// <param name="seed">The 32-byte seed to derive the public key from.</param>
    /// <returns>The 32-byte public key.</returns>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> seed)
    {
        Span<byte> h = stackalloc byte[64];
        long[][] p = [];
        try
        {
            Sha512(seed, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            p = NewXEdPoint();
            Scalarbase(p, h);
            var pk = new byte[32];
            Pack(pk, p);
            return pk;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            ClearXEdPoint(p);
        }
    }

    /// <summary>
    /// Signs a message using the Ed25519 signature algorithm without copying the message buffer.
    /// </summary>
    /// <param name="m">The message to sign.</param>
    /// <param name="sk">The 32-byte secret key (seed).</param>
    /// <returns>The 64-byte signature.</returns>
    public byte[] Sign(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sk)
    {
        Span<byte> h = stackalloc byte[64];
        Span<byte> pk = stackalloc byte[32];
        Span<byte> r = stackalloc byte[64];
        Span<byte> hram = stackalloc byte[64];
        long[][] p = [];
        long[] x = [];
        try
        {
            Sha512(sk, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            // Derive public key A = aB
            p = NewXEdPoint();
            Scalarbase(p, h);
            Pack(pk, p);

            // r = H(h[32..64] || m)
            Sha512(h[32..], m, r);
            Reduce(r);

            // R = rB
            Scalarbase(p, r);
            var sig = new byte[64];
            Pack(sig, p);

            // k = H(R || A || m)
            Sha512(sig.AsSpan(0, 32), pk, m, hram);
            Reduce(hram);

            // S = r + k*a
            x = new long[64];
            for (var i = 0; i < 32; i++)
            {
                x[i] = r[i];
            }

            for (var i = 0; i < 32; i++)
            {
                for (var j = 0; j < 32; j++)
                {
                    x[i + j] += (long)hram[i] * h[j];
                }
            }

            ModL(sig, 32, x);
            return sig;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(pk);
            SecureMemoryOperations.SecureClear(r);
            SecureMemoryOperations.SecureClear(hram);
            ClearLongArray(x);
            ClearXEdPoint(p);
        }
    }

    /// <summary>
    /// Validates that a 32-byte Ed25519 public key uses canonical <c>y &lt; p</c> encoding,
    /// lies on the curve, and does not use a non-canonical sign-bit-1 encoding of <c>x == 0</c>.
    /// </summary>
    internal bool IsCanonicalPublicKey(ReadOnlySpan<byte> pk)
    {
        if (pk.Length != 32 || !XEdCanonical(pk, signBit: true))
        {
            return false;
        }

        Span<byte> xBytes = stackalloc byte[32];
        long[][] q = [];
        try
        {
            q = NewXEdPoint();
            if (!Unpackneg(q, pk))
            {
                return false;
            }

            Pack25519(xBytes, q[0]);
            if ((pk[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(xBytes);
            ClearXEdPoint(q);
        }
    }

    /// <summary>
    /// Verifies an Ed25519 signature with strict RFC 8032 canonical checks
    /// and small-order rejection for both the public key and R point, without copying the message buffer.
    /// </summary>
    /// <param name="m">The original message.</param>
    /// <param name="sm">The 64-byte signature to verify.</param>
    /// <param name="pk">The 32-byte public key.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    public bool Verify(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sm, ReadOnlySpan<byte> pk)
    {
        if (pk.Length != 32 || sm.Length != 64)
        {
            return false;
        }

        // Enforce canonical y < p encodings for both A and R, and canonical 0 <= S < L.
        var rSpan = sm[..32];
        var sSpan = sm.Slice(32, 32);
        if (!XEdCanonical(pk, signBit: true) || !XEdCanonical(rSpan, signBit: true) || !IsScalarLessThanL(sSpan))
        {
            return false;
        }

        Span<byte> t = stackalloc byte[32];
        Span<byte> xBytes = stackalloc byte[32];
        Span<byte> h = stackalloc byte[64];
        long[][] p = [];
        long[][] q = [];
        long[][] rPoint = [];

        try
        {
            p = NewXEdPoint();
            q = NewXEdPoint();
            rPoint = NewXEdPoint();

            if (!Unpackneg(q, pk) || !Unpackneg(rPoint, rSpan))
            {
                return false;
            }

            // Reject non-canonical sign-bit=1 encodings of points with x == 0.
            Pack25519(xBytes, q[0]);
            if ((pk[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            Pack25519(xBytes, rPoint[0]);
            if ((rSpan[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            // Reject small-order public keys A (q holds -A, same order) and R points (8*P == O).
            if (IsSmallOrder(q) || IsSmallOrder(rPoint))
            {
                return false;
            }

            // k = H(R || A || m) incrementally without allocating a combined message buffer.
            Sha512(rSpan, pk, m, h);
            Reduce(h);

            Scalarmult(p, q, h);
            Scalarbase(q, sSpan);
            Add(p, q);
            Pack(t, p);

            return SecureMemoryOperations.ConstantTimeEquals(rSpan, t);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(xBytes);
            SecureMemoryOperations.SecureClear(h);
            ClearXEdPoint(p);
            ClearXEdPoint(q);
            ClearXEdPoint(rPoint);
        }
    }

    private static bool IsScalarLessThanL(ReadOnlySpan<byte> s)
    {
        for (var i = 31; i >= 0; i--)
        {
            if (s[i] < L[i])
            {
                return true;
            }
            if (s[i] > L[i])
            {
                return false;
            }
        }
        return false;
    }

    private static bool IsAllZero32(ReadOnlySpan<byte> bytes)
    {
        var acc = 0;
        for (var i = 0; i < 32; i++)
        {
            acc |= bytes[i];
        }
        return acc == 0;
    }

    private bool IsSmallOrder(long[][] point)
    {
        long[][] doubled = [];
        try
        {
            doubled = NewXEdPoint();
            for (var i = 0; i < 4; i++)
            {
                Set25519(doubled[i], point[i]);
            }

            // Compute 8*P; if it equals the neutral element (0, 1) (x == 0 && y == z), P has small order.
            Add(doubled, doubled);
            Add(doubled, doubled);
            Add(doubled, doubled);

            return Neq25519(doubled[0], Gf0()) && Neq25519(doubled[1], doubled[2]);
        }
        finally
        {
            ClearXEdPoint(doubled);
        }
    }

    private void Set25519(long[] r, long[] a)
    {
        for (var i = 0; i < 16; i++)
        {
            r[i] = a[i];
        }
    }

    private void Car25519(long[] o)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            var c = o[i] >> 16;
            o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + (i == 15 ? 37 * (c - 1) : 0);
            o[i] -= c << 16;
        }
    }

    private void Sel25519(long[] p, long[] q, int b)
    {
        long c = ~(b - 1);
        for (var i = 0; i < 16; i++)
        {
            var t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private void Pack25519(Span<byte> o, long[] n)
    {
        long[] m = [];
        long[] t = [];
        try
        {
            m = new long[16];
            t = new long[16];

            for (var i = 0; i < 16; i++)
            {
                t[i] = n[i];
            }

            Car25519(t);
            Car25519(t);
            Car25519(t);

            for (var j = 0; j < 2; j++)
            {
                m[0] = t[0] - 0xFFED;
                for (var i = 1; i < 15; i++)
                {
                    m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
                    m[i - 1] &= 0xFFFF;
                }
                m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
                var b = (int)((m[15] >> 16) & 1);
                m[14] &= 0xFFFF;
                Sel25519(t, m, 1 - b);
            }

            for (var i = 0; i < 16; i++)
            {
                o[2 * i] = (byte)(t[i] & 0xFF);
                o[2 * i + 1] = (byte)(t[i] >> 8);
            }

        }
        finally
        {
            ClearLongArray(m);
            ClearLongArray(t);
        }
    }

    private void Unpack25519(long[] o, ReadOnlySpan<byte> n)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = (n[2 * i] & 0xFF) + ((long)(n[2 * i + 1] & 0xFF) << 8);
        }
        o[15] &= 0x7FFF;
    }

    private void A(long[] o, long[] a, long[] b)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = a[i] + b[i];
        }
    }

    private void Z(long[] o, long[] a, long[] b)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = a[i] - b[i];
        }
    }

    private void M(long[] o, long[] a, long[] b)
    {
        long[] t = [];
        try
        {
            t = new long[31];

            for (var i = 0; i < 31; i++)
            {
                t[i] = 0;
            }

            for (var i = 0; i < 16; i++)
            {
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += a[i] * b[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            for (var i = 0; i < 16; i++)
            {
                o[i] = t[i];
            }

            Car25519(o);
            Car25519(o);

        }
        finally
        {
            ClearLongArray(t);
        }
    }

    private void S(long[] o, long[] a)
    {
        M(o, a, a);
    }

    private void Inv25519(long[] o, long[] i)
    {
        long[] c = [];
        try
        {
            c = new long[16];
            for (var a = 0; a < 16; a++)
            {
                c[a] = i[a];
            }

            for (var a = 253; a >= 0; a--)
            {
                S(c, c);
                if (a is not 2 and not 4)
                {
                    M(c, c, i);
                }
            }

            for (var a = 0; a < 16; a++)
            {
                o[a] = c[a];
            }

        }
        finally
        {
            ClearLongArray(c);
        }
    }

    private void Pow2523(long[] o, long[] i)
    {
        long[] c = [];
        try
        {
            c = new long[16];
            for (var a = 0; a < 16; a++)
            {
                c[a] = i[a];
            }

            for (var a = 250; a >= 0; a--)
            {
                S(c, c);
                if (a != 1)
                {
                    M(c, c, i);
                }
            }

            for (var a = 0; a < 16; a++)
            {
                o[a] = c[a];
            }

        }
        finally
        {
            ClearLongArray(c);
        }
    }

    private void Pack(Span<byte> r, long[][] p)
    {
        long[] tx = [];
        long[] ty = [];
        long[] zi = [];
        try
        {
            tx = new long[16];
            ty = new long[16];
            zi = new long[16];

            Inv25519(zi, p[2]);
            M(tx, p[0], zi);
            M(ty, p[1], zi);

            Pack25519(r, ty);
            r[31] ^= (byte)(Par25519(tx) << 7);

        }
        finally
        {
            ClearLongArray(tx);
            ClearLongArray(ty);
            ClearLongArray(zi);
        }
    }

    private int Par25519(long[] a)
    {
        byte[] d = [];
        try
        {
            d = new byte[32];
            Pack25519(d, a);
            return d[0] & 1;

        }
        finally
        {
            ClearArray(d);
        }
    }

    private bool Unpackneg(long[][] r, ReadOnlySpan<byte> p)
    {
        long[] t = [];
        long[] chk = [];
        long[] num = [];
        long[] den = [];
        long[] den2 = [];
        long[] den4 = [];
        long[] den6 = [];
        try
        {
            t = new long[16];
            chk = new long[16];
            num = new long[16];
            den = new long[16];
            den2 = new long[16];
            den4 = new long[16];
            den6 = new long[16];

            Set25519(r[2], Gf1());
            Unpack25519(r[1], p);
            S(num, r[1]);
            M(den, num, GfD());
            Z(num, num, r[2]);
            A(den, r[2], den);

            S(den2, den);
            S(den4, den2);
            M(den6, den4, den2);
            M(t, den6, num);
            M(t, t, den);

            Pow2523(t, t);
            M(t, t, num);
            M(t, t, den);
            M(t, t, den);
            M(r[0], t, den);

            S(chk, r[0]);
            M(chk, chk, den);
            if (!Neq25519(chk, num))
            {
                M(r[0], r[0], GfI());
            }

            S(chk, r[0]);
            M(chk, chk, den);
            if (!Neq25519(chk, num))
            {
                return false;
            }

            if (Par25519(r[0]) == (p[31] >> 7))
            {
                Z(r[0], Gf0(), r[0]);
            }

            M(r[3], r[0], r[1]);
            return true;

        }
        finally
        {
            ClearLongArray(t);
            ClearLongArray(chk);
            ClearLongArray(num);
            ClearLongArray(den);
            ClearLongArray(den2);
            ClearLongArray(den4);
            ClearLongArray(den6);
        }
    }

    private bool Neq25519(long[] a, long[] b)
    {
        byte[] c = [];
        byte[] d = [];
        try
        {
            c = new byte[32];
            d = new byte[32];
            Pack25519(c, a);
            Pack25519(d, b);
            return CryptoVerify32(c, d);

        }
        finally
        {
            ClearArray(c);
            ClearArray(d);
        }
    }

    private void Add(long[][] p, long[][] q)
    {
        long[] a = [];
        long[] b = [];
        long[] c = [];
        long[] d = [];
        long[] e = [];
        long[] f = [];
        long[] g = [];
        long[] h = [];
        long[] t = [];
        try
        {
            a = new long[16];
            b = new long[16];
            c = new long[16];
            d = new long[16];
            e = new long[16];
            f = new long[16];
            g = new long[16];
            h = new long[16];
            t = new long[16];

            Z(a, p[1], p[0]);
            Z(t, q[1], q[0]);
            M(a, a, t);
            A(b, p[0], p[1]);
            A(t, q[0], q[1]);
            M(b, b, t);
            M(c, p[3], q[3]);
            M(c, c, GfD2());
            M(d, p[2], q[2]);
            A(d, d, d);
            Z(e, b, a);
            Z(f, d, c);
            A(g, d, c);
            A(h, b, a);

            M(p[0], e, f);
            M(p[1], h, g);
            M(p[2], g, f);
            M(p[3], e, h);

        }
        finally
        {
            ClearLongArray(a);
            ClearLongArray(b);
            ClearLongArray(c);
            ClearLongArray(d);
            ClearLongArray(e);
            ClearLongArray(f);
            ClearLongArray(g);
            ClearLongArray(h);
            ClearLongArray(t);
        }
    }

    private void Cswap(long[][] p, long[][] q, int b)
    {
        for (var i = 0; i < 4; i++)
        {
            Sel25519(p[i], q[i], b);
        }
    }

    private void Scalarbase(long[][] p, ReadOnlySpan<byte> s)
    {
        long[][] q = [];
        try
        {
            q = new long[4][];
            for (var i = 0; i < 4; i++)
            {
                q[i] = new long[16];
            }

            Set25519(q[0], GfX());
            Set25519(q[1], GfY());
            Set25519(q[2], Gf1());
            M(q[3], GfX(), GfY());

            Scalarmult(p, q, s);

        }
        finally
        {
            ClearXEdPoint(q);
        }
    }

    private void Scalarmult(long[][] p, long[][] q, ReadOnlySpan<byte> s)
    {
        Set25519(p[0], Gf0());
        Set25519(p[1], Gf1());
        Set25519(p[2], Gf1());
        Set25519(p[3], Gf0());

        for (var i = 255; i >= 0; i--)
        {
            var b = (s[i / 8] >> (i & 7)) & 1;
            Cswap(p, q, b);
            Add(q, p);
            Add(p, p);
            Cswap(p, q, b);
        }
    }

    private void ModL(Span<byte> r, int roff, long[] x)
    {
        for (var i = 63; i >= 32; i--)
        {
            long carry = 0;
            for (var j = i - 32; j < i - 12; j++)
            {
                x[j] += carry - 16 * x[i] * L[j - (i - 32)];
                carry = (x[j] + 128) >> 8;
                x[j] -= carry << 8;
            }
            x[i - 12] += carry;
            x[i] = 0;
        }

        long carry2 = 0;
        for (var j = 0; j < 32; j++)
        {
            x[j] += carry2 - (x[31] >> 4) * L[j];
            carry2 = x[j] >> 8;
            x[j] &= 255;
        }

        for (var j = 0; j < 32; j++)
        {
            x[j] -= carry2 * L[j];
        }

        for (var i = 0; i < 32; i++)
        {
            x[i + 1] += x[i] >> 8;
            r[roff + i] = (byte)(x[i] & 255);
        }
    }

    private void Reduce(Span<byte> r)
    {
        long[] x = [];
        try
        {
            x = new long[64];
            for (var i = 0; i < 64; i++)
            {
                x[i] = r[i];
            }
            for (var i = 0; i < 64; i++)
            {
                r[i] = 0;
            }
            ModL(r, 0, x);

        }
        finally
        {
            ClearLongArray(x);
        }
    }

    private long[] Gf0()
    {
        return new long[16];
    }

    private long[] Gf1()
    {
        var gf = new long[16];
        gf[0] = 1;
        return gf;
    }

    private long[] GfD()
    {
        return (long[])GfDConst.Clone();
    }

    private long[] GfD2()
    {
        return (long[])GfD2Const.Clone();
    }

    private long[] GfX()
    {
        return (long[])GfXConst.Clone();
    }

    private long[] GfY()
    {
        return (long[])GfYConst.Clone();
    }

    private long[] GfI()
    {
        return (long[])GfIConst.Clone();
    }

    /// <summary>
    /// Performs constant-time comparison of two 32-byte arrays.
    /// Uses SecureMemoryOperations.ConstantTimeEquals for timing attack resistance.
    /// </summary>
    private bool CryptoVerify32(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        return SecureMemoryOperations.ConstantTimeEquals(x[..32], y[..32]);
    }

    private byte[] Sha512(byte[] m)
    {
#if NETSTANDARD
        using var sha = SHA512.Create();
        return sha.ComputeHash(m);
#else
        return SHA512.HashData(m);
#endif
    }

    private static void Sha512(ReadOnlySpan<byte> data, Span<byte> destination)
    {
#if NETSTANDARD2_0
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        AppendSpan(hasher, data);
        FinishHash(hasher, destination);
#elif NETSTANDARD2_1
        using var sha = SHA512.Create();
        sha.TryComputeHash(data, destination, out _);
#else
        SHA512.HashData(data, destination);
#endif
    }

    private static void Sha512(ReadOnlySpan<byte> part1, ReadOnlySpan<byte> part2, Span<byte> destination)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
#if NETSTANDARD2_0
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        FinishHash(hasher, destination);
#elif NETSTANDARD2_1
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.TryGetHashAndReset(destination, out _);
#else
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.GetHashAndReset(destination);
#endif
    }

    private static void Sha512(
        ReadOnlySpan<byte> part1,
        ReadOnlySpan<byte> part2,
        ReadOnlySpan<byte> part3,
        Span<byte> destination)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
#if NETSTANDARD2_0
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        AppendSpan(hasher, part3);
        FinishHash(hasher, destination);
#elif NETSTANDARD2_1
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.AppendData(part3);
        hasher.TryGetHashAndReset(destination, out _);
#else
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.AppendData(part3);
        hasher.GetHashAndReset(destination);
#endif
    }

#if NETSTANDARD2_0
    private static void AppendSpan(IncrementalHash hasher, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        const int chunkSize = 4096;
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Min(data.Length, chunkSize));
        try
        {
            var offset = 0;
            while (offset < data.Length)
            {
                var toCopy = Math.Min(buffer.Length, data.Length - offset);
                data.Slice(offset, toCopy).CopyTo(buffer);
                hasher.AppendData(buffer, 0, toCopy);
                offset += toCopy;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void FinishHash(IncrementalHash hasher, Span<byte> destination)
    {
        var hash = hasher.GetHashAndReset();
        try
        {
            hash.CopyTo(destination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hash);
        }
    }
#endif

    private void ClearArray(byte[] a)
    {
        SecureMemoryOperations.SecureClear(a.AsSpan());
    }

    private void ClearLongArray(long[] a)
    {
        SecureMemoryOperations.SecureClear(a.AsSpan());
    }
}
