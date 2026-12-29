using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed448;

/// <summary>
/// RFC 8032 §5.2 Ed448 digital signature implementation on Edwards448-Goldilocks.
/// </summary>
/// <remarks>
/// <para>
/// Implements pure Ed448 (with optional 0–255 byte context) over the untwisted Edwards curve
/// <c>x^2 + y^2 = 1 - 39081 * x^2 * y^2</c> modulo <c>p = 2^448 - 2^224 - 1</c> using the
/// zero-allocation managed <see cref="KeccakCore"/> SHAKE256 sponge across all target frameworks.
/// </para>
/// <para>
/// Supports 57-byte raw private seeds, 114-byte expanded private keys, 57-byte raw public keys,
/// and canonical RFC 8410 DER PKCS#8 / SPKI encodings (OID <c>1.3.101.113</c>).
/// </para>
/// </remarks>
internal sealed class Ed448Core
{
    private static readonly Ed448Impl SharedImpl = new();

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes an <see cref="Ed448Core"/> with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public Ed448Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>Size of Ed448 signatures in bytes (114 bytes per RFC 8032).</summary>
    public const int SIGNATURE_SIZE = 114;

    /// <summary>Size of Ed448 public keys in bytes (57 bytes per RFC 8032).</summary>
    public const int PUBLIC_KEY_SIZE = 57;

    /// <summary>Size of Ed448 private key seeds in bytes (57 bytes per RFC 8032).</summary>
    public const int PRIVATE_KEY_SIZE = 57;

    /// <summary>Size of expanded Ed448 private keys (<c>seed || publicKey</c>) in bytes (114 bytes).</summary>
    public const int EXPANDED_PRIVATE_KEY_SIZE = 114;

    /// <summary>Size of canonical RFC 8410 DER SubjectPublicKeyInfo for Ed448 in bytes (69 bytes).</summary>
    public const int SPKI_PUBLIC_KEY_SIZE = 69;

    /// <summary>Size of canonical RFC 8410 DER PKCS#8 PrivateKeyInfo for Ed448 in bytes (73 bytes).</summary>
    public const int PKCS8_PRIVATE_KEY_SIZE = 73;

    /// <summary>Maximum allowed Ed448 context length in bytes (255 bytes per RFC 8032).</summary>
    public const int MAX_CONTEXT_SIZE = 255;

    // RFC 8410 §4 SubjectPublicKeyInfo prefix: SEQUENCE { SEQUENCE { OID 1.3.101.113 }, BIT STRING (58 bytes, 0 unused) }
    private static readonly byte[] SpkiPrefix =
    [
        0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71, 0x03, 0x3A, 0x00
    ];

    // RFC 8410 §7 PKCS#8 PrivateKeyInfo prefix: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.113 }, OCTET STRING { OCTET STRING (57) } }
    private static readonly byte[] Pkcs8Prefix =
    [
        0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71, 0x04, 0x3B, 0x04, 0x39
    ];

    // OID 1.3.101.113 (id-Ed448) content bytes
    private static readonly byte[] Ed448OidBytes = [0x2B, 0x65, 0x71];

    /// <summary>
    /// Generates a new Ed448 key pair.
    /// </summary>
    /// <returns>A tuple containing the 57-byte private key seed and the 57-byte public key.</returns>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("ED448");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        SecureRandomNumberGenerator.Fill(privateKey);

        var publicKey = DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derives the 57-byte public key from a private key (57-byte seed, 114-byte expanded key, or RFC 8410 DER PKCS#8).
    /// </summary>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED448");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>
    /// Statelessly derives the public key from a private key using the current security policy.
    /// </summary>
    internal static byte[] DerivePublicKeyStateless(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>
    /// Statelessly derives the 57-byte Ed448 public key into a caller-provided buffer without heap allocations.
    /// </summary>
    internal static bool TryDerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            if (publicKey.Length < PUBLIC_KEY_SIZE)
            {
                return false;
            }

            SharedImpl.DerivePublicKey(seed, publicKey[..PUBLIC_KEY_SIZE]);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Signs a message using the private key and optional context (0–255 bytes).
    /// </summary>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context = default)
    {
        policy.ValidateSignature("ED448");
        return SignCore(message, privateKey, context);
    }

    /// <summary>
    /// Statelessly signs a message using the current security policy.
    /// </summary>
    internal static byte[] SignStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context = default)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return SignCore(message, privateKey, context);
    }

    /// <summary>
    /// Statelessly signs a message into a caller-provided 114-byte buffer without heap allocations.
    /// </summary>
    internal static bool TrySign(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> privateKey,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        ValidateContext(context);

        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            if (signature.Length < SIGNATURE_SIZE)
            {
                return false;
            }

            SharedImpl.Sign(message, seed, context, signature[..SIGNATURE_SIZE]);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Verifies an Ed448 signature against a message, optional context, and public key (57-byte raw or 69-byte RFC 8410 DER SPKI).
    /// </summary>
    public bool Verify(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> context = default)
    {
        policy.ValidateSignature("ED448");
        return VerifyCore(message, signature, publicKey, context);
    }

    /// <summary>
    /// Statelessly verifies an Ed448 signature using the current security policy.
    /// </summary>
    internal static bool VerifyStateless(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> context = default)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return VerifyCore(message, signature, publicKey, context);
    }

    /// <summary>
    /// Validates an Ed448 public key format and canonical point encoding using the current security policy.
    /// </summary>
    internal static void ValidatePublicKeyStateless(ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        Span<byte> rawPublicKey = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractPublicKey(publicKey, rawPublicKey);
            if (!SharedImpl.IsCanonicalPublicKey(rawPublicKey))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.NonCanonicalPoint,
                    "Ed448 public key is not a canonical point encoding.");
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
        }
    }

    /// <summary>
    /// Exports an Ed448 private key in canonical 73-byte RFC 8410 DER PKCS#8 format.
    /// </summary>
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
    /// Exports an Ed448 private key in 114-byte expanded format (<c>seed || publicKey</c>).
    /// </summary>
    public static byte[] ExportExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        Span<byte> pub = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            SharedImpl.DerivePublicKey(seed, pub);
            var expanded = new byte[EXPANDED_PRIVATE_KEY_SIZE];
            seed.CopyTo(expanded);
            pub.CopyTo(expanded.AsSpan(PRIVATE_KEY_SIZE));
            return expanded;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(pub);
        }
    }

    /// <summary>
    /// Exports an Ed448 public key in canonical 69-byte RFC 8410 DER SubjectPublicKeyInfo format.
    /// </summary>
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
                    "Ed448 public key is not a canonical point encoding.");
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
    /// Strictly extracts the 57-byte Ed448 seed from a 57-byte raw seed, 114-byte expanded key,
    /// or canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </summary>
    internal static void ExtractSeed(ReadOnlySpan<byte> privateKey, Span<byte> seedDestination)
    {
        if (seedDestination.Length != PRIVATE_KEY_SIZE)
        {
            throw new ArgumentException($"Seed destination must be {PRIVATE_KEY_SIZE} bytes.", nameof(seedDestination));
        }

        if (privateKey.Length == PRIVATE_KEY_SIZE)
        {
            privateKey.CopyTo(seedDestination);
            return;
        }

        if (privateKey.Length == EXPANDED_PRIVATE_KEY_SIZE)
        {
            // SECURITY: Always derive exclusively from the first 57 bytes (seed).
            privateKey[..PRIVATE_KEY_SIZE].CopyTo(seedDestination);
            return;
        }

        if (privateKey.Length > 0 && privateKey[0] == 0x30)
        {
            ParseRfc8410Pkcs8PrivateKey(privateKey, seedDestination);
            return;
        }

        throw new ArgumentException(
            $"Ed448 private key must be a {PRIVATE_KEY_SIZE}-byte seed, {EXPANDED_PRIVATE_KEY_SIZE}-byte expanded key, or RFC 8410 DER PKCS#8 key (got {privateKey.Length} bytes).",
            nameof(privateKey));
    }

    /// <summary>
    /// Strictly extracts the 57-byte raw Ed448 public key from a 57-byte raw key or
    /// canonical 69-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    internal static void ExtractPublicKey(ReadOnlySpan<byte> publicKey, Span<byte> rawDestination)
    {
        if (rawDestination.Length != PUBLIC_KEY_SIZE)
        {
            throw new ArgumentException($"Public key destination must be {PUBLIC_KEY_SIZE} bytes.", nameof(rawDestination));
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
                    "Invalid RFC 8410 Ed448 SubjectPublicKeyInfo prefix, OID, or parameters.");
            }

            publicKey.Slice(SpkiPrefix.Length, PUBLIC_KEY_SIZE).CopyTo(rawDestination);
            return;
        }

        if (publicKey.Length > 0 && publicKey[0] == 0x30)
        {
            var outerOffset = 0;
            if (TryReadDerTlv(publicKey, ref outerOffset, 0x30, out _) && outerOffset < publicKey.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    $"RFC 8410 Ed448 SubjectPublicKeyInfo contains trailing bytes ({publicKey.Length} bytes; expected {SPKI_PUBLIC_KEY_SIZE} bytes).");
            }

            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"Invalid RFC 8410 Ed448 SubjectPublicKeyInfo length ({publicKey.Length} bytes; expected {SPKI_PUBLIC_KEY_SIZE} bytes with no trailing data).");
        }

        throw new ArgumentException(
            $"Ed448 public key must be {PUBLIC_KEY_SIZE} raw bytes or a {SPKI_PUBLIC_KEY_SIZE}-byte RFC 8410 DER SubjectPublicKeyInfo (got {publicKey.Length} bytes).",
            nameof(publicKey));
    }

    internal static void ValidateContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > MAX_CONTEXT_SIZE)
        {
            throw new ArgumentException($"Ed448 context must be at most {MAX_CONTEXT_SIZE} bytes (got {context.Length} bytes).", nameof(context));
        }
    }

    private static byte[] DerivePublicKeyCore(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            var pk = new byte[PUBLIC_KEY_SIZE];
            SharedImpl.DerivePublicKey(seed, pk);
            return pk;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static byte[] SignCore(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context)
    {
        ValidateContext(context);
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            var sig = new byte[SIGNATURE_SIZE];
            SharedImpl.Sign(message, seed, context, sig);
            return sig;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static bool VerifyCore(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> context)
    {
        ValidateContext(context);
        Span<byte> rawPublicKey = stackalloc byte[PUBLIC_KEY_SIZE];
        try
        {
            ExtractPublicKey(publicKey, rawPublicKey);
            return SharedImpl.VerifyStrict(message, signature, rawPublicKey, context);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
        }
    }

    private static void ParseRfc8410Pkcs8PrivateKey(ReadOnlySpan<byte> der, Span<byte> seedDestination)
    {
        var outerOffset = 0;
        if (!TryReadDerTlv(der, ref outerOffset, 0x30, out var pkiContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RFC 8410 Ed448 PKCS#8 DER encoding.");
        }

        if (outerOffset != der.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "RFC 8410 Ed448 PKCS#8 DER encoding contains trailing bytes.");
        }

        var offset = 0;
        if (!TryReadDerTlv(pkiContent, ref offset, 0x02, out var version) || version.Length != 1 || version[0] != 0x00)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RFC 8410 Ed448 PKCS#8 version (expected 0).");
        }

        if (!TryReadDerTlv(pkiContent, ref offset, 0x30, out var algIdContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Missing or invalid AlgorithmIdentifier in RFC 8410 Ed448 PKCS#8 key.");
        }

        var algOffset = 0;
        if (!TryReadDerTlv(algIdContent, ref algOffset, 0x06, out var oid) ||
            !oid.SequenceEqual(Ed448OidBytes) ||
            algOffset != algIdContent.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid Ed448 OID or unexpected AlgorithmIdentifier parameters (RFC 8410 requires absent parameters).");
        }

        if (!TryReadDerTlv(pkiContent, ref offset, 0x04, out var wrappedKey))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid privateKey OCTET STRING in RFC 8410 Ed448 PKCS#8 key.");
        }

        if (offset != pkiContent.Length)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "RFC 8410 Ed448 PKCS#8 PrivateKeyInfo contains trailing bytes.");
        }

        var innerOffset = 0;
        if (!TryReadDerTlv(wrappedKey, ref innerOffset, 0x04, out var rawSeed) ||
            rawSeed.Length != PRIVATE_KEY_SIZE)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"Invalid nested CurvePrivateKey OCTET STRING (expected exact {PRIVATE_KEY_SIZE} bytes).");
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
            var numLenBytes = len & 0x7F;
            if (numLenBytes == 0 || numLenBytes > 4 || offset + numLenBytes > input.Length)
            {
                return false;
            }

            if (input[offset] == 0x00)
            {
                return false;
            }

            len = 0;
            for (var i = 0; i < numLenBytes; i++)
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
/// Pure-managed RFC 8032 §5.2 Ed448 arithmetic over Edwards448-Goldilocks (<c>p = 2^448 - 2^224 - 1</c>)
/// using 16 x 28-bit field limbs and 14 x 32-bit scalar limbs with zero heap allocations.
/// </summary>
internal sealed class Ed448Impl
{
    private const ulong Mask28 = 0x0FFFFFFFUL;
    private const ulong AbsD = 39081UL;

    // ASCII "SigEd448" prefix for dom4(0, context)
    private static readonly byte[] Dom4Prefix = [0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38];

    // Group order L = 2^446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d (14 little-endian uint32s)
    private static readonly uint[] ScalarL =
    [
        0xab5844f3U, 0x2378c292U, 0x8dc58f55U, 0x216cc272U,
        0xaed63690U, 0xc44edb49U, 0x7cca23e9U, 0xffffffffU,
        0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
        0xffffffffU, 0x3fffffffU
    ];

    // ell = 2^446 - L = 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d (7 little-endian uint32s)
    private static readonly uint[] ScalarEll =
    [
        0x54a7bb0dU, 0xdc873d6dU, 0x723a70aaU, 0xde933d8dU,
        0x5129c96fU, 0x3bb124b6U, 0x8335dc16U
    ];

    // Field prime p = 2^448 - 2^224 - 1 as 56 little-endian bytes
    private static readonly byte[] PrimeBytes = CreatePrimeBytes();

    // Base point B = (Bx, By) in 16 x 28-bit limbs (RFC 8032 §5.2)
    private static readonly Fe448 BaseX = new(
        0x70cc05eUL, 0x26a82bcUL, 0x0938e26UL, 0x80e18b0UL,
        0x511433bUL, 0xf72ab66UL, 0x412ae1aUL, 0xa3d3a46UL,
        0xa6de324UL, 0x0f1767eUL, 0x4657047UL, 0x36da9e1UL,
        0x5a622bfUL, 0xed221d1UL, 0x66bed0dUL, 0x4f1970cUL);

    private static readonly Fe448 BaseY = new(
        0x230fa14UL, 0x08795bfUL, 0x7c8ad98UL, 0x132c4edUL,
        0x9c4fdbdUL, 0x1ce67c3UL, 0x73ad3ffUL, 0x05a0c2dUL,
        0x7789c1eUL, 0xa398408UL, 0xa73736cUL, 0xc7624beUL,
        0x03756c9UL, 0x2488762UL, 0x16eb6bcUL, 0x693f467UL);

    private static readonly Fe448 FeZero = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    private static readonly Fe448 FeOne = new(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    [StructLayout(LayoutKind.Sequential)]
    private struct Fe448
    {
        internal ulong V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15;

        internal Fe448(
            ulong v0, ulong v1, ulong v2, ulong v3,
            ulong v4, ulong v5, ulong v6, ulong v7,
            ulong v8, ulong v9, ulong v10, ulong v11,
            ulong v12, ulong v13, ulong v14, ulong v15)
        {
            V0 = v0; V1 = v1; V2 = v2; V3 = v3;
            V4 = v4; V5 = v5; V6 = v6; V7 = v7;
            V8 = v8; V9 = v9; V10 = v10; V11 = v11;
            V12 = v12; V13 = v13; V14 = v14; V15 = v15;
        }

        internal readonly void CopyTo(Span<ulong> destination)
        {
            destination[0] = V0; destination[1] = V1; destination[2] = V2; destination[3] = V3;
            destination[4] = V4; destination[5] = V5; destination[6] = V6; destination[7] = V7;
            destination[8] = V8; destination[9] = V9; destination[10] = V10; destination[11] = V11;
            destination[12] = V12; destination[13] = V13; destination[14] = V14; destination[15] = V15;
        }

        internal static Fe448 FromSpan(ReadOnlySpan<ulong> s) => new(
            s[0], s[1], s[2], s[3],
            s[4], s[5], s[6], s[7],
            s[8], s[9], s[10], s[11],
            s[12], s[13], s[14], s[15]);

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref V0, 0); Volatile.Write(ref V1, 0); Volatile.Write(ref V2, 0); Volatile.Write(ref V3, 0);
            Volatile.Write(ref V4, 0); Volatile.Write(ref V5, 0); Volatile.Write(ref V6, 0); Volatile.Write(ref V7, 0);
            Volatile.Write(ref V8, 0); Volatile.Write(ref V9, 0); Volatile.Write(ref V10, 0); Volatile.Write(ref V11, 0);
            Volatile.Write(ref V12, 0); Volatile.Write(ref V13, 0); Volatile.Write(ref V14, 0); Volatile.Write(ref V15, 0);
            Thread.MemoryBarrier();
        }
    }

    private struct Point3
    {
        internal Fe448 X;
        internal Fe448 Y;
        internal Fe448 Z;

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            X.Clear();
            Y.Clear();
            Z.Clear();
        }
    }

    /// <summary>
    /// Derives the 57-byte Ed448 public key from a 57-byte seed.
    /// </summary>
    public void DerivePublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
    {
        Span<byte> h = stackalloc byte[114];
        Span<uint> sScalar = stackalloc uint[14];
        Point3 pub = default;
        try
        {
            KeccakCore.Shake256(seed, h);
            ClampSecretScalar(h[..57]);
            BytesToScalar14(h[..57], sScalar);

            ScalarMultBase(out pub, sScalar);
            EncodePoint(in pub, publicKey);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(sScalar);
            pub.Clear();
        }
    }

    /// <summary>
    /// Signs a message using Ed448 (RFC 8032 §5.2.6) into a 114-byte signature buffer.
    /// </summary>
    public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> context, Span<byte> signature)
    {
        Span<byte> h = stackalloc byte[114];
        Span<byte> pk = stackalloc byte[57];
        Span<byte> rDigest = stackalloc byte[114];
        Span<byte> kDigest = stackalloc byte[114];
        Span<uint> sScalar = stackalloc uint[14];
        Span<uint> rScalar = stackalloc uint[14];
        Span<uint> kScalar = stackalloc uint[14];
        Span<uint> sigS = stackalloc uint[14];
        Span<uint> prod = stackalloc uint[29];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        Point3 point = default;

        try
        {
            // 1. h = SHAKE256(seed, 114), clamp first 57 bytes -> s, second 57 bytes -> prefix
            KeccakCore.Shake256(seed, h);
            ClampSecretScalar(h[..57]);
            BytesToScalar14(h[..57], sScalar);

            // Derive public key A = [s]B
            ScalarMultBase(out point, sScalar);
            EncodePoint(in point, pk);

            // 2. r = SHAKE256(dom4(0, context) || prefix || M, 114) mod L
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(h.Slice(57, 57));
            sponge.Absorb(message);
            sponge.Squeeze(rDigest);
            sponge.Clear();

            ReduceDigest114ModL(rDigest, rScalar);

            // 3. R = [r]B, encode into sig[0..57]
            ScalarMultBase(out point, rScalar);
            EncodePoint(in point, signature[..57]);

            // 4. k = SHAKE256(dom4(0, context) || enc(R) || enc(A) || M, 114) mod L
            sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(signature[..57]);
            sponge.Absorb(pk);
            sponge.Absorb(message);
            sponge.Squeeze(kDigest);
            sponge.Clear();

            ReduceDigest114ModL(kDigest, kScalar);

            // 5. S = (r + k * s) mod L
            MultiplyAdd14(kScalar, sScalar, rScalar, prod);
            Reduce29ModL(prod, sigS);

            Scalar14ToBytes57(sigS, signature.Slice(57, 57));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(pk);
            SecureMemoryOperations.SecureClear(rDigest);
            SecureMemoryOperations.SecureClear(kDigest);
            SecureMemoryOperations.SecureClear(sScalar);
            SecureMemoryOperations.SecureClear(rScalar);
            SecureMemoryOperations.SecureClear(kScalar);
            SecureMemoryOperations.SecureClear(sigS);
            SecureMemoryOperations.SecureClear(prod);
            SecureMemoryOperations.SecureClear(spongeState);
            point.Clear();
        }
    }

    /// <summary>
    /// Validates that a 57-byte Ed448 public key is canonically encoded (<c>y &lt; p</c>,
    /// unused bits in byte 56 are zero, lies on curve, and rejects non-canonical <c>x == 0</c> with sign bit 1).
    /// </summary>
    public bool IsCanonicalPublicKey(ReadOnlySpan<byte> pk)
    {
        Point3 p = default;
        try
        {
            return DecodePoint(pk, out p);
        }
        finally
        {
            p.Clear();
        }
    }

    /// <summary>
    /// Verifies an Ed448 signature with strict RFC 8032 §5.2.7 canonical point decoding
    /// (decoding the public key once, throwing <see cref="KeyFormatException"/> if non-canonical,
    /// <see cref="ArgumentException"/> if signature length is wrong),
    /// <c>0 &lt;= S &lt; L</c> anti-malleability, and small-order point rejection.
    /// </summary>
    public bool VerifyStrict(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> context)
    {
        Point3 pointA = default;
        try
        {
            if (pk.Length != Ed448Core.PUBLIC_KEY_SIZE || !DecodePoint(pk, out pointA))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.NonCanonicalPoint,
                    "Ed448 public key is not a canonical point encoding.");
            }

            if (signature.Length != Ed448Core.SIGNATURE_SIZE)
            {
                throw new ArgumentException($"Signature must be {Ed448Core.SIGNATURE_SIZE} bytes", nameof(signature));
            }

            return VerifyDecoded(message, signature, pk, in pointA, context);
        }
        finally
        {
            pointA.Clear();
        }
    }

    /// <summary>
    /// Verifies an Ed448 signature with strict RFC 8032 §5.2.7 canonical point decoding,
    /// <c>0 &lt;= S &lt; L</c> anti-malleability, and small-order point rejection.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> context)
    {
        if (pk.Length != 57 || signature.Length != 114)
        {
            return false;
        }

        Point3 pointA = default;
        try
        {
            if (!DecodePoint(pk, out pointA))
            {
                return false;
            }

            return VerifyDecoded(message, signature, pk, in pointA, context);
        }
        finally
        {
            pointA.Clear();
        }
    }

    private static bool VerifyDecoded(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> pk,
        in Point3 pointA,
        ReadOnlySpan<byte> context)
    {
        var rSpan = signature[..57];
        var sSpan = signature.Slice(57, 57);

        // Enforce canonical 0 <= S < L (anti-malleability)
        if (!IsCanonicalScalar(sSpan))
        {
            return false;
        }

        Span<byte> kDigest = stackalloc byte[114];
        Span<byte> checkR = stackalloc byte[57];
        Span<uint> sScalar = stackalloc uint[14];
        Span<uint> kScalar = stackalloc uint[14];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        Point3 pointR = default;
        Point3 negA = default;
        Point3 sb = default;
        Point3 kNegA = default;

        try
        {
            if (!DecodePoint(rSpan, out pointR))
            {
                return false;
            }

            // Reject small-order public key A and signature point R (4*P == O)
            if (IsSmallOrder(in pointA) || IsSmallOrder(in pointR))
            {
                return false;
            }

            // k = SHAKE256(dom4(0, context) || R || A || M, 114) mod L
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(rSpan);
            sponge.Absorb(pk);
            sponge.Absorb(message);
            sponge.Squeeze(kDigest);
            sponge.Clear();

            ReduceDigest114ModL(kDigest, kScalar);
            BytesToScalar14(sSpan, sScalar);

            // Check [S]B + [k](-A) == R
            NegatePoint(in pointA, out negA);
            ScalarMultBase(out sb, sScalar);
            ScalarMult(out kNegA, in negA, kScalar);
            PointAdd(ref sb, in kNegA);
            EncodePoint(in sb, checkR);

            return SecureMemoryOperations.ConstantTimeEquals(rSpan, checkR);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(kDigest);
            SecureMemoryOperations.SecureClear(checkR);
            SecureMemoryOperations.SecureClear(sScalar);
            SecureMemoryOperations.SecureClear(kScalar);
            SecureMemoryOperations.SecureClear(spongeState);
            pointR.Clear();
            negA.Clear();
            sb.Clear();
            kNegA.Clear();
        }
    }

    private static void AbsorbDom4(ref KeccakCore.KeccakStackSponge sponge, ReadOnlySpan<byte> context)
    {
        sponge.Absorb(Dom4Prefix);
        sponge.AbsorbByte(0x00); // phflag = 0 for pure Ed448
        sponge.AbsorbByte((byte)context.Length);
        if (!context.IsEmpty)
        {
            sponge.Absorb(context);
        }
    }

    private static void ClampSecretScalar(Span<byte> h)
    {
        h[0] &= 0xFC;
        h[55] |= 0x80;
        h[56] = 0x00;
    }

    private static bool IsSmallOrder(in Point3 point)
    {
        Point3 doubled = point;
        Fe448 diff = default;
        try
        {
            // Ed448 cofactor is 4: compute 4*P; if affine (0, 1) (X == 0 and Y == Z), P has small order.
            PointDouble(ref doubled);
            PointDouble(ref doubled);

            FeSub(out diff, in doubled.Y, in doubled.Z);
            return FeIsZero(in doubled.X) && FeIsZero(in diff);
        }
        finally
        {
            doubled.Clear();
            diff.Clear();
        }
    }

    private static void NegatePoint(in Point3 p, out Point3 neg)
    {
        FeSub(out neg.X, in FeZero, in p.X);
        neg.Y = p.Y;
        neg.Z = p.Z;
    }

    private static void EncodePoint(in Point3 p, Span<byte> output)
    {
        Fe448 zInv = default;
        Fe448 x = default;
        Fe448 y = default;
        Span<byte> xBytes = stackalloc byte[56];
        try
        {
            FeInvert(out zInv, in p.Z);
            FeMul(out x, in p.X, in zInv);
            FeMul(out y, in p.Y, in zInv);

            FeToBytes(in y, output[..56]);
            FeToBytes(in x, xBytes);
            output[56] = (byte)((xBytes[0] & 1) << 7);
        }
        finally
        {
            zInv.Clear();
            x.Clear();
            y.Clear();
            SecureMemoryOperations.SecureClear(xBytes);
        }
    }

    private static bool DecodePoint(ReadOnlySpan<byte> encoded, out Point3 point)
    {
        point = default;
        if (encoded.Length != 57)
        {
            return false;
        }

        // Bits 0..6 of byte 56 must be zero
        if ((encoded[56] & 0x7F) != 0)
        {
            return false;
        }

        // Enforce strict canonical y < p
        if (!IsCanonicalFieldBytes(encoded[..56]))
        {
            return false;
        }

        var xSign = (encoded[56] >> 7) & 1;

        Fe448 y = default;
        Fe448 y2 = default;
        Fe448 u = default;
        Fe448 dy2 = default;
        Fe448 v = default;
        Fe448 uv = default;
        Fe448 v2 = default;
        Fe448 uv3 = default;
        Fe448 pow = default;
        Fe448 x = default;
        Fe448 x2 = default;
        Fe448 vx2 = default;
        Fe448 check = default;
        Span<byte> xBytes = stackalloc byte[56];

        try
        {
            FeFromBytes(encoded[..56], out y);

            // Curve: x^2 + y^2 = 1 + d*x^2*y^2  =>  x^2 = (y^2 - 1) / (d*y^2 - 1)
            // With d = -39081: u = y^2 - 1, v = -39081*y^2 - 1 = -(39081*y^2 + 1)
            // Using equivalent negation: u = 1 - y^2, v = 39081*y^2 + 1 (same ratio u/v!)
            FeSqr(out y2, in y);
            FeSub(out u, in FeOne, in y2);
            FeMul39081(out dy2, in y2);
            FeAdd(out v, in dy2, in FeOne);

            // Candidate square root for p = 3 (mod 4): x = (u * v) * (u * v^3)^((p - 3) / 4)
            FeMul(out uv, in u, in v);
            FeSqr(out v2, in v);
            FeMul(out uv3, in uv, in v2);
            FePowPMinus3Div4(out pow, in uv3);
            FeMul(out x, in uv, in pow);

            // Verify v * x^2 == u (mod p)
            FeSqr(out x2, in x);
            FeMul(out vx2, in v, in x2);
            FeSub(out check, in vx2, in u);
            if (!FeIsZero(in check))
            {
                return false;
            }

            FeToBytes(in x, xBytes);
            var isZeroX = IsAllZero(xBytes);

            // RFC 8032 §5.2.3: if x == 0 and sign bit == 1, decoding MUST fail
            if (isZeroX && xSign == 1)
            {
                return false;
            }

            if ((xBytes[0] & 1) != xSign)
            {
                FeSub(out x, in FeZero, in x);
            }

            point.X = x;
            point.Y = y;
            point.Z = FeOne;
            return true;
        }
        finally
        {
            y.Clear(); y2.Clear(); u.Clear(); dy2.Clear(); v.Clear();
            uv.Clear(); v2.Clear(); uv3.Clear(); pow.Clear();
            x.Clear(); x2.Clear(); vx2.Clear(); check.Clear();
            SecureMemoryOperations.SecureClear(xBytes);
        }
    }

    private static void ScalarMultBase(out Point3 result, ReadOnlySpan<uint> scalar14)
    {
        Point3 basePoint = new()
        {
            X = BaseX,
            Y = BaseY,
            Z = FeOne
        };
        try
        {
            ScalarMult(out result, in basePoint, scalar14);
        }
        finally
        {
            basePoint.Clear();
        }
    }

    /// <summary>
    /// Constant-time 448-bit Montgomery-ladder-style scalar multiplication on untwisted Edwards448.
    /// </summary>
    private static void ScalarMult(out Point3 r0, in Point3 point, ReadOnlySpan<uint> scalar14)
    {
        r0 = new Point3 { X = FeZero, Y = FeOne, Z = FeOne };
        Point3 r1 = point;
        try
        {
            for (var i = 447; i >= 0; i--)
            {
                var bit = (int)((scalar14[i >> 5] >> (i & 31)) & 1U);
                PointCswap(ref r0, ref r1, bit);
                PointAdd(ref r1, in r0);
                PointDouble(ref r0);
                PointCswap(ref r0, ref r1, bit);
            }
        }
        finally
        {
            r1.Clear();
        }
    }

    /// <summary>
    /// Unified complete projective point addition on untwisted Edwards curve (<c>a = 1, d = -39081</c>, RFC 8032 §5.2.4).
    /// </summary>
    private static void PointAdd(ref Point3 p, in Point3 q)
    {
        Fe448 a = default;
        Fe448 b = default;
        Fe448 c = default;
        Fe448 d = default;
        Fe448 cd = default;
        Fe448 negE = default;
        Fe448 f = default;
        Fe448 g = default;
        Fe448 pxpy = default;
        Fe448 qxqy = default;
        Fe448 h = default;
        Fe448 t1 = default;
        Fe448 t2 = default;
        Fe448 af = default;
        Fe448 ag = default;

        try
        {
            FeMul(out a, in p.Z, in q.Z);
            FeSqr(out b, in a);
            FeMul(out c, in p.X, in q.X);
            FeMul(out d, in p.Y, in q.Y);
            FeMul(out cd, in c, in d);
            // E = d * C * D = -39081 * C * D => negE = -E = 39081 * C * D
            FeMul39081(out negE, in cd);
            // F = B - E = B + negE, G = B + E = B - negE
            FeAdd(out f, in b, in negE);
            FeSub(out g, in b, in negE);

            FeAdd(out pxpy, in p.X, in p.Y);
            FeAdd(out qxqy, in q.X, in q.Y);
            FeMul(out h, in pxpy, in qxqy);

            // H - C - D
            FeSub(out t1, in h, in c);
            FeSub(out t1, in t1, in d);
            // D - C
            FeSub(out t2, in d, in c);

            FeMul(out af, in a, in f);
            FeMul(out ag, in a, in g);

            FeMul(out p.X, in af, in t1);
            FeMul(out p.Y, in ag, in t2);
            FeMul(out p.Z, in f, in g);
        }
        finally
        {
            a.Clear(); b.Clear(); c.Clear(); d.Clear(); cd.Clear();
            negE.Clear(); f.Clear(); g.Clear(); pxpy.Clear(); qxqy.Clear();
            h.Clear(); t1.Clear(); t2.Clear(); af.Clear(); ag.Clear();
        }
    }

    /// <summary>
    /// Projective point doubling on untwisted Edwards curve (<c>a = 1</c>, RFC 8032 §5.2.4).
    /// </summary>
    private static void PointDouble(ref Point3 p)
    {
        Fe448 xpy = default;
        Fe448 b = default;
        Fe448 c = default;
        Fe448 d = default;
        Fe448 e = default;
        Fe448 h = default;
        Fe448 h2 = default;
        Fe448 j = default;
        Fe448 bMinusE = default;
        Fe448 cMinusD = default;

        try
        {
            FeAdd(out xpy, in p.X, in p.Y);
            FeSqr(out b, in xpy);
            FeSqr(out c, in p.X);
            FeSqr(out d, in p.Y);
            FeAdd(out e, in c, in d);
            FeSqr(out h, in p.Z);
            FeAdd(out h2, in h, in h);
            FeSub(out j, in e, in h2);

            FeSub(out bMinusE, in b, in e);
            FeSub(out cMinusD, in c, in d);

            FeMul(out p.X, in bMinusE, in j);
            FeMul(out p.Y, in e, in cMinusD);
            FeMul(out p.Z, in e, in j);
        }
        finally
        {
            xpy.Clear(); b.Clear(); c.Clear(); d.Clear(); e.Clear();
            h.Clear(); h2.Clear(); j.Clear(); bMinusE.Clear(); cMinusD.Clear();
        }
    }

    private static void PointCswap(ref Point3 p, ref Point3 q, int swap)
    {
        var mask = unchecked(0UL - (ulong)(swap & 1));
        FeCswap(ref p.X, ref q.X, mask);
        FeCswap(ref p.Y, ref q.Y, mask);
        FeCswap(ref p.Z, ref q.Z, mask);
    }

    private static void FeCswap(ref Fe448 a, ref Fe448 b, ulong mask)
    {
        ulong t;
        t = mask & (a.V0 ^ b.V0); a.V0 ^= t; b.V0 ^= t;
        t = mask & (a.V1 ^ b.V1); a.V1 ^= t; b.V1 ^= t;
        t = mask & (a.V2 ^ b.V2); a.V2 ^= t; b.V2 ^= t;
        t = mask & (a.V3 ^ b.V3); a.V3 ^= t; b.V3 ^= t;
        t = mask & (a.V4 ^ b.V4); a.V4 ^= t; b.V4 ^= t;
        t = mask & (a.V5 ^ b.V5); a.V5 ^= t; b.V5 ^= t;
        t = mask & (a.V6 ^ b.V6); a.V6 ^= t; b.V6 ^= t;
        t = mask & (a.V7 ^ b.V7); a.V7 ^= t; b.V7 ^= t;
        t = mask & (a.V8 ^ b.V8); a.V8 ^= t; b.V8 ^= t;
        t = mask & (a.V9 ^ b.V9); a.V9 ^= t; b.V9 ^= t;
        t = mask & (a.V10 ^ b.V10); a.V10 ^= t; b.V10 ^= t;
        t = mask & (a.V11 ^ b.V11); a.V11 ^= t; b.V11 ^= t;
        t = mask & (a.V12 ^ b.V12); a.V12 ^= t; b.V12 ^= t;
        t = mask & (a.V13 ^ b.V13); a.V13 ^= t; b.V13 ^= t;
        t = mask & (a.V14 ^ b.V14); a.V14 ^= t; b.V14 ^= t;
        t = mask & (a.V15 ^ b.V15); a.V15 ^= t; b.V15 ^= t;
    }

    // =========================================================================
    // Goldilocks Field Arithmetic mod p = 2^448 - 2^224 - 1 (16 x 28-bit limbs)
    // =========================================================================

    private static void FeAdd(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        r = new Fe448(
            a.V0 + b.V0, a.V1 + b.V1, a.V2 + b.V2, a.V3 + b.V3,
            a.V4 + b.V4, a.V5 + b.V5, a.V6 + b.V6, a.V7 + b.V7,
            a.V8 + b.V8, a.V9 + b.V9, a.V10 + b.V10, a.V11 + b.V11,
            a.V12 + b.V12, a.V13 + b.V13, a.V14 + b.V14, a.V15 + b.V15);
        FeReduce(ref r);
    }

    private static void FeSub(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        // Add 2*p so every limb remains non-negative even if b is slightly unreduced
        const ulong twoP = 0x1FFFFFFEUL;
        const ulong twoP8 = 0x1FFFFFFCUL;
        r = new Fe448(
            a.V0 + twoP - b.V0, a.V1 + twoP - b.V1, a.V2 + twoP - b.V2, a.V3 + twoP - b.V3,
            a.V4 + twoP - b.V4, a.V5 + twoP - b.V5, a.V6 + twoP - b.V6, a.V7 + twoP - b.V7,
            a.V8 + twoP8 - b.V8, a.V9 + twoP - b.V9, a.V10 + twoP - b.V10, a.V11 + twoP - b.V11,
            a.V12 + twoP - b.V12, a.V13 + twoP - b.V13, a.V14 + twoP - b.V14, a.V15 + twoP - b.V15);
        FeReduce(ref r);
    }

    private static void FeMul39081(out Fe448 r, in Fe448 a)
    {
        r = new Fe448(
            a.V0 * AbsD, a.V1 * AbsD, a.V2 * AbsD, a.V3 * AbsD,
            a.V4 * AbsD, a.V5 * AbsD, a.V6 * AbsD, a.V7 * AbsD,
            a.V8 * AbsD, a.V9 * AbsD, a.V10 * AbsD, a.V11 * AbsD,
            a.V12 * AbsD, a.V13 * AbsD, a.V14 * AbsD, a.V15 * AbsD);
        FeReduce(ref r);
    }

    private static void FeMul(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        Span<ulong> sa = stackalloc ulong[16];
        Span<ulong> sb = stackalloc ulong[16];
        Span<ulong> sumA = stackalloc ulong[8];
        Span<ulong> sumB = stackalloc ulong[8];
        Span<ulong> c0 = stackalloc ulong[15];
        Span<ulong> c1 = stackalloc ulong[15];
        Span<ulong> c2 = stackalloc ulong[15];
        Span<ulong> res = stackalloc ulong[16];

        try
        {
            a.CopyTo(sa);
            b.CopyTo(sb);

            for (var i = 0; i < 8; i++)
            {
                sumA[i] = sa[i] + sa[i + 8];
                sumB[i] = sb[i] + sb[i + 8];
            }

            // Karatsuba over 224-bit halves: phi = 2^224, phi^2 = phi + 1 (mod p)
            for (var i = 0; i < 8; i++)
            {
                var a0 = sa[i];
                var a1 = sa[i + 8];
                var aS = sumA[i];
                for (var j = 0; j < 8; j++)
                {
                    c0[i + j] += a0 * sb[j];
                    c1[i + j] += a1 * sb[j + 8];
                    c2[i + j] += aS * sumB[j];
                }
            }

            // h[k] = c2[k] - c0[k] = a0*b1 + a1*b0 + a1*b1 >= 0
            for (var i = 0; i < 7; i++)
            {
                var hLo = c2[i] - c0[i];
                var hHi = c2[i + 8] - c0[i + 8];
                res[i] = c0[i] + c1[i] + hHi;
                res[i + 8] = c0[i + 8] + c1[i + 8] + hLo + hHi;
            }

            res[7] = c0[7] + c1[7];
            res[15] = c2[7] - c0[7];

            r = Fe448.FromSpan(res);
            FeReduce(ref r);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sa);
            SecureMemoryOperations.SecureClear(sb);
            SecureMemoryOperations.SecureClear(sumA);
            SecureMemoryOperations.SecureClear(sumB);
            SecureMemoryOperations.SecureClear(c0);
            SecureMemoryOperations.SecureClear(c1);
            SecureMemoryOperations.SecureClear(c2);
            SecureMemoryOperations.SecureClear(res);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSqr(out Fe448 r, in Fe448 a) => FeMul(out r, in a, in a);

    private static void FeSqrN(ref Fe448 a, int count)
    {
        for (var i = 0; i < count; i++)
        {
            FeSqr(out a, in a);
        }
    }

    private static void FeReduce(ref Fe448 a)
    {
        // Pass 1: propagate carries across all 16 limbs and fold 2^448 -> 2^224 + 1
        ulong c;
        c = a.V0 >> 28; a.V0 &= Mask28; a.V1 += c;
        c = a.V1 >> 28; a.V1 &= Mask28; a.V2 += c;
        c = a.V2 >> 28; a.V2 &= Mask28; a.V3 += c;
        c = a.V3 >> 28; a.V3 &= Mask28; a.V4 += c;
        c = a.V4 >> 28; a.V4 &= Mask28; a.V5 += c;
        c = a.V5 >> 28; a.V5 &= Mask28; a.V6 += c;
        c = a.V6 >> 28; a.V6 &= Mask28; a.V7 += c;
        c = a.V7 >> 28; a.V7 &= Mask28; a.V8 += c;
        c = a.V8 >> 28; a.V8 &= Mask28; a.V9 += c;
        c = a.V9 >> 28; a.V9 &= Mask28; a.V10 += c;
        c = a.V10 >> 28; a.V10 &= Mask28; a.V11 += c;
        c = a.V11 >> 28; a.V11 &= Mask28; a.V12 += c;
        c = a.V12 >> 28; a.V12 &= Mask28; a.V13 += c;
        c = a.V13 >> 28; a.V13 &= Mask28; a.V14 += c;
        c = a.V14 >> 28; a.V14 &= Mask28; a.V15 += c;
        c = a.V15 >> 28; a.V15 &= Mask28; a.V0 += c; a.V8 += c;

        // Pass 2
        c = a.V0 >> 28; a.V0 &= Mask28; a.V1 += c;
        c = a.V1 >> 28; a.V1 &= Mask28; a.V2 += c;
        c = a.V2 >> 28; a.V2 &= Mask28; a.V3 += c;
        c = a.V3 >> 28; a.V3 &= Mask28; a.V4 += c;
        c = a.V4 >> 28; a.V4 &= Mask28; a.V5 += c;
        c = a.V5 >> 28; a.V5 &= Mask28; a.V6 += c;
        c = a.V6 >> 28; a.V6 &= Mask28; a.V7 += c;
        c = a.V7 >> 28; a.V7 &= Mask28; a.V8 += c;
        c = a.V8 >> 28; a.V8 &= Mask28; a.V9 += c;
        c = a.V9 >> 28; a.V9 &= Mask28; a.V10 += c;
        c = a.V10 >> 28; a.V10 &= Mask28; a.V11 += c;
        c = a.V11 >> 28; a.V11 &= Mask28; a.V12 += c;
        c = a.V12 >> 28; a.V12 &= Mask28; a.V13 += c;
        c = a.V13 >> 28; a.V13 &= Mask28; a.V14 += c;
        c = a.V14 >> 28; a.V14 &= Mask28; a.V15 += c;
        c = a.V15 >> 28; a.V15 &= Mask28; a.V0 += c; a.V8 += c;

        // Pass 3 (guaranteed no wrap out of V15 after this pass)
        c = a.V0 >> 28; a.V0 &= Mask28; a.V1 += c;
        c = a.V1 >> 28; a.V1 &= Mask28; a.V2 += c;
        c = a.V2 >> 28; a.V2 &= Mask28; a.V3 += c;
        c = a.V3 >> 28; a.V3 &= Mask28; a.V4 += c;
        c = a.V4 >> 28; a.V4 &= Mask28; a.V5 += c;
        c = a.V5 >> 28; a.V5 &= Mask28; a.V6 += c;
        c = a.V6 >> 28; a.V6 &= Mask28; a.V7 += c;
        c = a.V7 >> 28; a.V7 &= Mask28; a.V8 += c;
        c = a.V8 >> 28; a.V8 &= Mask28; a.V9 += c;
        c = a.V9 >> 28; a.V9 &= Mask28; a.V10 += c;
        c = a.V10 >> 28; a.V10 &= Mask28; a.V11 += c;
        c = a.V11 >> 28; a.V11 &= Mask28; a.V12 += c;
        c = a.V12 >> 28; a.V12 &= Mask28; a.V13 += c;
        c = a.V13 >> 28; a.V13 &= Mask28; a.V14 += c;
        c = a.V14 >> 28; a.V14 &= Mask28; a.V15 += c;
        c = a.V15 >> 28; a.V15 &= Mask28; a.V0 += c; a.V8 += c;
    }

    private static void FeCanonicalize(ref Fe448 a)
    {
        FeReduce(ref a);

        Span<ulong> limbs = stackalloc ulong[16];
        Span<ulong> sub = stackalloc ulong[16];
        try
        {
            a.CopyTo(limbs);

            // Compute sub = a - p in constant time
            long borrow = 0;
            for (var i = 0; i < 16; i++)
            {
                var pi = i == 8 ? 0x0FFFFFFEUL : 0x0FFFFFFFUL;
                var diff = (long)limbs[i] - (long)pi - borrow;
                sub[i] = (ulong)diff & Mask28;
                borrow = (diff >> 63) & 1;
            }

            // If borrow == 0 (a >= p), select sub; else keep limbs
            var mask = unchecked((ulong)(borrow - 1));
            for (var i = 0; i < 16; i++)
            {
                limbs[i] ^= mask & (limbs[i] ^ sub[i]);
            }

            a = Fe448.FromSpan(limbs);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(limbs);
            SecureMemoryOperations.SecureClear(sub);
        }
    }

    private static bool FeIsZero(in Fe448 a)
    {
        Fe448 canonical = a;
        try
        {
            FeCanonicalize(ref canonical);
            var acc = canonical.V0 | canonical.V1 | canonical.V2 | canonical.V3
                | canonical.V4 | canonical.V5 | canonical.V6 | canonical.V7
                | canonical.V8 | canonical.V9 | canonical.V10 | canonical.V11
                | canonical.V12 | canonical.V13 | canonical.V14 | canonical.V15;
            return acc == 0;
        }
        finally
        {
            canonical.Clear();
        }
    }

    /// <summary>
    /// Computes <c>z^((p - 3) / 4) mod p</c> using an optimal addition chain
    /// (<c>(p - 3) / 4 = 2^446 - 2^222 - 1</c>: 223 ones, one zero, 222 ones).
    /// </summary>
    private static void FePowPMinus3Div4(out Fe448 result, in Fe448 z)
    {
        Fe448 z2 = default;
        Fe448 z3 = default;
        Fe448 z6 = default;
        Fe448 z9 = default;
        Fe448 z18 = default;
        Fe448 z36 = default;
        Fe448 z37 = default;
        Fe448 z74 = default;
        Fe448 z111 = default;
        Fe448 z222 = default;
        Fe448 z223 = default;
        Fe448 t = default;

        try
        {
            FeSqr(out t, in z);
            FeMul(out z2, in t, in z);       // 2^2 - 1

            FeSqr(out t, in z2);
            FeMul(out z3, in t, in z);       // 2^3 - 1

            t = z3;
            FeSqrN(ref t, 3);
            FeMul(out z6, in t, in z3);      // 2^6 - 1

            t = z6;
            FeSqrN(ref t, 3);
            FeMul(out z9, in t, in z3);      // 2^9 - 1

            t = z9;
            FeSqrN(ref t, 9);
            FeMul(out z18, in t, in z9);     // 2^18 - 1

            t = z18;
            FeSqrN(ref t, 18);
            FeMul(out z36, in t, in z18);    // 2^36 - 1

            FeSqr(out t, in z36);
            FeMul(out z37, in t, in z);      // 2^37 - 1

            t = z37;
            FeSqrN(ref t, 37);
            FeMul(out z74, in t, in z37);    // 2^74 - 1

            t = z74;
            FeSqrN(ref t, 37);
            FeMul(out z111, in t, in z37);   // 2^111 - 1

            t = z111;
            FeSqrN(ref t, 111);
            FeMul(out z222, in t, in z111);  // 2^222 - 1

            FeSqr(out t, in z222);
            FeMul(out z223, in t, in z);     // 2^223 - 1

            t = z223;
            FeSqrN(ref t, 223);
            FeMul(out result, in t, in z222); // (2^223 - 1)*2^223 + (2^222 - 1) = (p - 3) / 4
        }
        finally
        {
            z2.Clear(); z3.Clear(); z6.Clear(); z9.Clear();
            z18.Clear(); z36.Clear(); z37.Clear(); z74.Clear();
            z111.Clear(); z222.Clear(); z223.Clear(); t.Clear();
        }
    }

    /// <summary>
    /// Computes <c>z^(p - 2) = z^(-1) mod p</c> via <c>(z^((p - 3) / 4))^4 * z</c>.
    /// </summary>
    private static void FeInvert(out Fe448 result, in Fe448 z)
    {
        Fe448 t = default;
        try
        {
            FePowPMinus3Div4(out t, in z);
            FeSqr(out t, in t);
            FeSqr(out t, in t);
            FeMul(out result, in t, in z);
        }
        finally
        {
            t.Clear();
        }
    }

    private static void FeFromBytes(ReadOnlySpan<byte> bytes56, out Fe448 fe)
    {
        Span<ulong> limbs = stackalloc ulong[16];
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var off = i * 7;
                ulong b0 = bytes56[off];
                ulong b1 = bytes56[off + 1];
                ulong b2 = bytes56[off + 2];
                ulong b3 = bytes56[off + 3];
                ulong b4 = bytes56[off + 4];
                ulong b5 = bytes56[off + 5];
                ulong b6 = bytes56[off + 6];

                limbs[2 * i] = b0 | (b1 << 8) | (b2 << 16) | ((b3 & 0x0FUL) << 24);
                limbs[(2 * i) + 1] = (b3 >> 4) | (b4 << 4) | (b5 << 12) | (b6 << 20);
            }

            fe = Fe448.FromSpan(limbs);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(limbs);
        }
    }

    private static void FeToBytes(in Fe448 fe, Span<byte> bytes56)
    {
        Fe448 canonical = fe;
        Span<ulong> limbs = stackalloc ulong[16];
        try
        {
            FeCanonicalize(ref canonical);
            canonical.CopyTo(limbs);

            for (var i = 0; i < 8; i++)
            {
                var lo = limbs[2 * i];
                var hi = limbs[(2 * i) + 1];
                var off = i * 7;

                bytes56[off] = (byte)lo;
                bytes56[off + 1] = (byte)(lo >> 8);
                bytes56[off + 2] = (byte)(lo >> 16);
                bytes56[off + 3] = (byte)((lo >> 24) | ((hi & 0x0FUL) << 4));
                bytes56[off + 4] = (byte)(hi >> 4);
                bytes56[off + 5] = (byte)(hi >> 12);
                bytes56[off + 6] = (byte)(hi >> 20);
            }
        }
        finally
        {
            canonical.Clear();
            SecureMemoryOperations.SecureClear(limbs);
        }
    }

    private static bool IsCanonicalFieldBytes(ReadOnlySpan<byte> bytes56)
    {
        for (var i = 55; i >= 0; i--)
        {
            if (bytes56[i] < PrimeBytes[i])
            {
                return true;
            }

            if (bytes56[i] > PrimeBytes[i])
            {
                return false;
            }
        }

        return false; // Equal to p is non-canonical
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        var acc = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            acc |= bytes[i];
        }

        return acc == 0;
    }

    // =========================================================================
    // Scalar Arithmetic mod L = 2^446 - ell (14 x 32-bit limbs)
    // =========================================================================

    private static bool IsCanonicalScalar(ReadOnlySpan<byte> scalar57)
    {
        if (scalar57.Length != 57 || scalar57[56] != 0)
        {
            return false;
        }

        Span<uint> s = stackalloc uint[14];
        try
        {
            BytesToScalar14(scalar57, s);
            for (var i = 13; i >= 0; i--)
            {
                if (s[i] < ScalarL[i])
                {
                    return true;
                }

                if (s[i] > ScalarL[i])
                {
                    return false;
                }
            }

            return false; // S == L is non-canonical
        }
        finally
        {
            SecureMemoryOperations.SecureClear(s);
        }
    }

    private static void BytesToScalar14(ReadOnlySpan<byte> bytes57, Span<uint> limbs14)
    {
        for (var i = 0; i < 14; i++)
        {
            limbs14[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes57.Slice(i * 4, 4));
        }
    }

    private static void Scalar14ToBytes57(ReadOnlySpan<uint> limbs14, Span<byte> bytes57)
    {
        for (var i = 0; i < 14; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes57.Slice(i * 4, 4), limbs14[i]);
        }

        bytes57[56] = 0;
    }

    private static void ReduceDigest114ModL(ReadOnlySpan<byte> digest114, Span<uint> output14)
    {
        Span<uint> words = stackalloc uint[29];
        try
        {
            for (var i = 0; i < 28; i++)
            {
                words[i] = BinaryPrimitives.ReadUInt32LittleEndian(digest114.Slice(i * 4, 4));
            }

            words[28] = (uint)(digest114[112] | (digest114[113] << 8));
            Reduce29ModL(words, output14);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(words);
        }
    }

    /// <summary>
    /// Computes <c>prod29 = a14 * b14 + c14</c> in 29 little-endian 32-bit limbs.
    /// </summary>
    private static void MultiplyAdd14(
        ReadOnlySpan<uint> a14,
        ReadOnlySpan<uint> b14,
        ReadOnlySpan<uint> c14,
        Span<uint> prod29)
    {
        prod29.Clear();
        for (var i = 0; i < 14; i++)
        {
            prod29[i] = c14[i];
        }

        for (var i = 0; i < 14; i++)
        {
            ulong carry = 0;
            ulong ai = a14[i];
            for (var j = 0; j < 14; j++)
            {
                var sum = (ai * b14[j]) + prod29[i + j] + carry;
                prod29[i + j] = (uint)sum;
                carry = sum >> 32;
            }

            var k = i + 14;
            while (carry != 0 && k < 29)
            {
                var sum = prod29[k] + carry;
                prod29[k] = (uint)sum;
                carry = sum >> 32;
                k++;
            }
        }
    }

    /// <summary>
    /// Reduces a 29-limb unsigned integer (up to 912 bits) modulo <c>L = 2^446 - ell</c> in constant time.
    /// </summary>
    private static void Reduce29ModL(ReadOnlySpan<uint> input29, Span<uint> output14)
    {
        Span<uint> hi1 = stackalloc uint[15];
        Span<uint> acc1 = stackalloc uint[22];
        Span<uint> hi2 = stackalloc uint[8];
        Span<uint> acc2 = stackalloc uint[15];
        Span<uint> sub = stackalloc uint[14];

        try
        {
            // Round 1: split input29 (<= 912 bits) at bit 446 -> lo (14 limbs) + hi1 (15 limbs, <= 466 bits)
            SplitAt446(input29, acc1[..14], hi1);
            MulEllAndAdd(hi1, acc1); // acc1 <= 2^691 (fits in 22 limbs = 704 bits)

            // Round 2: split acc1 (22 limbs) at bit 446 -> lo (14 limbs) + hi2 (8 limbs, <= 245 bits)
            SplitAt446(acc1, acc2[..14], hi2);
            MulEllAndAdd(hi2, acc2); // acc2 <= 2^470 (fits in 15 limbs = 480 bits)

            // Round 3: split acc2 (15 limbs) at bit 446 -> lo (14 limbs) + hi3 (<= 24 bits)
            var hi3 = (acc2[13] >> 30) | (acc2[14] << 2);
            for (var i = 0; i < 13; i++)
            {
                output14[i] = acc2[i];
            }

            output14[13] = acc2[13] & 0x3FFFFFFFU;

            // Add hi3 * ell to output14 (hi3 * ell < 2^248, so result < 2^446 + 2^248 < 2*L < 2^447)
            ulong carry = 0;
            for (var i = 0; i < 7; i++)
            {
                var sum = ((ulong)hi3 * ScalarEll[i]) + output14[i] + carry;
                output14[i] = (uint)sum;
                carry = sum >> 32;
            }

            for (var i = 7; i < 14; i++)
            {
                var sum = output14[i] + carry;
                output14[i] = (uint)sum;
                carry = sum >> 32;
            }

            // Two constant-time conditional subtractions of L guarantee 0 <= output14 < L
            ConditionalSubtractL(output14, sub);
            ConditionalSubtractL(output14, sub);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hi1);
            SecureMemoryOperations.SecureClear(acc1);
            SecureMemoryOperations.SecureClear(hi2);
            SecureMemoryOperations.SecureClear(acc2);
            SecureMemoryOperations.SecureClear(sub);
        }
    }

    private static void SplitAt446(ReadOnlySpan<uint> src, Span<uint> lo14, Span<uint> hi)
    {
        for (var i = 0; i < 13; i++)
        {
            lo14[i] = src[i];
        }

        lo14[13] = src[13] & 0x3FFFFFFFU;

        for (var i = 0; i < hi.Length; i++)
        {
            var idx = i + 13;
            var lowPart = idx < src.Length ? src[idx] >> 30 : 0U;
            var highPart = idx + 1 < src.Length ? src[idx + 1] << 2 : 0U;
            hi[i] = lowPart | highPart;
        }
    }

    private static void MulEllAndAdd(ReadOnlySpan<uint> hi, Span<uint> acc)
    {
        for (var i = 0; i < hi.Length; i++)
        {
            ulong carry = 0;
            ulong h = hi[i];
            for (var j = 0; j < 7; j++)
            {
                var sum = (h * ScalarEll[j]) + acc[i + j] + carry;
                acc[i + j] = (uint)sum;
                carry = sum >> 32;
            }

            var k = i + 7;
            while (carry != 0 && k < acc.Length)
            {
                var sum = acc[k] + carry;
                acc[k] = (uint)sum;
                carry = sum >> 32;
                k++;
            }
        }
    }

    private static void ConditionalSubtractL(Span<uint> x14, Span<uint> sub14)
    {
        long borrow = 0;
        for (var i = 0; i < 14; i++)
        {
            var diff = (long)x14[i] - ScalarL[i] - borrow;
            sub14[i] = (uint)diff;
            borrow = (diff >> 63) & 1;
        }

        // If borrow == 0 (x >= L), select sub14; else keep x14
        var mask = unchecked((uint)(borrow - 1));
        for (var i = 0; i < 14; i++)
        {
            x14[i] ^= mask & (x14[i] ^ sub14[i]);
        }
    }

    private static byte[] CreatePrimeBytes()
    {
        var bytes = new byte[56];
        for (var i = 0; i < 56; i++)
        {
            bytes[i] = 0xFF;
        }

        bytes[28] = 0xFE;
        return bytes;
    }
}
