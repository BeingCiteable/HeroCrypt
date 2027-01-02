using System.Buffers.Binary;
using System.Runtime.CompilerServices;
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
/// Uses radix-2^56 Goldilocks field arithmetic with Karatsuba multiplication, a constant-time
/// 4x16 affine sub-comb table for signing/keygen, and width-5 wNAF Strauss double-scalar
/// multiplication for verification with zero heap allocations.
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

    /// <summary>Generates a new Ed448 key pair.</summary>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("ED448");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        SecureRandomNumberGenerator.Fill(privateKey);

        var publicKey = DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>Derives the 57-byte public key from a private key (57-byte seed, 114-byte expanded key, or RFC 8410 DER PKCS#8).</summary>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED448");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>Statelessly derives the public key from a private key using the current security policy.</summary>
    internal static byte[] DerivePublicKeyStateless(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>Statelessly derives the 57-byte Ed448 public key into a caller-provided buffer with zero heap allocations.</summary>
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

    /// <summary>Signs a message using the private key and optional context (0–255 bytes).</summary>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context = default)
    {
        policy.ValidateSignature("ED448");
        return SignCore(message, privateKey, context);
    }

    /// <summary>Statelessly signs a message using the current security policy.</summary>
    internal static byte[] SignStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context = default)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return SignCore(message, privateKey, context);
    }

    /// <summary>Statelessly signs a message into a caller-provided 114-byte buffer with zero heap allocations.</summary>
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

    /// <summary>Verifies an Ed448 signature against a message, optional context, and public key (57-byte raw or 69-byte RFC 8410 DER SPKI).</summary>
    public bool Verify(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> context = default)
    {
        policy.ValidateSignature("ED448");
        return VerifyCore(message, signature, publicKey, context);
    }

    /// <summary>Statelessly verifies an Ed448 signature using the current security policy.</summary>
    internal static bool VerifyStateless(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> context = default)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED448");
        return VerifyCore(message, signature, publicKey, context);
    }

    /// <summary>Validates an Ed448 public key format and canonical point encoding using the current security policy.</summary>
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

    /// <summary>Exports an Ed448 private key in canonical 73-byte RFC 8410 DER PKCS#8 format.</summary>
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

    /// <summary>Exports an Ed448 private key in 114-byte expanded format (<c>seed || publicKey</c>).</summary>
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

    /// <summary>Exports an Ed448 public key in canonical 69-byte RFC 8410 DER SubjectPublicKeyInfo format.</summary>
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
/// High-performance, pure-managed RFC 8032 §5.2 Ed448 arithmetic over Edwards448-Goldilocks
/// (<c>p = 2^448 - 2^224 - 1</c>) using 8x56-bit Karatsuba field limbs, extended twisted-style
/// Edwards coordinates <c>(X, Y, Z, T)</c>, a constant-time 56x8 signed radix-16 precomputed table
/// for signing, and width-5/7 wNAF Strauss double-scalar multiplication for verification with
/// zero heap allocations.
/// </summary>
internal sealed class Ed448Impl
{
    private const ulong Mask56 = 0x00FF_FFFF_FFFF_FFFFUL;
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

    // ell = 2^446 - L (7 little-endian uint32s)
    private static readonly uint[] ScalarEll =
    [
        0x54a7bb0dU, 0xdc873d6dU, 0x723a70aaU, 0xde933d8dU,
        0x5129c96fU, 0x3bb124b6U, 0x8335dc16U
    ];

    // Field prime p = 2^448 - 2^224 - 1 as 56 little-endian bytes
    private static readonly byte[] PrimeBytes = CreatePrimeBytes();

    // Base point B = (Bx, By) in 8x56-bit limbs (RFC 8032 §5.2)
    private static readonly Fe56 BaseX = new(
        0x26a82bc70cc05eUL, 0x80e18b00938e26UL,
        0xf72ab66511433bUL, 0xa3d3a46412ae1aUL,
        0x0f1767ea6de324UL, 0x36da9e14657047UL,
        0xed221d15a622bfUL, 0x4f1970c66bed0dUL);

    private static readonly Fe56 BaseY = new(
        0x08795bf230fa14UL, 0x132c4ed7c8ad98UL,
        0x1ce67c39c4fdbdUL, 0x05a0c2d73ad3ffUL,
        0xa3984087789c1eUL, 0xc7624bea73736cUL,
        0x248876203756c9UL, 0x693f46716eb6bcUL);

    private static readonly Fe56 FeZero = new(0, 0, 0, 0, 0, 0, 0, 0);
    private static readonly Fe56 FeOne = new(1, 0, 0, 0, 0, 0, 0, 0);
    private static readonly PointPrecomp PrecompIdentity = new() { X = FeZero, Y = FeOne, NegDXY = FeZero };

    // Constant-time fixed-base table: BaseTable[pos * 8 + (j - 1)] = j * 256^pos * B for pos in 0..55, j in 1..8
    private static readonly PointPrecomp[] BaseTable;
    private static readonly PointPrecomp Base2Pow448;

    // Width-8 wNAF verification table: BaseOddTable[k] = (2k + 1) * B for k in 0..63 (1, 3, ..., 127)
    private static readonly PointPrecomp[] BaseOddTable;

    internal struct Fe56
    {
        internal ulong L0, L1, L2, L3, L4, L5, L6, L7;

        internal Fe56(ulong l0, ulong l1, ulong l2, ulong l3, ulong l4, ulong l5, ulong l6, ulong l7)
        {
            L0 = l0; L1 = l1; L2 = l2; L3 = l3;
            L4 = l4; L5 = l5; L6 = l6; L7 = l7;
        }
    }

    private struct PointExt
    {
        internal Fe56 X, Y, Z, T;
    }

    internal struct PointPrecomp
    {
        internal Fe56 X, Y, NegDXY;
    }

    internal struct PointCached
    {
        internal Fe56 X, Y, Z, NegDT;
    }

    static Ed448Impl()
    {
        FeMul(out var baseT, in BaseX, in BaseY);
        var basePt = new PointExt { X = BaseX, Y = BaseY, Z = FeOne, T = baseT };

        // Build 56x8 fixed-base precomputed table for constant-time signed radix-16 signing
        BaseTable = new PointPrecomp[56 * 8];
        var curBase = basePt;
        for (var pos = 0; pos < 56; pos++)
        {
            var multiple = curBase;
            ToCached(out var curCached, in curBase);
            for (var j = 0; j < 8; j++)
            {
                ToPrecomp(out BaseTable[(pos * 8) + j], in multiple);
                if (j < 7)
                {
                    PointAddCached(ref multiple, in curCached, negate: false);
                }
            }

            // Advance curBase by 2^8 = 256
            for (var d = 0; d < 7; d++)
            {
                PointDoubleP2(ref curBase);
            }

            PointDoubleExt(ref curBase);
        }

        ToPrecomp(out Base2Pow448, in curBase);

        // Build odd multiples [1]B, [3]B, ..., [127]B for width-8 verification wNAF using Montgomery batch inversion
        BaseOddTable = new PointPrecomp[64];
        var baseExtPoints = new PointExt[64];
        var twoB = basePt;
        PointDoubleExt(ref twoB);
        ToCached(out var twoBCached, in twoB);
        var odd = basePt;
        for (var i = 0; i < 64; i++)
        {
            baseExtPoints[i] = odd;
            if (i < 63)
            {
                PointAddCached(ref odd, in twoBCached, negate: false);
            }
        }

        BatchToPrecomp(baseExtPoints, BaseOddTable);
    }

    /// <summary>Derives the 57-byte Ed448 public key from a 57-byte seed.</summary>
    public void DerivePublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
    {
        Span<byte> h = stackalloc byte[114];
        Span<uint> sScalar = stackalloc uint[14];
        try
        {
            KeccakCore.Shake256(seed, h);
            ClampSecretScalar(h[..57]);
            BytesToScalar14(h[..57], sScalar);

            ScalarMultBase(out var pub, sScalar);
            EncodePoint(in pub, publicKey);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(sScalar);
        }
    }

    /// <summary>Signs a message using Ed448 (RFC 8032 §5.2.6) into a 114-byte signature buffer.</summary>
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

        try
        {
            KeccakCore.Shake256(seed, h);
            ClampSecretScalar(h[..57]);
            BytesToScalar14(h[..57], sScalar);

            ScalarMultBase(out var pubPoint, sScalar);

            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(h.Slice(57, 57));
            sponge.Absorb(message);
            sponge.Squeeze(rDigest);
            sponge.Clear();

            ReduceDigest114ModL(rDigest, rScalar);

            ScalarMultBase(out var rPoint, rScalar);

            // Batch invert (pubPoint.Z, rPoint.Z) with a single FeInvert (saves 446 squarings)
            FeMul(out var zProd, in pubPoint.Z, in rPoint.Z);
            FeInvert(out var zProdInv, in zProd);
            FeMul(out var zInvPub, in zProdInv, in rPoint.Z);
            FeMul(out var zInvR, in zProdInv, in pubPoint.Z);

            EncodePointWithZInv(in pubPoint, in zInvPub, pk);
            EncodePointWithZInv(in rPoint, in zInvR, signature[..57]);

            sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(signature[..57]);
            sponge.Absorb(pk);
            sponge.Absorb(message);
            sponge.Squeeze(kDigest);
            sponge.Clear();

            ReduceDigest114ModL(kDigest, kScalar);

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
        }
    }

    /// <summary>
    /// Expands a 57-byte Ed448 seed once into clamped scalar limbs, nonce prefix, canonical public key,
    /// and a 32-entry width-7 wNAF affine precomputed table for <c>-A</c>.
    /// </summary>
    internal static void ExpandPrivateKeyForHandle(
        ReadOnlySpan<byte> seed57,
        Span<uint> scalar14,
        Span<byte> noncePrefix57,
        Span<byte> publicKey57,
        out PointPrecomp[] negAOddTable)
    {
        Span<byte> h = stackalloc byte[114];
        try
        {
            KeccakCore.Shake256(seed57, h);
            ClampSecretScalar(h[..57]);
            BytesToScalar14(h[..57], scalar14);
            h.Slice(57, 57).CopyTo(noncePrefix57);

            ScalarMultBase(out var pubPoint, scalar14);
            EncodePoint(in pubPoint, publicKey57);

            NegatePoint(in pubPoint, out var negA);
            negAOddTable = BuildOddPrecompTable(in negA);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
        }
    }

    /// <summary>
    /// Validates and precomputes a 32-entry width-7 wNAF affine table for <c>-A</c> from a raw 57-byte Ed448 public key.
    /// </summary>
    internal static void PreparePublicKeyForHandle(
        ReadOnlySpan<byte> rawPublicKey57,
        out PointPrecomp[] negAOddTable,
        out bool isSmallOrder)
    {
        if (rawPublicKey57.Length != Ed448Core.PUBLIC_KEY_SIZE || !DecodePoint(rawPublicKey57, out var pointA))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                "Ed448 public key is not a canonical point encoding.");
        }

        isSmallOrder = IsSmallOrder(in pointA);
        NegatePoint(in pointA, out var negA);
        negAOddTable = BuildOddPrecompTable(in negA);
    }

    /// <summary>
    /// Signs a message using pre-expanded Ed448 key material with a single basepoint scalar multiplication (0 B/op).
    /// </summary>
    internal static void SignPrecomputed(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<uint> scalar14,
        ReadOnlySpan<byte> noncePrefix57,
        ReadOnlySpan<byte> publicKey57,
        ReadOnlySpan<byte> context,
        Span<byte> signature114)
    {
        Span<byte> rDigest = stackalloc byte[114];
        Span<byte> kDigest = stackalloc byte[114];
        Span<uint> rScalar = stackalloc uint[14];
        Span<uint> kScalar = stackalloc uint[14];
        Span<uint> sigS = stackalloc uint[14];
        Span<uint> prod = stackalloc uint[29];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];

        try
        {
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(noncePrefix57);
            sponge.Absorb(message);
            sponge.Squeeze(rDigest);
            sponge.Clear();

            ReduceDigest114ModL(rDigest, rScalar);

            ScalarMultBase(out var rPoint, rScalar);
            EncodePoint(in rPoint, signature114[..57]);

            sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            AbsorbDom4(ref sponge, context);
            sponge.Absorb(signature114[..57]);
            sponge.Absorb(publicKey57);
            sponge.Absorb(message);
            sponge.Squeeze(kDigest);
            sponge.Clear();

            ReduceDigest114ModL(kDigest, kScalar);

            MultiplyAdd14(kScalar, scalar14, rScalar, prod);
            Reduce29ModL(prod, sigS);

            Scalar14ToBytes57(sigS, signature114.Slice(57, 57));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rDigest);
            SecureMemoryOperations.SecureClear(kDigest);
            SecureMemoryOperations.SecureClear(rScalar);
            SecureMemoryOperations.SecureClear(kScalar);
            SecureMemoryOperations.SecureClear(sigS);
            SecureMemoryOperations.SecureClear(prod);
            SecureMemoryOperations.SecureClear(spongeState);
        }
    }

    /// <summary>
    /// Verifies an Ed448 signature using a precomputed 32-entry width-7 wNAF affine table for <c>-A</c> (0 B/op).
    /// </summary>
    internal static bool VerifyPrecomputed(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey57,
        PointPrecomp[] negAOddTable,
        bool isSmallOrder,
        ReadOnlySpan<byte> context)
    {
        if (signature.Length != Ed448Core.SIGNATURE_SIZE || isSmallOrder)
        {
            return false;
        }

        var rSpan = signature[..57];
        var sSpan = signature.Slice(57, 57);
        if (!IsCanonicalScalar(sSpan) || (rSpan[56] & 0x7F) != 0 || !IsCanonicalFieldBytes(rSpan[..56]))
        {
            return false;
        }

        Span<byte> kDigest = stackalloc byte[114];
        Span<byte> checkR = stackalloc byte[57];
        Span<uint> kScalar = stackalloc uint[14];
        Span<uint> sScalar = stackalloc uint[14];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];

        BytesToScalar14(sSpan, sScalar);

        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        AbsorbDom4(ref sponge, context);
        sponge.Absorb(rSpan);
        sponge.Absorb(publicKey57);
        sponge.Absorb(message);
        sponge.Squeeze(kDigest);
        sponge.Clear();

        ReduceDigest114ModL(kDigest, kScalar);

        DoubleScalarMultBaseAndPrecomputed(out var result, negAOddTable, kScalar, sScalar);
        EncodePoint(in result, checkR);

        if (!SecureMemoryOperations.ConstantTimeEquals(rSpan, checkR))
        {
            return false;
        }

        return !IsSmallOrder(in result);
    }

    private static PointPrecomp[] BuildOddPrecompTable(in PointExt point)
    {
        Span<PointExt> extPoints = stackalloc PointExt[32];
        var twoP = point;
        PointDoubleExt(ref twoP);
        ToCached(out var twoPCached, in twoP);
        var oddP = point;
        for (var i = 0; i < 32; i++)
        {
            extPoints[i] = oddP;
            if (i < 31)
            {
                PointAddCached(ref oddP, in twoPCached, negate: false);
            }
        }

        var table = new PointPrecomp[32];
        BatchToPrecomp(extPoints, table);
        return table;
    }

    private static void BatchToPrecomp(ReadOnlySpan<PointExt> points, Span<PointPrecomp> dest)
    {
        var count = points.Length;
        Span<Fe56> prefix = stackalloc Fe56[count];
        prefix[0] = points[0].Z;
        for (var i = 1; i < count; i++)
        {
            FeMul(out prefix[i], in prefix[i - 1], in points[i].Z);
        }

        FeInvert(out var inv, in prefix[count - 1]);
        for (var i = count - 1; i >= 0; i--)
        {
            Fe56 zInv;
            if (i > 0)
            {
                FeMul(out zInv, in inv, in prefix[i - 1]);
                FeMul(out inv, in inv, in points[i].Z);
            }
            else
            {
                zInv = inv;
            }

            FeMul(out var x, in points[i].X, in zInv);
            FeMul(out var y, in points[i].Y, in zInv);
            FeMul(out var xy, in x, in y);
            FeMul39081(out var negDxy, in xy);
            dest[i] = new PointPrecomp { X = x, Y = y, NegDXY = negDxy };
        }
    }

    private static void DoubleScalarMultBaseAndPrecomputed(
        out PointExt r,
        PointPrecomp[] aTable,
        ReadOnlySpan<uint> aScalar14,
        ReadOnlySpan<uint> bScalar14)
    {
        Span<sbyte> aNaf = stackalloc sbyte[449];
        Span<sbyte> bNaf = stackalloc sbyte[449];
        ComputeWnaf14(aScalar14, width: 7, aNaf);
        ComputeWnaf14(bScalar14, width: 8, bNaf);

        var top = 448;
        while (top > 0 && aNaf[top] == 0 && bNaf[top] == 0)
        {
            top--;
        }

        r = new PointExt { X = FeZero, Y = FeOne, Z = FeOne, T = FeZero };
        for (var i = top; i >= 0; i--)
        {
            var ad = aNaf[i];
            var bd = bNaf[i];
            if (ad == 0 && bd == 0)
            {
                PointDoubleP2(ref r);
                continue;
            }

            PointDoubleExt(ref r);

            if (ad != 0 && bd != 0)
            {
                if (ad > 0)
                {
                    PointAddPrecomp(ref r, in aTable[(ad - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecomp(ref r, in aTable[(-ad - 1) >> 1], negate: true);
                }

                if (bd > 0)
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(bd - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(-bd - 1) >> 1], negate: true);
                }
            }
            else if (ad != 0)
            {
                if (ad > 0)
                {
                    PointAddPrecompP2(ref r, in aTable[(ad - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecompP2(ref r, in aTable[(-ad - 1) >> 1], negate: true);
                }
            }
            else
            {
                if (bd > 0)
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(bd - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(-bd - 1) >> 1], negate: true);
                }
            }
        }
    }

    /// <summary>Validates that a 57-byte Ed448 public key is canonically encoded.</summary>
    public bool IsCanonicalPublicKey(ReadOnlySpan<byte> pk) => DecodePoint(pk, out _);

    /// <summary>Verifies an Ed448 signature with strict RFC 8032 §5.2.7 checks.</summary>
    public bool VerifyStrict(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> context)
    {
        if (pk.Length != Ed448Core.PUBLIC_KEY_SIZE || !DecodePoint(pk, out var pointA))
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

    /// <summary>Verifies an Ed448 signature with strict RFC 8032 §5.2.7 checks (returning false on invalid key).</summary>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> context)
    {
        if (pk.Length != 57 || signature.Length != 114 || !DecodePoint(pk, out var pointA))
        {
            return false;
        }

        return VerifyDecoded(message, signature, pk, in pointA, context);
    }

    private static bool VerifyDecoded(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> pk,
        in PointExt pointA,
        ReadOnlySpan<byte> context)
    {
        var rSpan = signature[..57];
        var sSpan = signature.Slice(57, 57);

        if (!IsCanonicalScalar(sSpan))
        {
            return false;
        }

        if ((rSpan[56] & 0x7F) != 0 || !IsCanonicalFieldBytes(rSpan[..56]))
        {
            return false;
        }

        if (IsSmallOrder(in pointA))
        {
            return false;
        }

        Span<byte> kDigest = stackalloc byte[114];
        Span<byte> checkR = stackalloc byte[57];
        Span<uint> sScalar = stackalloc uint[14];
        Span<uint> kScalar = stackalloc uint[14];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];

        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        AbsorbDom4(ref sponge, context);
        sponge.Absorb(rSpan);
        sponge.Absorb(pk);
        sponge.Absorb(message);
        sponge.Squeeze(kDigest);
        sponge.Clear();

        ReduceDigest114ModL(kDigest, kScalar);
        BytesToScalar14(sSpan, sScalar);

        // Check [S]B + [k](-A) == R using width-5 wNAF Strauss joint scalar multiplication
        NegatePoint(in pointA, out var negA);
        DoubleScalarMultBaseAndPoint(out var result, in negA, kScalar, sScalar);
        EncodePoint(in result, checkR);

        // EncodePoint always outputs canonical encoding (y < p, sign bit 0 when x == 0) of an on-curve point.
        if (!SecureMemoryOperations.ConstantTimeEquals(rSpan, checkR))
        {
            return false;
        }

        // Reject small-order R (result == R once canonical encoding matches)
        return !IsSmallOrder(in result);
    }

    private static void AbsorbDom4(ref KeccakCore.KeccakStackSponge sponge, ReadOnlySpan<byte> context)
    {
        sponge.Absorb(Dom4Prefix);
        sponge.AbsorbByte(0x00);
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

    private static bool IsSmallOrder(in PointExt point)
    {
        var doubled = point;
        PointDoubleP2(ref doubled);
        PointDoubleP2(ref doubled);

        FeSub(out var diff, in doubled.Y, in doubled.Z);
        return FeIsZero(in doubled.X) && FeIsZero(in diff);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void NegatePoint(in PointExt p, out PointExt neg)
    {
        FeSub(out neg.X, in FeZero, in p.X);
        neg.Y = p.Y;
        neg.Z = p.Z;
        FeSub(out neg.T, in FeZero, in p.T);
    }

    private static void ToPrecomp(out PointPrecomp r, in PointExt p)
    {
        FeInvert(out var zInv, in p.Z);
        FeMul(out var x, in p.X, in zInv);
        FeMul(out var y, in p.Y, in zInv);
        FeMul(out var xy, in x, in y);
        FeMul39081(out r.NegDXY, in xy);
        r.X = x;
        r.Y = y;
    }

    private static void ToCached(out PointCached r, in PointExt p)
    {
        r.X = p.X;
        r.Y = p.Y;
        r.Z = p.Z;
        FeMul39081(out r.NegDT, in p.T);
    }

    private static void EncodePoint(in PointExt p, Span<byte> output)
    {
        FeInvert(out var zInv, in p.Z);
        EncodePointWithZInv(in p, in zInv, output);
    }

    private static void EncodePointWithZInv(in PointExt p, in Fe56 zInv, Span<byte> output)
    {
        FeMul(out var x, in p.X, in zInv);
        FeMul(out var y, in p.Y, in zInv);

        FeToBytes(in y, output[..56]);
        FeCanonicalize(ref x);
        output[56] = (byte)((x.L0 & 1) << 7);
    }

    private static bool DecodePoint(ReadOnlySpan<byte> encoded, out PointExt point)
    {
        point = default;
        if (encoded.Length != 57 || (encoded[56] & 0x7F) != 0 || !IsCanonicalFieldBytes(encoded[..56]))
        {
            return false;
        }

        var xSign = (encoded[56] >> 7) & 1;

        FeFromBytes(encoded[..56], out var y);
        FeSqr(out var y2, in y);
        FeSub(out var u, in FeOne, in y2);
        FeMul39081(out var dy2, in y2);
        FeAdd(out var v, in dy2, in FeOne);

        FeMul(out var uv, in u, in v);
        FeSqr(out var v2, in v);
        FeMul(out var uv3, in uv, in v2);
        FePowPMinus3Div4(out var pow, in uv3);
        FeMul(out var x, in uv, in pow);

        FeSqr(out var x2, in x);
        FeMul(out var vx2, in v, in x2);
        FeSub(out var check, in vx2, in u);
        if (!FeIsZero(in check))
        {
            return false;
        }

        FeCanonicalize(ref x);
        var isZeroX = (x.L0 | x.L1 | x.L2 | x.L3 | x.L4 | x.L5 | x.L6 | x.L7) == 0;
        if (isZeroX && xSign == 1)
        {
            return false;
        }

        if ((int)(x.L0 & 1) != xSign)
        {
            FeSub(out x, in FeZero, in x);
        }

        point.X = x;
        point.Y = y;
        point.Z = FeOne;
        FeMul(out point.T, in x, in y);
        return true;
    }

    /// <summary>
    /// Constant-time fixed-base scalar multiplication <c>[s]B</c> using the 56x8 precomputed table
    /// (112 signed radix-16 digits -> 112 8M mixed adds + 4 doublings).
    /// </summary>
    private static void ScalarMultBase(out PointExt r, ReadOnlySpan<uint> scalar14)
    {
        Span<int> e = stackalloc int[112];
        try
        {
            for (var i = 0; i < 56; i++)
            {
                var b = (byte)(scalar14[i >> 2] >> ((i & 3) * 8));
                e[2 * i] = b & 0x0F;
                e[(2 * i) + 1] = (b >> 4) & 0x0F;
            }

            var carry = 0;
            for (var i = 0; i < 111; i++)
            {
                e[i] += carry;
                carry = (e[i] + 8) >> 4;
                e[i] -= carry << 4;
            }

            e[111] += carry;
            var overflowCarry = (e[111] + 8) >> 4;
            e[111] -= overflowCarry << 4;

            r = new PointExt { X = FeZero, Y = FeOne, Z = FeOne, T = FeZero };
            PointPrecomp q;

            // Odd digits (indices 1, 3, ..., 111)
            for (var i = 1; i < 110; i += 2)
            {
                SelectPrecomp(out q, i >> 1, e[i]);
                PointAddPrecomp(ref r, in q, negate: false);
            }

            SelectPrecomp(out q, 111 >> 1, e[111]);
            PointAddPrecompP2(ref r, in q, negate: false);

            // Multiply by 16 (first 3 doublings skip T coordinate)
            PointDoubleP2(ref r);
            PointDoubleP2(ref r);
            PointDoubleP2(ref r);
            PointDoubleExt(ref r);

            // Even digits (indices 0, 2, ..., 110)
            for (var i = 0; i < 112; i += 2)
            {
                SelectPrecomp(out q, i >> 1, e[i]);
                PointAddPrecomp(ref r, in q, negate: false);
            }

            // If bit 447 carried out (16^112 = 2^448), add 2^448 * B in constant time
            q = PrecompIdentity;
            CMovPrecomp(ref q, in Base2Pow448, overflowCarry & 1);
            PointAddPrecomp(ref r, in q, negate: false);
        }
        finally
        {
            for (var i = 0; i < 112; i++)
            {
                e[i] = 0;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SelectPrecomp(out PointPrecomp t, int pos, int b)
    {
        var bnegative = (int)((uint)b >> 31);
        var babs = b - ((-bnegative) & (b << 1));

        t = PrecompIdentity;
        ReadOnlySpan<PointPrecomp> row = BaseTable.AsSpan(pos * 8, 8);
        CMovPrecomp(ref t, in row[0], Equal(babs, 1));
        CMovPrecomp(ref t, in row[1], Equal(babs, 2));
        CMovPrecomp(ref t, in row[2], Equal(babs, 3));
        CMovPrecomp(ref t, in row[3], Equal(babs, 4));
        CMovPrecomp(ref t, in row[4], Equal(babs, 5));
        CMovPrecomp(ref t, in row[5], Equal(babs, 6));
        CMovPrecomp(ref t, in row[6], Equal(babs, 7));
        CMovPrecomp(ref t, in row[7], Equal(babs, 8));

        FeSubRaw2P(out var negX, in FeZero, in t.X);
        FeCMov(ref t.X, in negX, bnegative);
        FeSubRaw2P(out var negDxy, in FeZero, in t.NegDXY);
        FeCMov(ref t.NegDXY, in negDxy, bnegative);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CMovPrecomp(ref PointPrecomp t, in PointPrecomp u, int move)
    {
        FeCMov(ref t.X, in u.X, move);
        FeCMov(ref t.Y, in u.Y, move);
        FeCMov(ref t.NegDXY, in u.NegDXY, move);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int Equal(int a, int b)
    {
        var x = (uint)(a ^ b);
        return (int)((x - 1) >> 31);
    }

    /// <summary>
    /// Variable-time width-5/7 wNAF Strauss double-scalar multiplication <c>[s]B + [a]A</c>
    /// for public signature verification inputs only.
    /// </summary>
    private static void DoubleScalarMultBaseAndPoint(
        out PointExt r,
        in PointExt aPoint,
        ReadOnlySpan<uint> aScalar14,
        ReadOnlySpan<uint> bScalar14)
    {
        Span<sbyte> aNaf = stackalloc sbyte[449];
        Span<sbyte> bNaf = stackalloc sbyte[449];
        ComputeWnaf14(aScalar14, width: 5, aNaf);
        ComputeWnaf14(bScalar14, width: 8, bNaf);

        // Precompute odd multiples [1]A, [3]A, ..., [15]A in cached extended form
        Span<PointCached> aTable = stackalloc PointCached[8];
        var twoA = aPoint;
        PointDoubleExt(ref twoA);
        ToCached(out var twoACached, in twoA);
        var oddA = aPoint;
        for (var i = 0; i < 8; i++)
        {
            ToCached(out aTable[i], in oddA);
            if (i < 7)
            {
                PointAddCached(ref oddA, in twoACached, negate: false);
            }
        }

        var top = 448;
        while (top > 0 && aNaf[top] == 0 && bNaf[top] == 0)
        {
            top--;
        }

        r = new PointExt { X = FeZero, Y = FeOne, Z = FeOne, T = FeZero };
        for (var i = top; i >= 0; i--)
        {
            var ad = aNaf[i];
            var bd = bNaf[i];
            if (ad == 0 && bd == 0)
            {
                PointDoubleP2(ref r);
                continue;
            }

            PointDoubleExt(ref r);

            if (ad != 0 && bd != 0)
            {
                if (ad > 0)
                {
                    PointAddCached(ref r, in aTable[(ad - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddCached(ref r, in aTable[(-ad - 1) >> 1], negate: true);
                }

                if (bd > 0)
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(bd - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(-bd - 1) >> 1], negate: true);
                }
            }
            else if (ad != 0)
            {
                if (ad > 0)
                {
                    PointAddCachedP2(ref r, in aTable[(ad - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddCachedP2(ref r, in aTable[(-ad - 1) >> 1], negate: true);
                }
            }
            else
            {
                if (bd > 0)
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(bd - 1) >> 1], negate: false);
                }
                else
                {
                    PointAddPrecompP2(ref r, in BaseOddTable[(-bd - 1) >> 1], negate: true);
                }
            }
        }
    }

    private static void ComputeWnaf14(ReadOnlySpan<uint> scalar14, int width, Span<sbyte> naf)
    {
        Span<uint> w = stackalloc uint[15];
        scalar14.CopyTo(w);
        w[14] = 0;

        var half = 1 << (width - 1);
        var window = 1 << width;
        var mask = (uint)(window - 1);

        for (var i = 0; i <= 448; i++)
        {
            if ((w[0] & 1U) != 0)
            {
                var d = (int)(w[0] & mask);
                if (d >= half)
                {
                    d -= window;
                }

                naf[i] = (sbyte)d;
                if (d > 0)
                {
                    w[0] -= (uint)d;
                }
                else
                {
                    ulong carry = (ulong)(-d);
                    for (var j = 0; j < 15 && carry != 0; j++)
                    {
                        var sum = w[j] + carry;
                        w[j] = (uint)sum;
                        carry = sum >> 32;
                    }
                }
            }
            else
            {
                naf[i] = 0;
            }

            for (var j = 0; j < 14; j++)
            {
                w[j] = (w[j] >> 1) | (w[j + 1] << 31);
            }

            w[14] >>= 1;
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Extended Untwisted Edwards Point Arithmetic (a = 1, d = -39081, X*Y = Z*T)
    // ─────────────────────────────────────────────────────────────────────────

    private static void PointAddPrecomp(ref PointExt p, in PointPrecomp q, bool negate)
    {
        Fe56 qx = q.X;
        Fe56 qNegDxy = q.NegDXY;
        if (negate)
        {
            FeSubRaw2P(out qx, in FeZero, in qx);
            FeSubRaw2P(out qNegDxy, in FeZero, in qNegDxy);
        }

        FeMul(out var a, in p.X, in qx);
        FeMul(out var b, in p.Y, in q.Y);
        FeMul(out var negC, in p.T, in qNegDxy);

        FeAdd(out var pxpy, in p.X, in p.Y);
        FeAdd(out var qxqy, in qx, in q.Y);
        FeMul(out var e0, in pxpy, in qxqy);
        FeAdd(out var aPlusB, in a, in b);
        FeSub(out var e, in e0, in aPlusB);

        FeSubRaw2P(out var f, in p.Z, in negC);
        FeAdd(out var g, in p.Z, in negC);
        FeSubRaw2P(out var h, in b, in a);

        FeMul(out p.X, in e, in g);
        FeMul(out p.Y, in f, in h);
        FeMul(out p.Z, in f, in g);
        FeMul(out p.T, in e, in h);
    }

    private static void PointAddPrecompP2(ref PointExt p, in PointPrecomp q, bool negate)
    {
        Fe56 qx = q.X;
        Fe56 qNegDxy = q.NegDXY;
        if (negate)
        {
            FeSubRaw2P(out qx, in FeZero, in qx);
            FeSubRaw2P(out qNegDxy, in FeZero, in qNegDxy);
        }

        FeMul(out var a, in p.X, in qx);
        FeMul(out var b, in p.Y, in q.Y);
        FeMul(out var negC, in p.T, in qNegDxy);

        FeAdd(out var pxpy, in p.X, in p.Y);
        FeAdd(out var qxqy, in qx, in q.Y);
        FeMul(out var e0, in pxpy, in qxqy);
        FeAdd(out var aPlusB, in a, in b);
        FeSub(out var e, in e0, in aPlusB);

        FeSubRaw2P(out var f, in p.Z, in negC);
        FeAdd(out var g, in p.Z, in negC);
        FeSubRaw2P(out var h, in b, in a);

        FeMul(out p.X, in e, in g);
        FeMul(out p.Y, in f, in h);
        FeMul(out p.Z, in f, in g);
    }

    private static void PointAddCached(ref PointExt p, in PointCached q, bool negate)
    {
        Fe56 qx = q.X;
        Fe56 qNegDt = q.NegDT;
        if (negate)
        {
            FeSubRaw2P(out qx, in FeZero, in qx);
            FeSubRaw2P(out qNegDt, in FeZero, in qNegDt);
        }

        FeMul(out var a, in p.X, in qx);
        FeMul(out var b, in p.Y, in q.Y);
        FeMul(out var negC, in p.T, in qNegDt);
        FeMul(out var d, in p.Z, in q.Z);

        FeAdd(out var pxpy, in p.X, in p.Y);
        FeAdd(out var qxqy, in qx, in q.Y);
        FeMul(out var e0, in pxpy, in qxqy);
        FeAdd(out var aPlusB, in a, in b);
        FeSub(out var e, in e0, in aPlusB);

        FeSubRaw2P(out var f, in d, in negC);
        FeAdd(out var g, in d, in negC);
        FeSubRaw2P(out var h, in b, in a);

        FeMul(out p.X, in e, in g);
        FeMul(out p.Y, in f, in h);
        FeMul(out p.Z, in f, in g);
        FeMul(out p.T, in e, in h);
    }

    private static void PointAddCachedP2(ref PointExt p, in PointCached q, bool negate)
    {
        Fe56 qx = q.X;
        Fe56 qNegDt = q.NegDT;
        if (negate)
        {
            FeSubRaw2P(out qx, in FeZero, in qx);
            FeSubRaw2P(out qNegDt, in FeZero, in qNegDt);
        }

        FeMul(out var a, in p.X, in qx);
        FeMul(out var b, in p.Y, in q.Y);
        FeMul(out var negC, in p.T, in qNegDt);
        FeMul(out var d, in p.Z, in q.Z);

        FeAdd(out var pxpy, in p.X, in p.Y);
        FeAdd(out var qxqy, in qx, in q.Y);
        FeMul(out var e0, in pxpy, in qxqy);
        FeAdd(out var aPlusB, in a, in b);
        FeSub(out var e, in e0, in aPlusB);

        FeSubRaw2P(out var f, in d, in negC);
        FeAdd(out var g, in d, in negC);
        FeSubRaw2P(out var h, in b, in a);

        FeMul(out p.X, in e, in g);
        FeMul(out p.Y, in f, in h);
        FeMul(out p.Z, in f, in g);
    }

    private static void PointDoubleExt(ref PointExt p)
    {
        FeSqr(out var a, in p.X);
        FeSqr(out var b, in p.Y);
        FeSqr(out var c0, in p.Z);
        FeAdd(out var c, in c0, in c0);
        FeAdd(out var g, in a, in b);

        FeAdd(out var xpy, in p.X, in p.Y);
        FeSqr(out var s, in xpy);
        FeSub(out var e, in s, in g);
        FeSub(out var f, in g, in c);
        FeSubRaw2P(out var h, in a, in b);

        FeMul(out p.X, in e, in f);
        FeMul(out p.Y, in g, in h);
        FeMul(out p.Z, in f, in g);
        FeMul(out p.T, in e, in h);
    }

    private static void PointDoubleP2(ref PointExt p)
    {
        FeSqr(out var a, in p.X);
        FeSqr(out var b, in p.Y);
        FeSqr(out var c0, in p.Z);
        FeAdd(out var c, in c0, in c0);
        FeAdd(out var g, in a, in b);

        FeAdd(out var xpy, in p.X, in p.Y);
        FeSqr(out var s, in xpy);
        FeSub(out var e, in s, in g);
        FeSub(out var f, in g, in c);
        FeSubRaw2P(out var h, in a, in b);

        FeMul(out p.X, in e, in f);
        FeMul(out p.Y, in g, in h);
        FeMul(out p.Z, in f, in g);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Goldilocks Field Arithmetic mod p = 2^448 - 2^224 - 1 (8x56-bit Karatsuba)
    // ─────────────────────────────────────────────────────────────────────────

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeAdd(out Fe56 r, in Fe56 a, in Fe56 b)
    {
        r.L0 = a.L0 + b.L0;
        r.L1 = a.L1 + b.L1;
        r.L2 = a.L2 + b.L2;
        r.L3 = a.L3 + b.L3;
        r.L4 = a.L4 + b.L4;
        r.L5 = a.L5 + b.L5;
        r.L6 = a.L6 + b.L6;
        r.L7 = a.L7 + b.L7;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSubRaw2P(out Fe56 r, in Fe56 a, in Fe56 b)
    {
        // Add 2*p without carrying; safe when b < 2*p
        const ulong twoP = 0x01FF_FFFF_FFFF_FFFEUL;
        const ulong twoP4 = 0x01FF_FFFF_FFFF_FFFCUL;
        r.L0 = a.L0 + twoP - b.L0;
        r.L1 = a.L1 + twoP - b.L1;
        r.L2 = a.L2 + twoP - b.L2;
        r.L3 = a.L3 + twoP - b.L3;
        r.L4 = a.L4 + twoP4 - b.L4;
        r.L5 = a.L5 + twoP - b.L5;
        r.L6 = a.L6 + twoP - b.L6;
        r.L7 = a.L7 + twoP - b.L7;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSub(out Fe56 r, in Fe56 a, in Fe56 b)
    {
        // Add 4*p so inputs < 4*p never underflow
        const ulong fourP = 0x03FF_FFFF_FFFF_FFFCUL;
        const ulong fourP4 = 0x03FF_FFFF_FFFF_FFF8UL;
        r.L0 = a.L0 + fourP - b.L0;
        r.L1 = a.L1 + fourP - b.L1;
        r.L2 = a.L2 + fourP - b.L2;
        r.L3 = a.L3 + fourP - b.L3;
        r.L4 = a.L4 + fourP4 - b.L4;
        r.L5 = a.L5 + fourP - b.L5;
        r.L6 = a.L6 + fourP - b.L6;
        r.L7 = a.L7 + fourP - b.L7;
        FeCarry(ref r);
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAcc(ref ulong lo, ref ulong hi, ulong a, ulong b)
    {
        ulong pHi = Math.BigMul(a, b, out ulong pLo);
        lo += pLo;
        hi += pHi + (lo < pLo ? 1UL : 0UL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SubMulAcc(ref ulong lo, ref ulong hi, ulong a, ulong b)
    {
        ulong pHi = Math.BigMul(a, b, out ulong pLo);
        ulong borrow = lo < pLo ? 1UL : 0UL;
        lo -= pLo;
        hi -= pHi + borrow;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Add128(ref ulong lo, ref ulong hi, ulong aLo, ulong aHi)
    {
        lo += aLo;
        hi += aHi + (lo < aLo ? 1UL : 0UL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sub128(ref ulong lo, ref ulong hi, ulong bLo, ulong bHi)
    {
        ulong borrow = lo < bLo ? 1UL : 0UL;
        lo -= bLo;
        hi -= bHi + borrow;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddCarry(ref ulong lo, ref ulong hi, ulong carry)
    {
        lo += carry;
        hi += lo < carry ? 1UL : 0UL;
    }
#endif

    private static void FeMul39081(out Fe56 r, in Fe56 a)
    {
#if NET8_0_OR_GREATER
        ulong hi = Math.BigMul(a.L0, AbsD, out ulong lo);
        ulong c = (lo >> 56) | (hi << 8); ulong r0 = lo & Mask56;

        hi = Math.BigMul(a.L1, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r1 = lo & Mask56;

        hi = Math.BigMul(a.L2, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r2 = lo & Mask56;

        hi = Math.BigMul(a.L3, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r3 = lo & Mask56;

        hi = Math.BigMul(a.L4, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r4 = lo & Mask56;

        hi = Math.BigMul(a.L5, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r5 = lo & Mask56;

        hi = Math.BigMul(a.L6, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r6 = lo & Mask56;

        hi = Math.BigMul(a.L7, AbsD, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r7 = lo & Mask56;

        r0 += c; r4 += c;
        c = r0 >> 56; r0 &= Mask56; r1 += c;
        c = r4 >> 56; r4 &= Mask56; r5 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3;
        r.L4 = r4; r.L5 = r5; r.L6 = r6; r.L7 = r7;
#else
        U128 h0 = U128.Mul(a.L0, AbsD);
        U128 h1 = U128.Mul(a.L1, AbsD);
        U128 h2 = U128.Mul(a.L2, AbsD);
        U128 h3 = U128.Mul(a.L3, AbsD);
        U128 h4 = U128.Mul(a.L4, AbsD);
        U128 h5 = U128.Mul(a.L5, AbsD);
        U128 h6 = U128.Mul(a.L6, AbsD);
        U128 h7 = U128.Mul(a.L7, AbsD);
        ReduceU128(out r, h0, h1, h2, h3, h4, h5, h6, h7);
#endif
    }

    private static void FeMul(out Fe56 r, in Fe56 a, in Fe56 b)
    {
#if NET8_0_OR_GREATER
        ulong as0 = a.L0 + a.L4, as1 = a.L1 + a.L5, as2 = a.L2 + a.L6, as3 = a.L3 + a.L7;
        ulong bs0 = b.L0 + b.L4, bs1 = b.L1 + b.L5, bs2 = b.L2 + b.L6, bs3 = b.L3 + b.L7;

        // Pair (0, 4): fold Karatsuba terms directly into (t, r4, rLo) to minimize live GPRs
        ulong tHi = Math.BigMul(as1, bs3, out ulong tLo);
        MulAcc(ref tLo, ref tHi, as2, bs2);
        MulAcc(ref tLo, ref tHi, as3, bs1);
        ulong r4Lo = tLo, r4Hi = tHi;
        MulAcc(ref r4Lo, ref r4Hi, a.L5, b.L7);
        MulAcc(ref r4Lo, ref r4Hi, a.L6, b.L6);
        MulAcc(ref r4Lo, ref r4Hi, a.L7, b.L5);
        SubMulAcc(ref tLo, ref tHi, a.L1, b.L3);
        SubMulAcc(ref tLo, ref tHi, a.L2, b.L2);
        SubMulAcc(ref tLo, ref tHi, a.L3, b.L1);
        ulong rLo = tLo, rHi = tHi;
        tHi = Math.BigMul(as0, bs0, out tLo);
        Add128(ref r4Lo, ref r4Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0, b.L0, out tLo);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r4Lo, ref r4Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4, b.L4);
        ulong d0 = rLo & Mask56;
        ulong c = (rLo >> 56) | (rHi << 8);

        // Pair (1, 5)
        tHi = Math.BigMul(as2, bs3, out tLo);
        MulAcc(ref tLo, ref tHi, as3, bs2);
        ulong r5Lo = tLo, r5Hi = tHi;
        MulAcc(ref r5Lo, ref r5Hi, a.L6, b.L7);
        MulAcc(ref r5Lo, ref r5Hi, a.L7, b.L6);
        SubMulAcc(ref tLo, ref tHi, a.L2, b.L3);
        SubMulAcc(ref tLo, ref tHi, a.L3, b.L2);
        rLo = tLo; rHi = tHi;
        AddCarry(ref rLo, ref rHi, c);
        tHi = Math.BigMul(as0, bs1, out tLo);
        MulAcc(ref tLo, ref tHi, as1, bs0);
        Add128(ref r5Lo, ref r5Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0, b.L1, out tLo);
        MulAcc(ref tLo, ref tHi, a.L1, b.L0);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r5Lo, ref r5Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4, b.L5);
        MulAcc(ref rLo, ref rHi, a.L5, b.L4);
        ulong d1 = rLo & Mask56;
        c = (rLo >> 56) | (rHi << 8);

        // Pair (2, 6)
        tHi = Math.BigMul(as3, bs3, out tLo);
        ulong r6Lo = tLo, r6Hi = tHi;
        MulAcc(ref r6Lo, ref r6Hi, a.L7, b.L7);
        SubMulAcc(ref tLo, ref tHi, a.L3, b.L3);
        rLo = tLo; rHi = tHi;
        AddCarry(ref rLo, ref rHi, c);
        tHi = Math.BigMul(as0, bs2, out tLo);
        MulAcc(ref tLo, ref tHi, as1, bs1);
        MulAcc(ref tLo, ref tHi, as2, bs0);
        Add128(ref r6Lo, ref r6Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0, b.L2, out tLo);
        MulAcc(ref tLo, ref tHi, a.L1, b.L1);
        MulAcc(ref tLo, ref tHi, a.L2, b.L0);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r6Lo, ref r6Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4, b.L6);
        MulAcc(ref rLo, ref rHi, a.L5, b.L5);
        MulAcc(ref rLo, ref rHi, a.L6, b.L4);
        ulong d2 = rLo & Mask56;
        c = (rLo >> 56) | (rHi << 8);

        // Pair (3, 7)
        ulong r7Hi = Math.BigMul(as0, bs3, out ulong r7Lo);
        MulAcc(ref r7Lo, ref r7Hi, as1, bs2);
        MulAcc(ref r7Lo, ref r7Hi, as2, bs1);
        MulAcc(ref r7Lo, ref r7Hi, as3, bs0);
        tHi = Math.BigMul(a.L0, b.L3, out tLo);
        MulAcc(ref tLo, ref tHi, a.L1, b.L2);
        MulAcc(ref tLo, ref tHi, a.L2, b.L1);
        MulAcc(ref tLo, ref tHi, a.L3, b.L0);
        Sub128(ref r7Lo, ref r7Hi, tLo, tHi);
        AddCarry(ref tLo, ref tHi, c);
        MulAcc(ref tLo, ref tHi, a.L4, b.L7);
        MulAcc(ref tLo, ref tHi, a.L5, b.L6);
        MulAcc(ref tLo, ref tHi, a.L6, b.L5);
        MulAcc(ref tLo, ref tHi, a.L7, b.L4);
        ulong d3 = tLo & Mask56;
        c = (tLo >> 56) | (tHi << 8);

        AddCarry(ref r4Lo, ref r4Hi, c); ulong d4 = r4Lo & Mask56; c = (r4Lo >> 56) | (r4Hi << 8);
        AddCarry(ref r5Lo, ref r5Hi, c); ulong d5 = r5Lo & Mask56; c = (r5Lo >> 56) | (r5Hi << 8);
        AddCarry(ref r6Lo, ref r6Hi, c); ulong d6 = r6Lo & Mask56; c = (r6Lo >> 56) | (r6Hi << 8);
        AddCarry(ref r7Lo, ref r7Hi, c); ulong d7 = r7Lo & Mask56; c = (r7Lo >> 56) | (r7Hi << 8);

        d0 += c; d4 += c;
        c = d0 >> 56; d0 &= Mask56; d1 += c;
        c = d4 >> 56; d4 &= Mask56; d5 += c;

        r.L0 = d0; r.L1 = d1; r.L2 = d2; r.L3 = d3;
        r.L4 = d4; r.L5 = d5; r.L6 = d6; r.L7 = d7;
#else
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3;
        ulong a4 = a.L4, a5 = a.L5, a6 = a.L6, a7 = a.L7;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3;
        ulong b4 = b.L4, b5 = b.L5, b6 = b.L6, b7 = b.L7;

        ulong as0 = a0 + a4, as1 = a1 + a5, as2 = a2 + a6, as3 = a3 + a7;
        ulong bs0 = b0 + b4, bs1 = b1 + b5, bs2 = b2 + b6, bs3 = b3 + b7;

        U128 c03 = U128.Mul(a0, b3) + U128.Mul(a1, b2) + U128.Mul(a2, b1) + U128.Mul(a3, b0);
        U128 c13 = U128.Mul(a4, b7) + U128.Mul(a5, b6) + U128.Mul(a6, b5) + U128.Mul(a7, b4);
        U128 c23 = U128.Mul(as0, bs3) + U128.Mul(as1, bs2) + U128.Mul(as2, bs1) + U128.Mul(as3, bs0);
        U128 r3 = c03 + c13;
        U128 r7 = c23 - c03;

        U128 c00 = U128.Mul(a0, b0);
        U128 c10 = U128.Mul(a4, b4);
        U128 c20 = U128.Mul(as0, bs0);
        U128 c04 = U128.Mul(a1, b3) + U128.Mul(a2, b2) + U128.Mul(a3, b1);
        U128 c14 = U128.Mul(a5, b7) + U128.Mul(a6, b6) + U128.Mul(a7, b5);
        U128 c24 = U128.Mul(as1, bs3) + U128.Mul(as2, bs2) + U128.Mul(as3, bs1);
        U128 r0 = c00 + c10 + (c24 - c04);
        U128 r4 = c14 + c24 + (c20 - c00);

        U128 c01 = U128.Mul(a0, b1) + U128.Mul(a1, b0);
        U128 c11 = U128.Mul(a4, b5) + U128.Mul(a5, b4);
        U128 c21 = U128.Mul(as0, bs1) + U128.Mul(as1, bs0);
        U128 c05 = U128.Mul(a2, b3) + U128.Mul(a3, b2);
        U128 c15 = U128.Mul(a6, b7) + U128.Mul(a7, b6);
        U128 c25 = U128.Mul(as2, bs3) + U128.Mul(as3, bs2);
        U128 r1 = c01 + c11 + (c25 - c05);
        U128 r5 = c15 + c25 + (c21 - c01);

        U128 c02 = U128.Mul(a0, b2) + U128.Mul(a1, b1) + U128.Mul(a2, b0);
        U128 c12 = U128.Mul(a4, b6) + U128.Mul(a5, b5) + U128.Mul(a6, b4);
        U128 c22 = U128.Mul(as0, bs2) + U128.Mul(as1, bs1) + U128.Mul(as2, bs0);
        U128 c06 = U128.Mul(a3, b3);
        U128 c16 = U128.Mul(a7, b7);
        U128 c26 = U128.Mul(as3, bs3);
        U128 r2 = c02 + c12 + (c26 - c06);
        U128 r6 = c16 + c26 + (c22 - c02);

        ReduceU128(out r, r0, r1, r2, r3, r4, r5, r6, r7);
#endif
    }

    private static void FeSqr(out Fe56 r, in Fe56 a)
    {
#if NET8_0_OR_GREATER
        ulong as0 = a.L0 + a.L4, as1 = a.L1 + a.L5, as2 = a.L2 + a.L6, as3 = a.L3 + a.L7;

        // Pair (0, 4): fold Karatsuba terms directly into (t, r4, rLo) to minimize live GPRs
        ulong tHi = Math.BigMul(as1 << 1, as3, out ulong tLo);
        MulAcc(ref tLo, ref tHi, as2, as2);
        ulong r4Lo = tLo, r4Hi = tHi;
        MulAcc(ref r4Lo, ref r4Hi, a.L5 << 1, a.L7);
        MulAcc(ref r4Lo, ref r4Hi, a.L6, a.L6);
        SubMulAcc(ref tLo, ref tHi, a.L1 << 1, a.L3);
        SubMulAcc(ref tLo, ref tHi, a.L2, a.L2);
        ulong rLo = tLo, rHi = tHi;
        tHi = Math.BigMul(as0, as0, out tLo);
        Add128(ref r4Lo, ref r4Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0, a.L0, out tLo);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r4Lo, ref r4Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4, a.L4);
        ulong d0 = rLo & Mask56;
        ulong c = (rLo >> 56) | (rHi << 8);

        // Pair (1, 5)
        tHi = Math.BigMul(as2 << 1, as3, out tLo);
        ulong r5Lo = tLo, r5Hi = tHi;
        MulAcc(ref r5Lo, ref r5Hi, a.L6 << 1, a.L7);
        SubMulAcc(ref tLo, ref tHi, a.L2 << 1, a.L3);
        rLo = tLo; rHi = tHi;
        AddCarry(ref rLo, ref rHi, c);
        tHi = Math.BigMul(as0 << 1, as1, out tLo);
        Add128(ref r5Lo, ref r5Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0 << 1, a.L1, out tLo);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r5Lo, ref r5Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4 << 1, a.L5);
        ulong d1 = rLo & Mask56;
        c = (rLo >> 56) | (rHi << 8);

        // Pair (2, 6)
        tHi = Math.BigMul(as3, as3, out tLo);
        ulong r6Lo = tLo, r6Hi = tHi;
        MulAcc(ref r6Lo, ref r6Hi, a.L7, a.L7);
        SubMulAcc(ref tLo, ref tHi, a.L3, a.L3);
        rLo = tLo; rHi = tHi;
        AddCarry(ref rLo, ref rHi, c);
        tHi = Math.BigMul(as0 << 1, as2, out tLo);
        MulAcc(ref tLo, ref tHi, as1, as1);
        Add128(ref r6Lo, ref r6Hi, tLo, tHi);
        tHi = Math.BigMul(a.L0 << 1, a.L2, out tLo);
        MulAcc(ref tLo, ref tHi, a.L1, a.L1);
        Add128(ref rLo, ref rHi, tLo, tHi);
        Sub128(ref r6Lo, ref r6Hi, tLo, tHi);
        MulAcc(ref rLo, ref rHi, a.L4 << 1, a.L6);
        MulAcc(ref rLo, ref rHi, a.L5, a.L5);
        ulong d2 = rLo & Mask56;
        c = (rLo >> 56) | (rHi << 8);

        // Pair (3, 7)
        ulong r7Hi = Math.BigMul(as0 << 1, as3, out ulong r7Lo);
        MulAcc(ref r7Lo, ref r7Hi, as1 << 1, as2);
        tHi = Math.BigMul(a.L0 << 1, a.L3, out tLo);
        MulAcc(ref tLo, ref tHi, a.L1 << 1, a.L2);
        Sub128(ref r7Lo, ref r7Hi, tLo, tHi);
        AddCarry(ref tLo, ref tHi, c);
        MulAcc(ref tLo, ref tHi, a.L4 << 1, a.L7);
        MulAcc(ref tLo, ref tHi, a.L5 << 1, a.L6);
        ulong d3 = tLo & Mask56;
        c = (tLo >> 56) | (tHi << 8);

        AddCarry(ref r4Lo, ref r4Hi, c); ulong d4 = r4Lo & Mask56; c = (r4Lo >> 56) | (r4Hi << 8);
        AddCarry(ref r5Lo, ref r5Hi, c); ulong d5 = r5Lo & Mask56; c = (r5Lo >> 56) | (r5Hi << 8);
        AddCarry(ref r6Lo, ref r6Hi, c); ulong d6 = r6Lo & Mask56; c = (r6Lo >> 56) | (r6Hi << 8);
        AddCarry(ref r7Lo, ref r7Hi, c); ulong d7 = r7Lo & Mask56; c = (r7Lo >> 56) | (r7Hi << 8);

        d0 += c; d4 += c;
        c = d0 >> 56; d0 &= Mask56; d1 += c;
        c = d4 >> 56; d4 &= Mask56; d5 += c;

        r.L0 = d0; r.L1 = d1; r.L2 = d2; r.L3 = d3;
        r.L4 = d4; r.L5 = d5; r.L6 = d6; r.L7 = d7;
#else
        FeMul(out r, in a, in a);
#endif
    }

#if !NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReduceU128(
        out Fe56 r,
        U128 h0, U128 h1, U128 h2, U128 h3,
        U128 h4, U128 h5, U128 h6, U128 h7)
    {
        ulong c = h0.ShiftRight56(); ulong r0 = h0.Lo & Mask56;
        h1 = h1.Add(c); c = h1.ShiftRight56(); ulong r1 = h1.Lo & Mask56;
        h2 = h2.Add(c); c = h2.ShiftRight56(); ulong r2 = h2.Lo & Mask56;
        h3 = h3.Add(c); c = h3.ShiftRight56(); ulong r3 = h3.Lo & Mask56;
        h4 = h4.Add(c); c = h4.ShiftRight56(); ulong r4 = h4.Lo & Mask56;
        h5 = h5.Add(c); c = h5.ShiftRight56(); ulong r5 = h5.Lo & Mask56;
        h6 = h6.Add(c); c = h6.ShiftRight56(); ulong r6 = h6.Lo & Mask56;
        h7 = h7.Add(c); c = h7.ShiftRight56(); ulong r7 = h7.Lo & Mask56;

        r0 += c; r4 += c;
        c = r0 >> 56; r0 &= Mask56; r1 += c;
        c = r4 >> 56; r4 &= Mask56; r5 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3;
        r.L4 = r4; r.L5 = r5; r.L6 = r6; r.L7 = r7;
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCarry(ref Fe56 a)
    {
        ulong c;
        c = a.L0 >> 56; a.L0 &= Mask56; a.L1 += c;
        c = a.L1 >> 56; a.L1 &= Mask56; a.L2 += c;
        c = a.L2 >> 56; a.L2 &= Mask56; a.L3 += c;
        c = a.L3 >> 56; a.L3 &= Mask56; a.L4 += c;
        c = a.L4 >> 56; a.L4 &= Mask56; a.L5 += c;
        c = a.L5 >> 56; a.L5 &= Mask56; a.L6 += c;
        c = a.L6 >> 56; a.L6 &= Mask56; a.L7 += c;
        c = a.L7 >> 56; a.L7 &= Mask56; a.L0 += c; a.L4 += c;
    }

    private static void FeCanonicalize(ref Fe56 a)
    {
        FeCarry(ref a);
        FeCarry(ref a);
        FeCarry(ref a);

        // Compute sub = a - p in constant time (p = all 0x00FF_FFFF_FFFF_FFFF except L4 ends in E)
        long borrow = 0;
        long d0 = (long)a.L0 - (long)Mask56 - borrow; ulong s0 = (ulong)d0 & Mask56; borrow = (d0 >> 63) & 1;
        long d1 = (long)a.L1 - (long)Mask56 - borrow; ulong s1 = (ulong)d1 & Mask56; borrow = (d1 >> 63) & 1;
        long d2 = (long)a.L2 - (long)Mask56 - borrow; ulong s2 = (ulong)d2 & Mask56; borrow = (d2 >> 63) & 1;
        long d3 = (long)a.L3 - (long)Mask56 - borrow; ulong s3 = (ulong)d3 & Mask56; borrow = (d3 >> 63) & 1;
        long d4 = (long)a.L4 - (long)(Mask56 - 1) - borrow; ulong s4 = (ulong)d4 & Mask56; borrow = (d4 >> 63) & 1;
        long d5 = (long)a.L5 - (long)Mask56 - borrow; ulong s5 = (ulong)d5 & Mask56; borrow = (d5 >> 63) & 1;
        long d6 = (long)a.L6 - (long)Mask56 - borrow; ulong s6 = (ulong)d6 & Mask56; borrow = (d6 >> 63) & 1;
        long d7 = (long)a.L7 - (long)Mask56 - borrow; ulong s7 = (ulong)d7 & Mask56; borrow = (d7 >> 63) & 1;

        var mask = unchecked((ulong)(borrow - 1));
        a.L0 ^= mask & (a.L0 ^ s0);
        a.L1 ^= mask & (a.L1 ^ s1);
        a.L2 ^= mask & (a.L2 ^ s2);
        a.L3 ^= mask & (a.L3 ^ s3);
        a.L4 ^= mask & (a.L4 ^ s4);
        a.L5 ^= mask & (a.L5 ^ s5);
        a.L6 ^= mask & (a.L6 ^ s6);
        a.L7 ^= mask & (a.L7 ^ s7);
    }

    private static bool FeIsZero(in Fe56 a)
    {
        var canonical = a;
        FeCanonicalize(ref canonical);
        return (canonical.L0 | canonical.L1 | canonical.L2 | canonical.L3
            | canonical.L4 | canonical.L5 | canonical.L6 | canonical.L7) == 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCMov(ref Fe56 r, in Fe56 x, int move)
    {
        var mask = unchecked(0UL - (ulong)(move & 1));
        r.L0 ^= mask & (r.L0 ^ x.L0);
        r.L1 ^= mask & (r.L1 ^ x.L1);
        r.L2 ^= mask & (r.L2 ^ x.L2);
        r.L3 ^= mask & (r.L3 ^ x.L3);
        r.L4 ^= mask & (r.L4 ^ x.L4);
        r.L5 ^= mask & (r.L5 ^ x.L5);
        r.L6 ^= mask & (r.L6 ^ x.L6);
        r.L7 ^= mask & (r.L7 ^ x.L7);
    }

    private static void FeSqrN(ref Fe56 a, int count)
    {
        for (var i = 0; i < count; i++)
        {
            FeSqr(out a, in a);
        }
    }

    private static void FePowPMinus3Div4(out Fe56 result, in Fe56 z)
    {
        FeSqr(out var t, in z);
        FeMul(out var z2, in t, in z);
        FeSqr(out t, in z2);
        FeMul(out var z3, in t, in z);
        t = z3; FeSqrN(ref t, 3); FeMul(out var z6, in t, in z3);
        t = z6; FeSqrN(ref t, 3); FeMul(out var z9, in t, in z3);
        t = z9; FeSqrN(ref t, 9); FeMul(out var z18, in t, in z9);
        t = z18; FeSqrN(ref t, 18); FeMul(out var z36, in t, in z18);
        FeSqr(out t, in z36); FeMul(out var z37, in t, in z);
        t = z37; FeSqrN(ref t, 37); FeMul(out var z74, in t, in z37);
        t = z74; FeSqrN(ref t, 37); FeMul(out var z111, in t, in z37);
        t = z111; FeSqrN(ref t, 111); FeMul(out var z222, in t, in z111);
        FeSqr(out t, in z222); FeMul(out var z223, in t, in z);
        t = z223; FeSqrN(ref t, 223); FeMul(out result, in t, in z222);
    }

    private static void FeInvert(out Fe56 result, in Fe56 z)
    {
        FePowPMinus3Div4(out var t0, in z);
        FeSqr(out var t1, in t0);
        FeSqr(out var t2, in t1);
        FeMul(out result, in t2, in z);
    }

    private static void FeFromBytes(ReadOnlySpan<byte> b, out Fe56 fe)
    {
        fe.L0 = ReadUInt56LE(b, 0);
        fe.L1 = ReadUInt56LE(b, 7);
        fe.L2 = ReadUInt56LE(b, 14);
        fe.L3 = ReadUInt56LE(b, 21);
        fe.L4 = ReadUInt56LE(b, 28);
        fe.L5 = ReadUInt56LE(b, 35);
        fe.L6 = ReadUInt56LE(b, 42);
        fe.L7 = ReadUInt56LE(b, 49);
    }

    private static void FeToBytes(in Fe56 fe, Span<byte> b)
    {
        var c = fe;
        FeCanonicalize(ref c);
        WriteUInt56LE(b, 0, c.L0);
        WriteUInt56LE(b, 7, c.L1);
        WriteUInt56LE(b, 14, c.L2);
        WriteUInt56LE(b, 21, c.L3);
        WriteUInt56LE(b, 28, c.L4);
        WriteUInt56LE(b, 35, c.L5);
        WriteUInt56LE(b, 42, c.L6);
        WriteUInt56LE(b, 49, c.L7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt56LE(ReadOnlySpan<byte> b, int off) =>
        b[off]
        | ((ulong)b[off + 1] << 8)
        | ((ulong)b[off + 2] << 16)
        | ((ulong)b[off + 3] << 24)
        | ((ulong)b[off + 4] << 32)
        | ((ulong)b[off + 5] << 40)
        | ((ulong)b[off + 6] << 48);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt56LE(Span<byte> b, int off, ulong v)
    {
        b[off] = (byte)v;
        b[off + 1] = (byte)(v >> 8);
        b[off + 2] = (byte)(v >> 16);
        b[off + 3] = (byte)(v >> 24);
        b[off + 4] = (byte)(v >> 32);
        b[off + 5] = (byte)(v >> 40);
        b[off + 6] = (byte)(v >> 48);
    }

#if !NET8_0_OR_GREATER
    private readonly struct U128
    {
        internal readonly ulong Lo;
        internal readonly ulong Hi;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal U128(ulong lo, ulong hi)
        {
            Lo = lo;
            Hi = hi;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static U128 Mul(ulong x, ulong y)
        {
            ulong xl = (uint)x;
            ulong xh = x >> 32;
            ulong yl = (uint)y;
            ulong yh = y >> 32;

            ulong p0 = xl * yl;
            ulong p1 = xl * yh;
            ulong p2 = xh * yl;
            ulong p3 = xh * yh;

            ulong mid = (p0 >> 32) + (uint)p1 + (uint)p2;
            ulong lo = (p0 & 0xFFFFFFFFUL) | (mid << 32);
            ulong hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
            return new U128(lo, hi);
        }

        /// <summary>Adds two 128-bit unsigned integers.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static U128 operator +(U128 a, U128 b)
        {
            ulong lo = a.Lo + b.Lo;
            ulong carry = lo < a.Lo ? 1UL : 0UL;
            return new U128(lo, a.Hi + b.Hi + carry);
        }

        /// <summary>Subtracts one 128-bit unsigned integer from another.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static U128 operator -(U128 a, U128 b)
        {
            ulong lo = a.Lo - b.Lo;
            ulong borrow = a.Lo < b.Lo ? 1UL : 0UL;
            return new U128(lo, a.Hi - b.Hi - borrow);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal U128 Add(ulong value)
        {
            ulong lo = Lo + value;
            ulong carry = lo < Lo ? 1UL : 0UL;
            return new U128(lo, Hi + carry);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal ulong ShiftRight56() => (Lo >> 56) | (Hi << 8);
    }
#endif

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

        return false;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Scalar Arithmetic mod L = 2^446 - ell (14 x 32-bit limbs)
    // ─────────────────────────────────────────────────────────────────────────

    private static bool IsCanonicalScalar(ReadOnlySpan<byte> scalar57)
    {
        if (scalar57.Length != 57 || scalar57[56] != 0)
        {
            return false;
        }

        Span<uint> s = stackalloc uint[14];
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

        return false;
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
        for (var i = 0; i < 28; i++)
        {
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(digest114.Slice(i * 4, 4));
        }

        words[28] = (uint)(digest114[112] | (digest114[113] << 8));
        Reduce29ModL(words, output14);
    }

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

    private static void Reduce29ModL(ReadOnlySpan<uint> input29, Span<uint> output14)
    {
        Span<uint> hi1 = stackalloc uint[15];
        Span<uint> acc1 = stackalloc uint[22];
        Span<uint> hi2 = stackalloc uint[8];
        Span<uint> acc2 = stackalloc uint[15];
        Span<uint> sub = stackalloc uint[14];

        SplitAt446(input29, acc1[..14], hi1);
        MulEllAndAdd(hi1, acc1);

        SplitAt446(acc1, acc2[..14], hi2);
        MulEllAndAdd(hi2, acc2);

        var hi3 = (acc2[13] >> 30) | (acc2[14] << 2);
        for (var i = 0; i < 13; i++)
        {
            output14[i] = acc2[i];
        }

        output14[13] = acc2[13] & 0x3FFFFFFFU;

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

        ConditionalSubtractL(output14, sub);
        ConditionalSubtractL(output14, sub);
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
