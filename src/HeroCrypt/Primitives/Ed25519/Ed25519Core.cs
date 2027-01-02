using System.Buffers;
using System.Runtime.CompilerServices;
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
/// Uses radix-2^51 field arithmetic (<c>UInt128</c> on .NET 8+, 64x64-&gt;128 fallback on .NET Standard),
/// a constant-time 32x8 precomputed fixed-base table for signing/keygen, and width-5/6 wNAF Strauss
/// double-scalar multiplication for verification with zero heap allocations.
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

    /// <summary>Size of Ed25519 signatures in bytes (64 bytes as per RFC 8032).</summary>
    public const int SIGNATURE_SIZE = 64;

    /// <summary>Size of Ed25519 public keys in bytes (32 bytes as per RFC 8032).</summary>
    public const int PUBLIC_KEY_SIZE = 32;

    /// <summary>Size of Ed25519 private keys (seeds) in bytes (32 bytes as per RFC 8032).</summary>
    public const int PRIVATE_KEY_SIZE = 32;

    /// <summary>Size of expanded Ed25519 private keys (seed || publicKey) in bytes (64 bytes).</summary>
    public const int EXPANDED_PRIVATE_KEY_SIZE = 64;

    /// <summary>Size of canonical RFC 8410 DER SubjectPublicKeyInfo for Ed25519 in bytes (44 bytes).</summary>
    public const int SPKI_PUBLIC_KEY_SIZE = 44;

    /// <summary>Size of canonical RFC 8410 DER PKCS#8 PrivateKeyInfo for Ed25519 in bytes (48 bytes).</summary>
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

    /// <summary>Generates a new Ed25519 key pair.</summary>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("ED25519");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        SecureRandomNumberGenerator.Fill(privateKey);

        var publicKey = DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derives the public key from a private key (32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8).
    /// For 64-byte expanded keys, only the first 32 bytes (seed) are used.
    /// </summary>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>Statelessly derives the public key from a private key using the current security policy.</summary>
    internal static byte[] DerivePublicKeyStateless(ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return DerivePublicKeyCore(privateKey);
    }

    /// <summary>
    /// Signs a message using the private key (32-byte seed, 64-byte expanded key, or RFC 8410 DER PKCS#8).
    /// For 64-byte expanded keys, only the first 32 bytes (seed) are used.
    /// </summary>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        return SignCore(message, privateKey);
    }

    /// <summary>Statelessly signs a message using the current security policy.</summary>
    internal static byte[] SignStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return SignCore(message, privateKey);
    }

    /// <summary>Statelessly signs a message into a caller-provided buffer with zero heap allocations.</summary>
    internal static bool TrySign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, Span<byte> signature)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        Span<byte> seed = stackalloc byte[PRIVATE_KEY_SIZE];
        try
        {
            ExtractSeed(privateKey, seed);
            if (signature.Length < SIGNATURE_SIZE)
            {
                return false;
            }

            SharedImpl.Sign(message, seed, signature[..SIGNATURE_SIZE]);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Verifies a signature against a message using the public key (32-byte raw or 44-byte RFC 8410 DER SPKI).
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        policy.ValidateSignature("ED25519");
        return VerifyCore(message, signature, publicKey);
    }

    /// <summary>Statelessly verifies a signature using the current security policy.</summary>
    internal static bool VerifyStateless(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ED25519");
        return VerifyCore(message, signature, publicKey);
    }

    /// <summary>Validates an Ed25519 public key format and canonical point encoding using the current security policy.</summary>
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
            return SharedImpl.VerifyStrict(message, signature, rawPublicKey);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rawPublicKey);
        }
    }

    /// <summary>Exports an Ed25519 private key in canonical 48-byte RFC 8410 DER PKCS#8 format.</summary>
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

    /// <summary>Exports an Ed25519 private key in 64-byte expanded format (<c>seed || publicKey</c>).</summary>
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

    /// <summary>Exports an Ed25519 public key in canonical 44-byte RFC 8410 DER SubjectPublicKeyInfo format.</summary>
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
        if (!TryReadDerTlv(pkiContent, ref offset, 0x02, out var version) || version.Length != 1 || version[0] != 0x00)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RFC 8410 Ed25519 PKCS#8 version (expected 0).");
        }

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
/// High-performance, zero-allocation Ed25519 implementation using radix-2^51 field arithmetic,
/// a constant-time 32x8 precomputed basepoint table for signing, and width-5/6 wNAF Strauss
/// double-scalar multiplication for verification.
/// </summary>
internal sealed partial class Ed25519Impl
{
    private const int Sha512StackAllocThreshold = 4096;
    private const int Sha512PoolThreshold = 1024 * 1024;
    private const ulong Mask51 = 0x0007_FFFF_FFFF_FFFFUL;

    internal struct Fe51
    {
        internal ulong L0, L1, L2, L3, L4;

        internal Fe51(ulong l0, ulong l1, ulong l2, ulong l3, ulong l4)
        {
            L0 = l0; L1 = l1; L2 = l2; L3 = l3; L4 = l4;
        }
    }

    private struct PointExt
    {
        internal Fe51 X, Y, Z, T;
    }

    internal struct PointPrecomp
    {
        internal Fe51 YPlusX, YMinusX, XY2d;
    }

    internal struct PointCached
    {
        internal Fe51 YPlusX, YMinusX, Z, T2d;
    }

    private static readonly Fe51 FeZero = new(0, 0, 0, 0, 0);
    private static readonly Fe51 FeOne = new(1, 0, 0, 0, 0);

    // Exact static constants initialized deterministically from RFC 8032 little-endian bytes:
    private static readonly Fe51 ExactD;
    private static readonly Fe51 ExactD2;
    private static readonly Fe51 ExactSqrtM1;
    private static readonly Fe51 ExactBaseX;
    private static readonly Fe51 ExactBaseY;
    private static readonly PointPrecomp PrecompIdentity = new() { YPlusX = FeOne, YMinusX = FeOne, XY2d = FeZero };

    // Constant-time fixed-base table: BaseTable[pos * 8 + (j - 1)] = j * 256^pos * B for pos in 0..31, j in 1..8
    private static readonly PointPrecomp[] BaseTable;
    private static readonly PointPrecomp Base2Pow256;

    // Width-8 wNAF table for verification: BaseOddTable[k] = (2k + 1) * B for k in 0..63 (1, 3, ..., 127)
    private static readonly PointPrecomp[] BaseOddTable;

    // The group order L (as little-endian bytes)
    private static readonly byte[] L =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    static Ed25519Impl()
    {
        // Exact RFC 8032 constants in little-endian bytes (matching legacy Gf16 limb values identically)
        ReadOnlySpan<byte> dBytes =
        [
            0xA3, 0x78, 0x59, 0x13, 0xCA, 0x4D, 0xEB, 0x75,
            0xAB, 0xD8, 0x41, 0x41, 0x4D, 0x0A, 0x70, 0x00,
            0x98, 0xE8, 0x79, 0x77, 0x79, 0x40, 0xC7, 0x8C,
            0x73, 0xFE, 0x6F, 0x2B, 0xEE, 0x6C, 0x03, 0x52
        ];
        ReadOnlySpan<byte> d2Bytes =
        [
            0x59, 0xF1, 0xB2, 0x26, 0x94, 0x9B, 0xD6, 0xEB,
            0x56, 0xB1, 0x83, 0x82, 0x9A, 0x14, 0xE0, 0x00,
            0x30, 0xD1, 0xF3, 0xEE, 0xF2, 0x80, 0x8E, 0x19,
            0xE7, 0xFC, 0xDF, 0x56, 0xDC, 0xD9, 0x06, 0x24
        ];
        ReadOnlySpan<byte> iBytes =
        [
            0xB0, 0xA0, 0x0E, 0x4A, 0x27, 0x1B, 0xEE, 0xC4,
            0x78, 0xE4, 0x2F, 0xAD, 0x06, 0x18, 0x43, 0x2F,
            0xA7, 0xD7, 0xFB, 0x3D, 0x99, 0x00, 0x4D, 0x2B,
            0x0B, 0xDF, 0xC1, 0x4F, 0x80, 0x24, 0x83, 0x2B
        ];
        ReadOnlySpan<byte> bxBytes =
        [
            0x1A, 0xD5, 0x25, 0x8F, 0x60, 0x2D, 0x56, 0xC9,
            0xB2, 0xA7, 0x25, 0x95, 0x60, 0xC7, 0x2C, 0x69,
            0x5C, 0xDC, 0xD6, 0xFD, 0x31, 0xE2, 0xA4, 0xC0,
            0xFE, 0x53, 0x6E, 0xCD, 0xD3, 0x36, 0x69, 0x21
        ];
        ReadOnlySpan<byte> byBytes =
        [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
        ];

        FeFromBytes(out ExactD, dBytes);
        FeFromBytes(out ExactD2, d2Bytes);
        FeFromBytes(out ExactSqrtM1, iBytes);
        FeFromBytes(out ExactBaseX, bxBytes);
        FeFromBytes(out ExactBaseY, byBytes);

        PointExt b = default;
        b.X = ExactBaseX;
        b.Y = ExactBaseY;
        b.Z = FeOne;
        FeMul(out b.T, in ExactBaseX, in ExactBaseY);

        // Build 32x8 fixed-base table for constant-time signing
        BaseTable = new PointPrecomp[32 * 8];
        var curBase = b;
        for (var pos = 0; pos < 32; pos++)
        {
            var multiple = curBase;
            for (var j = 0; j < 8; j++)
            {
                ToPrecomp(out BaseTable[(pos * 8) + j], in multiple);
                if (j < 7)
                {
                    PointAdd(ref multiple, in curBase);
                }
            }

            // Advance curBase by 2^8 = 256
            for (var d = 0; d < 8; d++)
            {
                PointDouble(ref curBase);
            }
        }

        ToPrecomp(out Base2Pow256, in curBase);

        // Build odd multiples [1]B, [3]B, ..., [127]B for width-8 verification wNAF (single FeInvert)
        BaseOddTable = BuildOddPrecompTable(in b, 64);
    }

    /// <summary>Derives a 32-byte public key from the given 32-byte seed.</summary>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> seed)
    {
        var pk = new byte[32];
        DerivePublicKey(seed, pk);
        return pk;
    }

    /// <summary>Derives a 32-byte public key into <paramref name="publicKey"/> without heap allocations.</summary>
    public void DerivePublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
    {
        Span<byte> h = stackalloc byte[64];
        PointExt p = default;
        try
        {
            Sha512(seed, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            ScalarBase(out p, h[..32]);
            PackPoint(publicKey, in p);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
        }
    }

    /// <summary>Signs a message using the Ed25519 signature algorithm.</summary>
    public byte[] Sign(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sk)
    {
        var sig = new byte[64];
        Sign(m, sk, sig);
        return sig;
    }

    /// <summary>Signs a message into a caller-provided 64-byte buffer without heap allocations.</summary>
    public void Sign(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sk, Span<byte> sig)
    {
        Span<byte> h = stackalloc byte[64];
        Span<byte> pk = stackalloc byte[32];
        Span<byte> r = stackalloc byte[64];
        Span<byte> hram = stackalloc byte[64];
        Span<long> x = stackalloc long[64];
        PointExt pA = default;
        PointExt pR = default;
        try
        {
            Sha512(sk, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            // Derive public key point A = aB
            ScalarBase(out pA, h[..32]);

            // r = H(h[32..64] || m)
            Sha512(h[32..], m, r);
            Reduce(r);

            // R = rB
            ScalarBase(out pR, r[..32]);

            // Batch invert (pA.Z, pR.Z) with a single FeInvert (saves 255 squarings)
            FeMul(out var zProd, in pA.Z, in pR.Z);
            FeInvert(out var zProdInv, in zProd);
            FeMul(out var zInvA, in zProdInv, in pR.Z);
            FeMul(out var zInvR, in zProdInv, in pA.Z);

            PackPointWithZInv(pk, in pA, in zInvA);
            PackPointWithZInv(sig, in pR, in zInvR);

            // k = H(R || A || m)
            Sha512(sig[..32], pk, m, hram);
            Reduce(hram);

            // S = r + k*a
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
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(pk);
            SecureMemoryOperations.SecureClear(r);
            SecureMemoryOperations.SecureClear(hram);
            SecureMemoryOperations.SecureClear(x);
        }
    }

    /// <summary>
    /// Expands a 32-byte Ed25519 seed once into clamped scalar, nonce prefix, canonical public key,
    /// and a 32-entry width-7 affine wNAF precomputed table for <c>-A</c>.
    /// </summary>
    internal static void ExpandPrivateKeyForHandle(
        ReadOnlySpan<byte> seed32,
        Span<byte> scalar32,
        Span<byte> noncePrefix32,
        Span<byte> publicKey32,
        out PointPrecomp[] negAOddTable)
    {
        Span<byte> h = stackalloc byte[64];
        try
        {
            Sha512(seed32, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            h[..32].CopyTo(scalar32);
            h.Slice(32, 32).CopyTo(noncePrefix32);

            ScalarBase(out var pA, scalar32);
            PackPoint(publicKey32, in pA);

            PointExt negA = default;
            FeNeg(out negA.X, in pA.X);
            negA.Y = pA.Y;
            negA.Z = pA.Z;
            FeNeg(out negA.T, in pA.T);

            negAOddTable = BuildOddPrecompTable(in negA, 32);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
        }
    }

    /// <summary>
    /// Validates and precomputes a 32-entry width-7 affine wNAF table for <c>-A</c> from a raw 32-byte Ed25519 public key.
    /// </summary>
    internal static void PreparePublicKeyForHandle(
        ReadOnlySpan<byte> rawPublicKey32,
        out PointPrecomp[] negAOddTable,
        out bool isSmallOrder)
    {
        if (rawPublicKey32.Length != 32 || !XEdCanonical(rawPublicKey32, signBit: true) || !UnpackNeg(out var negA, rawPublicKey32))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                "Ed25519 public key is not a canonical point encoding.");
        }

        if ((rawPublicKey32[31] & 128) != 0 && FeIsZero(in negA.X))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                "Ed25519 public key is not a canonical point encoding.");
        }

        isSmallOrder = IsSmallOrder(in negA);
        negAOddTable = isSmallOrder ? [] : BuildOddPrecompTable(in negA, 32);
    }

    /// <summary>
    /// Signs a message using pre-expanded Ed25519 key material with a single basepoint scalar multiplication (0 B/op).
    /// </summary>
    internal static void SignPrecomputed(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> scalar32,
        ReadOnlySpan<byte> noncePrefix32,
        ReadOnlySpan<byte> publicKey32,
        Span<byte> signature64)
    {
        Span<byte> r = stackalloc byte[64];
        Span<byte> hram = stackalloc byte[64];
        Span<long> x = stackalloc long[64];
        try
        {
            Sha512(noncePrefix32, message, r);
            Reduce(r);

            ScalarBase(out var pR, r[..32]);
            PackPoint(signature64[..32], in pR);

            Sha512(signature64[..32], publicKey32, message, hram);
            Reduce(hram);

            for (var i = 0; i < 32; i++)
            {
                x[i] = r[i];
            }

            for (var i = 0; i < 32; i++)
            {
                for (var j = 0; j < 32; j++)
                {
                    x[i + j] += (long)hram[i] * scalar32[j];
                }
            }

            ModL(signature64, 32, x);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(r);
            SecureMemoryOperations.SecureClear(hram);
            SecureMemoryOperations.SecureClear(x);
        }
    }

    /// <summary>
    /// Verifies an Ed25519 signature using a precomputed 32-entry width-7 affine wNAF table for <c>-A</c> (0 B/op).
    /// </summary>
    internal static bool VerifyPrecomputed(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey32,
        PointPrecomp[] negAOddTable,
        bool isSmallOrder)
    {
        if (signature.Length != 64 || isSmallOrder)
        {
            return false;
        }

        var rSpan = signature[..32];
        var sSpan = signature.Slice(32, 32);
        if (!XEdCanonical(rSpan, signBit: true) || !IsScalarLessThanL(sSpan))
        {
            return false;
        }

        Span<byte> h = stackalloc byte[64];
        Span<byte> checkR = stackalloc byte[32];

        Sha512(rSpan, publicKey32, message, h);
        Reduce(h);

        DoubleScalarMultBaseAndPrecomputed(out var result, negAOddTable, h[..32], sSpan);
        PackPoint(checkR, in result);

        if (!SecureMemoryOperations.ConstantTimeEquals(rSpan, checkR))
        {
            return false;
        }

        return !IsSmallOrder(in result);
    }

    private static PointPrecomp[] BuildOddPrecompTable(in PointExt point, int count)
    {
        var table = new PointPrecomp[count];
        Span<PointExt> points = stackalloc PointExt[count];
        Span<Fe51> zPrefix = stackalloc Fe51[count];

        var twoP = point;
        PointDouble(ref twoP);
        ToCached(out var twoPCached, in twoP);

        var oddP = point;
        for (var i = 0; i < count; i++)
        {
            points[i] = oddP;
            if (i == 0)
            {
                zPrefix[0] = oddP.Z;
            }
            else
            {
                FeMul(out zPrefix[i], in zPrefix[i - 1], in oddP.Z);
            }

            if (i < count - 1)
            {
                PointAddCached(ref oddP, in twoPCached, negate: false);
            }
        }

        // Montgomery batch inversion: single FeInvert for all `count` affine entries
        FeInvert(out var zInvAcc, in zPrefix[count - 1]);
        for (var i = count - 1; i >= 0; i--)
        {
            Fe51 zInv;
            if (i == 0)
            {
                zInv = zInvAcc;
            }
            else
            {
                FeMul(out zInv, in zInvAcc, in zPrefix[i - 1]);
                FeMul(out zInvAcc, in zInvAcc, in points[i].Z);
            }

            FeMul(out var x, in points[i].X, in zInv);
            FeMul(out var y, in points[i].Y, in zInv);
            FeAdd(out table[i].YPlusX, in y, in x);
            FeSub(out table[i].YMinusX, in y, in x);
            FeMul(out var xy, in x, in y);
            FeMul(out table[i].XY2d, in xy, in ExactD2);
        }

        return table;
    }

    private static void DoubleScalarMultBaseAndPrecomputed(
        out PointExt r,
        PointPrecomp[] aTable,
        ReadOnlySpan<byte> aScalar,
        ReadOnlySpan<byte> bScalar)
    {
        Span<sbyte> aNaf = stackalloc sbyte[257];
        Span<sbyte> bNaf = stackalloc sbyte[257];
        ComputeWnaf(aScalar, width: 7, aNaf);
        ComputeWnaf(bScalar, width: 8, bNaf);

        var top = 256;
        while (top > 0 && aNaf[top] == 0 && bNaf[top] == 0)
        {
            top--;
        }

        SetIdentity(out r);
        for (var i = top; i >= 0; i--)
        {
            var ad = aNaf[i];
            var bd = bNaf[i];
            if (ad == 0 && bd == 0)
            {
                PointDoubleP2(ref r);
                continue;
            }

            PointDouble(ref r);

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

        if (!UnpackNeg(out var q, pk))
        {
            return false;
        }

        if ((pk[31] & 128) != 0 && FeIsZero(in q.X))
        {
            return false;
        }

        return true;
    }

    /// <summary>
    /// Verifies an Ed25519 signature strictly (decoding the public key once, throwing
    /// <see cref="KeyFormatException"/> on non-canonical public key encoding and
    /// <see cref="ArgumentException"/> on invalid signature length).
    /// </summary>
    internal bool VerifyStrict(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sm, ReadOnlySpan<byte> pk)
    {
        if (pk.Length != 32 || !XEdCanonical(pk, signBit: true) || !UnpackNeg(out var negA, pk))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                "Ed25519 public key is not a canonical point encoding.");
        }

        if ((pk[31] & 128) != 0 && FeIsZero(in negA.X))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                "Ed25519 public key is not a canonical point encoding.");
        }

        if (sm.Length != 64)
        {
            throw new ArgumentException("Signature must be 64 bytes", nameof(sm));
        }

        return VerifyDecoded(m, sm, pk, in negA);
    }

    /// <summary>
    /// Verifies an Ed25519 signature with strict RFC 8032 canonical checks
    /// and small-order rejection for both the public key and R point.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sm, ReadOnlySpan<byte> pk)
    {
        if (pk.Length != 32 || sm.Length != 64)
        {
            return false;
        }

        if (!XEdCanonical(pk, signBit: true) || !UnpackNeg(out var negA, pk))
        {
            return false;
        }

        if ((pk[31] & 128) != 0 && FeIsZero(in negA.X))
        {
            return false;
        }

        return VerifyDecoded(m, sm, pk, in negA);
    }

    private static bool VerifyDecoded(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sm, ReadOnlySpan<byte> pk, in PointExt negA)
    {
        var rSpan = sm[..32];
        var sSpan = sm.Slice(32, 32);
        if (!XEdCanonical(rSpan, signBit: true) || !IsScalarLessThanL(sSpan))
        {
            return false;
        }

        // Reject small-order public key A (negA holds -A, same order)
        if (IsSmallOrder(in negA))
        {
            return false;
        }

        Span<byte> h = stackalloc byte[64];
        Span<byte> checkR = stackalloc byte[32];

        // k = H(R || A || m)
        Sha512(rSpan, pk, m, h);
        Reduce(h);

        // Compute R' = [S]B + [k](-A) via width-5/6 wNAF Strauss joint scalar multiplication
        DoubleScalarMultBaseAndPoint(out var result, in negA, h[..32], sSpan);
        PackPoint(checkR, in result);

        // PackPoint always outputs canonical encoding (y < p, sign bit 0 when x == 0) of an on-curve point.
        if (!SecureMemoryOperations.ConstantTimeEquals(rSpan, checkR))
        {
            return false;
        }

        // Reject small-order R (result == R once canonical encoding matches)
        return !IsSmallOrder(in result);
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

    private static bool IsSmallOrder(in PointExt point)
    {
        var doubled = point;
        PointDoubleP2(ref doubled);
        PointDoubleP2(ref doubled);
        PointDoubleP2(ref doubled);

        FeSub(out var diff, in doubled.Y, in doubled.Z);
        return FeIsZero(in doubled.X) && FeIsZero(in diff);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Radix-2^51 Field Arithmetic mod p = 2^255 - 19
    // ─────────────────────────────────────────────────────────────────────────

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeAdd(out Fe51 r, in Fe51 a, in Fe51 b)
    {
        r.L0 = a.L0 + b.L0;
        r.L1 = a.L1 + b.L1;
        r.L2 = a.L2 + b.L2;
        r.L3 = a.L3 + b.L3;
        r.L4 = a.L4 + b.L4;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSub(out Fe51 r, in Fe51 a, in Fe51 b)
    {
        // Add 4*p so inputs up to < 4*p never underflow
        const ulong fourP0 = 0x001F_FFFF_FFFF_FFB4UL;
        const ulong fourP = 0x001F_FFFF_FFFF_FFFCUL;

        ulong l0 = a.L0 + fourP0 - b.L0;
        ulong l1 = a.L1 + fourP - b.L1;
        ulong l2 = a.L2 + fourP - b.L2;
        ulong l3 = a.L3 + fourP - b.L3;
        ulong l4 = a.L4 + fourP - b.L4;

        ulong c = l0 >> 51; l0 &= Mask51; l1 += c;
        c = l1 >> 51; l1 &= Mask51; l2 += c;
        c = l2 >> 51; l2 &= Mask51; l3 += c;
        c = l3 >> 51; l3 &= Mask51; l4 += c;
        c = l4 >> 51; l4 &= Mask51; l0 += c * 19;
        c = l0 >> 51; l0 &= Mask51; l1 += c;

        r.L0 = l0; r.L1 = l1; r.L2 = l2; r.L3 = l3; r.L4 = l4;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSub2P(out Fe51 r, in Fe51 a, in Fe51 b)
    {
        // Add 2*p without carrying; safe when b < 2*p (inputs from FeMul/FeSqr/FeAdd)
        const ulong twoP0 = 0x000F_FFFF_FFFF_FFDAUL;
        const ulong twoP = 0x000F_FFFF_FFFF_FFFEUL;

        r.L0 = a.L0 + twoP0 - b.L0;
        r.L1 = a.L1 + twoP - b.L1;
        r.L2 = a.L2 + twoP - b.L2;
        r.L3 = a.L3 + twoP - b.L3;
        r.L4 = a.L4 + twoP - b.L4;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeNeg(out Fe51 r, in Fe51 a) => FeSub(out r, in FeZero, in a);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCarry(ref Fe51 h)
    {
        ulong c = h.L0 >> 51; h.L0 &= Mask51; h.L1 += c;
        c = h.L1 >> 51; h.L1 &= Mask51; h.L2 += c;
        c = h.L2 >> 51; h.L2 &= Mask51; h.L3 += c;
        c = h.L3 >> 51; h.L3 &= Mask51; h.L4 += c;
        c = h.L4 >> 51; h.L4 &= Mask51; h.L0 += c * 19;
        c = h.L0 >> 51; h.L0 &= Mask51; h.L1 += c;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAcc(ref ulong lo, ref ulong hi, ulong a, ulong b)
    {
        ulong pHi = Math.BigMul(a, b, out ulong pLo);
        lo += pLo;
        hi += pHi + (lo < pLo ? 1UL : 0UL);
    }
#endif

    private static void FeMul(out Fe51 r, in Fe51 a, in Fe51 b)
    {
#if NET8_0_OR_GREATER
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3, b4 = b.L4;
        ulong b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;

        ulong hi = Math.BigMul(a0, b0, out ulong lo);
        MulAcc(ref lo, ref hi, a1, b4_19);
        MulAcc(ref lo, ref hi, a2, b3_19);
        MulAcc(ref lo, ref hi, a3, b2_19);
        MulAcc(ref lo, ref hi, a4, b1_19);
        ulong r0 = lo & Mask51;
        ulong c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0, b1);
        MulAcc(ref lo, ref hi, a1, b0);
        MulAcc(ref lo, ref hi, a2, b4_19);
        MulAcc(ref lo, ref hi, a3, b3_19);
        MulAcc(ref lo, ref hi, a4, b2_19);
        ulong r1 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0, b2);
        MulAcc(ref lo, ref hi, a1, b1);
        MulAcc(ref lo, ref hi, a2, b0);
        MulAcc(ref lo, ref hi, a3, b4_19);
        MulAcc(ref lo, ref hi, a4, b3_19);
        ulong r2 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0, b3);
        MulAcc(ref lo, ref hi, a1, b2);
        MulAcc(ref lo, ref hi, a2, b1);
        MulAcc(ref lo, ref hi, a3, b0);
        MulAcc(ref lo, ref hi, a4, b4_19);
        ulong r3 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0, b4);
        MulAcc(ref lo, ref hi, a1, b3);
        MulAcc(ref lo, ref hi, a2, b2);
        MulAcc(ref lo, ref hi, a3, b1);
        MulAcc(ref lo, ref hi, a4, b0);
        ulong r4 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#else
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3, b4 = b.L4;
        ulong b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;

        U128 h0 = U128.Mul(a0, b0) + U128.Mul(a1, b4_19) + U128.Mul(a2, b3_19) + U128.Mul(a3, b2_19) + U128.Mul(a4, b1_19);
        U128 h1 = U128.Mul(a0, b1) + U128.Mul(a1, b0) + U128.Mul(a2, b4_19) + U128.Mul(a3, b3_19) + U128.Mul(a4, b2_19);
        U128 h2 = U128.Mul(a0, b2) + U128.Mul(a1, b1) + U128.Mul(a2, b0) + U128.Mul(a3, b4_19) + U128.Mul(a4, b3_19);
        U128 h3 = U128.Mul(a0, b3) + U128.Mul(a1, b2) + U128.Mul(a2, b1) + U128.Mul(a3, b0) + U128.Mul(a4, b4_19);
        U128 h4 = U128.Mul(a0, b4) + U128.Mul(a1, b3) + U128.Mul(a2, b2) + U128.Mul(a3, b1) + U128.Mul(a4, b0);

        ulong c = h0.ShiftRight51(); ulong r0 = h0.Lo & Mask51;
        h1 = h1.Add(c); c = h1.ShiftRight51(); ulong r1 = h1.Lo & Mask51;
        h2 = h2.Add(c); c = h2.ShiftRight51(); ulong r2 = h2.Lo & Mask51;
        h3 = h3.Add(c); c = h3.ShiftRight51(); ulong r3 = h3.Lo & Mask51;
        h4 = h4.Add(c); c = h4.ShiftRight51(); ulong r4 = h4.Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#endif
    }

    private static void FeSqr(out Fe51 r, in Fe51 a)
    {
#if NET8_0_OR_GREATER
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong a0_2 = a0 * 2, a1_2 = a1 * 2;
        ulong a1_38 = a1 * 38, a2_38 = a2 * 38, a3_38 = a3 * 38, a4_19 = a4 * 19;

        ulong hi = Math.BigMul(a0, a0, out ulong lo);
        MulAcc(ref lo, ref hi, a1_38, a4);
        MulAcc(ref lo, ref hi, a2_38, a3);
        ulong r0 = lo & Mask51;
        ulong c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0_2, a1);
        MulAcc(ref lo, ref hi, a2_38, a4);
        MulAcc(ref lo, ref hi, a3 * 19, a3);
        ulong r1 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0_2, a2);
        MulAcc(ref lo, ref hi, a1, a1);
        MulAcc(ref lo, ref hi, a3_38, a4);
        ulong r2 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0_2, a3);
        MulAcc(ref lo, ref hi, a1_2, a2);
        MulAcc(ref lo, ref hi, a4_19, a4);
        ulong r3 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        lo = c; hi = 0;
        MulAcc(ref lo, ref hi, a0_2, a4);
        MulAcc(ref lo, ref hi, a1_2, a3);
        MulAcc(ref lo, ref hi, a2, a2);
        ulong r4 = lo & Mask51;
        c = (lo >> 51) | (hi << 13);

        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#else
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong a0_2 = a0 * 2, a1_2 = a1 * 2;
        ulong a1_38 = a1 * 38, a2_38 = a2 * 38, a3_38 = a3 * 38, a4_19 = a4 * 19;

        U128 h0 = U128.Mul(a0, a0) + U128.Mul(a1_38, a4) + U128.Mul(a2_38, a3);
        U128 h1 = U128.Mul(a0_2, a1) + U128.Mul(a2_38, a4) + U128.Mul(a3 * 19, a3);
        U128 h2 = U128.Mul(a0_2, a2) + U128.Mul(a1, a1) + U128.Mul(a3_38, a4);
        U128 h3 = U128.Mul(a0_2, a3) + U128.Mul(a1_2, a2) + U128.Mul(a4_19, a4);
        U128 h4 = U128.Mul(a0_2, a4) + U128.Mul(a1_2, a3) + U128.Mul(a2, a2);

        ulong c = h0.ShiftRight51(); ulong r0 = h0.Lo & Mask51;
        h1 = h1.Add(c); c = h1.ShiftRight51(); ulong r1 = h1.Lo & Mask51;
        h2 = h2.Add(c); c = h2.ShiftRight51(); ulong r2 = h2.Lo & Mask51;
        h3 = h3.Add(c); c = h3.ShiftRight51(); ulong r3 = h3.Lo & Mask51;
        h4 = h4.Add(c); c = h4.ShiftRight51(); ulong r4 = h4.Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#endif
    }

    private static void FeSqrN(ref Fe51 a, int count)
    {
        for (var i = 0; i < count; i++)
        {
            FeSqr(out a, in a);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCSwap(ref Fe51 a, ref Fe51 b, int swap)
    {
        ulong mask = unchecked(0UL - (ulong)(swap & 1));
        ulong t;
        t = mask & (a.L0 ^ b.L0); a.L0 ^= t; b.L0 ^= t;
        t = mask & (a.L1 ^ b.L1); a.L1 ^= t; b.L1 ^= t;
        t = mask & (a.L2 ^ b.L2); a.L2 ^= t; b.L2 ^= t;
        t = mask & (a.L3 ^ b.L3); a.L3 ^= t; b.L3 ^= t;
        t = mask & (a.L4 ^ b.L4); a.L4 ^= t; b.L4 ^= t;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCMov(ref Fe51 r, in Fe51 x, int move)
    {
        ulong mask = unchecked(0UL - (ulong)(move & 1));
        r.L0 ^= mask & (r.L0 ^ x.L0);
        r.L1 ^= mask & (r.L1 ^ x.L1);
        r.L2 ^= mask & (r.L2 ^ x.L2);
        r.L3 ^= mask & (r.L3 ^ x.L3);
        r.L4 ^= mask & (r.L4 ^ x.L4);
    }

    private static void FeFromBytes(out Fe51 r, ReadOnlySpan<byte> s)
    {
        ulong w0 = ReadUInt64LE(s, 0);
        ulong w1 = ReadUInt64LE(s, 6);
        ulong w2 = ReadUInt64LE(s, 12);
        ulong w3 = ReadUInt64LE(s, 19);
        ulong w4 = ReadUInt64LE(s, 24);

        r.L0 = w0 & Mask51;
        r.L1 = (w1 >> 3) & Mask51;
        r.L2 = (w2 >> 6) & Mask51;
        r.L3 = (w3 >> 1) & Mask51;
        r.L4 = (w4 >> 12) & Mask51;
    }

    private static void FeCanonicalize(ref Fe51 h)
    {
        FeCarry(ref h);
        FeCarry(ref h);

        // Compute q = (h + 19) >> 255
        ulong q = (h.L0 + 19) >> 51;
        q = (h.L1 + q) >> 51;
        q = (h.L2 + q) >> 51;
        q = (h.L3 + q) >> 51;
        q = (h.L4 + q) >> 51;

        h.L0 += 19 * q;
        ulong c = h.L0 >> 51; h.L0 &= Mask51;
        h.L1 += c; c = h.L1 >> 51; h.L1 &= Mask51;
        h.L2 += c; c = h.L2 >> 51; h.L2 &= Mask51;
        h.L3 += c; c = h.L3 >> 51; h.L3 &= Mask51;
        h.L4 += c; h.L4 &= Mask51;
    }

    private static void FeToBytes(Span<byte> s, in Fe51 input)
    {
        var h = input;
        FeCanonicalize(ref h);

        ulong h0 = h.L0, h1 = h.L1, h2 = h.L2, h3 = h.L3, h4 = h.L4;
        WriteUInt64LE(s, 0, h0 | (h1 << 51));
        WriteUInt64LE(s, 8, (h1 >> 13) | (h2 << 38));
        WriteUInt64LE(s, 16, (h2 >> 26) | (h3 << 25));
        WriteUInt64LE(s, 24, (h3 >> 39) | (h4 << 12));
    }

    private static bool FeIsZero(in Fe51 input)
    {
        var h = input;
        FeCanonicalize(ref h);
        return (h.L0 | h.L1 | h.L2 | h.L3 | h.L4) == 0;
    }

    private static int FeIsNegative(in Fe51 input)
    {
        var h = input;
        FeCanonicalize(ref h);
        return (int)(h.L0 & 1);
    }

    // Optimal ref10 addition chain: 250 squarings + 10 muls -> returns z^(2^250 - 1)
    private static void FePow250Minus1(out Fe51 t8, in Fe51 z, out Fe51 z11)
    {
        FeSqr(out var t0, in z);        // 2^1
        FeSqr(out var t1a, in t0);      // 2^2
        FeSqr(out var t1b, in t1a);     // 2^3
        FeMul(out var t1c, in z, in t1b);   // 2^3 + 1 = 9
        FeMul(out z11, in t0, in t1c);      // 9 + 2 = 11
        FeSqr(out var t2a, in z11);         // 22
        FeMul(out var t1, in t1c, in t2a);  // 2^5 - 1

        var t2 = t1; FeSqrN(ref t2, 5);
        FeMul(out t2, in t2, in t1);    // 2^10 - 1

        var t3 = t2; FeSqrN(ref t3, 10);
        FeMul(out t3, in t3, in t2);    // 2^20 - 1

        var t4 = t3; FeSqrN(ref t4, 20);
        FeMul(out t4, in t4, in t3);    // 2^40 - 1

        var t5 = t4; FeSqrN(ref t5, 10);
        FeMul(out t5, in t5, in t2);    // 2^50 - 1

        var t6 = t5; FeSqrN(ref t6, 50);
        FeMul(out t6, in t6, in t5);    // 2^100 - 1

        var t7 = t6; FeSqrN(ref t7, 100);
        FeMul(out t7, in t7, in t6);    // 2^200 - 1

        t8 = t7; FeSqrN(ref t8, 50);
        FeMul(out t8, in t8, in t5);    // 2^250 - 1
    }

    private static void FeInvert(out Fe51 r, in Fe51 z)
    {
        FePow250Minus1(out var t, in z, out var z11);
        FeSqrN(ref t, 5);
        FeMul(out r, in t, in z11);
    }

    private static void FePow2523(out Fe51 r, in Fe51 z)
    {
        FePow250Minus1(out var t, in z, out _);
        FeSqrN(ref t, 2);
        FeMul(out r, in t, in z);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Extended Twisted Edwards Coordinates (a = -1)
    // ─────────────────────────────────────────────────────────────────────────

    private static void SetIdentity(out PointExt r)
    {
        r.X = FeZero;
        r.Y = FeOne;
        r.Z = FeOne;
        r.T = FeZero;
    }

    private static void ToPrecomp(out PointPrecomp r, in PointExt p)
    {
        FeInvert(out var zInv, in p.Z);
        FeMul(out var x, in p.X, in zInv);
        FeMul(out var y, in p.Y, in zInv);
        FeAdd(out r.YPlusX, in y, in x);
        FeSub(out r.YMinusX, in y, in x);
        FeMul(out var xy, in x, in y);
        FeMul(out r.XY2d, in xy, in ExactD2);
    }

    private static void ToCached(out PointCached r, in PointExt p)
    {
        FeAdd(out r.YPlusX, in p.Y, in p.X);
        FeSub(out r.YMinusX, in p.Y, in p.X);
        r.Z = p.Z;
        FeMul(out r.T2d, in p.T, in ExactD2);
    }

    private static void PointDouble(ref PointExt r)
    {
        FeSqr(out var a, in r.X);
        FeSqr(out var b, in r.Y);
        FeSqr(out var c0, in r.Z);
        FeAdd(out var c, in c0, in c0);
        FeAdd(out var h, in a, in b);
        FeAdd(out var xpy, in r.X, in r.Y);
        FeSqr(out var s, in xpy);
        FeSub2P(out var e, in h, in s);
        FeSub2P(out var g, in a, in b);
        FeAdd(out var f, in c, in g);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
        FeMul(out r.T, in e, in h);
    }

    private static void PointDoubleP2(ref PointExt r)
    {
        FeSqr(out var a, in r.X);
        FeSqr(out var b, in r.Y);
        FeSqr(out var c0, in r.Z);
        FeAdd(out var c, in c0, in c0);
        FeAdd(out var h, in a, in b);
        FeAdd(out var xpy, in r.X, in r.Y);
        FeSqr(out var s, in xpy);
        FeSub2P(out var e, in h, in s);
        FeSub2P(out var g, in a, in b);
        FeAdd(out var f, in c, in g);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
    }

    private static void PointAddPrecomp(ref PointExt r, in PointPrecomp q, bool negate)
    {
        FeSub2P(out var ymx1, in r.Y, in r.X);
        FeAdd(out var ypx1, in r.Y, in r.X);
        Fe51 a, b, f, g;
        FeMul(out var c, in r.T, in q.XY2d);
        FeAdd(out var d, in r.Z, in r.Z);
        if (negate)
        {
            FeMul(out a, in ymx1, in q.YPlusX);
            FeMul(out b, in ypx1, in q.YMinusX);
            FeAdd(out f, in d, in c);
            FeSub2P(out g, in d, in c);
        }
        else
        {
            FeMul(out a, in ymx1, in q.YMinusX);
            FeMul(out b, in ypx1, in q.YPlusX);
            FeSub2P(out f, in d, in c);
            FeAdd(out g, in d, in c);
        }

        FeSub2P(out var e, in b, in a);
        FeAdd(out var h, in b, in a);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
        FeMul(out r.T, in e, in h);
    }

    private static void PointAddPrecompP2(ref PointExt r, in PointPrecomp q, bool negate)
    {
        FeSub2P(out var ymx1, in r.Y, in r.X);
        FeAdd(out var ypx1, in r.Y, in r.X);
        Fe51 a, b, f, g;
        FeMul(out var c, in r.T, in q.XY2d);
        FeAdd(out var d, in r.Z, in r.Z);
        if (negate)
        {
            FeMul(out a, in ymx1, in q.YPlusX);
            FeMul(out b, in ypx1, in q.YMinusX);
            FeAdd(out f, in d, in c);
            FeSub2P(out g, in d, in c);
        }
        else
        {
            FeMul(out a, in ymx1, in q.YMinusX);
            FeMul(out b, in ypx1, in q.YPlusX);
            FeSub2P(out f, in d, in c);
            FeAdd(out g, in d, in c);
        }

        FeSub2P(out var e, in b, in a);
        FeAdd(out var h, in b, in a);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
    }

    private static void PointAddCached(ref PointExt r, in PointCached q, bool negate)
    {
        FeSub2P(out var ymx1, in r.Y, in r.X);
        FeAdd(out var ypx1, in r.Y, in r.X);
        Fe51 a, b, f, g;
        FeMul(out var c, in r.T, in q.T2d);
        FeMul(out var d0, in r.Z, in q.Z);
        FeAdd(out var d, in d0, in d0);
        if (negate)
        {
            FeMul(out a, in ymx1, in q.YPlusX);
            FeMul(out b, in ypx1, in q.YMinusX);
            FeAdd(out f, in d, in c);
            FeSub2P(out g, in d, in c);
        }
        else
        {
            FeMul(out a, in ymx1, in q.YMinusX);
            FeMul(out b, in ypx1, in q.YPlusX);
            FeSub2P(out f, in d, in c);
            FeAdd(out g, in d, in c);
        }

        FeSub2P(out var e, in b, in a);
        FeAdd(out var h, in b, in a);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
        FeMul(out r.T, in e, in h);
    }

    private static void PointAddCachedP2(ref PointExt r, in PointCached q, bool negate)
    {
        FeSub2P(out var ymx1, in r.Y, in r.X);
        FeAdd(out var ypx1, in r.Y, in r.X);
        Fe51 a, b, f, g;
        FeMul(out var c, in r.T, in q.T2d);
        FeMul(out var d0, in r.Z, in q.Z);
        FeAdd(out var d, in d0, in d0);
        if (negate)
        {
            FeMul(out a, in ymx1, in q.YPlusX);
            FeMul(out b, in ypx1, in q.YMinusX);
            FeAdd(out f, in d, in c);
            FeSub2P(out g, in d, in c);
        }
        else
        {
            FeMul(out a, in ymx1, in q.YMinusX);
            FeMul(out b, in ypx1, in q.YPlusX);
            FeSub2P(out f, in d, in c);
            FeAdd(out g, in d, in c);
        }

        FeSub2P(out var e, in b, in a);
        FeAdd(out var h, in b, in a);

        FeMul(out r.X, in e, in f);
        FeMul(out r.Y, in g, in h);
        FeMul(out r.Z, in f, in g);
    }

    private static void PointAdd(ref PointExt r, in PointExt q)
    {
        ToCached(out var cached, in q);
        PointAddCached(ref r, in cached, negate: false);
    }

    private static void PackPoint(Span<byte> r, in PointExt p)
    {
        FeInvert(out var zInv, in p.Z);
        PackPointWithZInv(r, in p, in zInv);
    }

    private static void PackPointWithZInv(Span<byte> r, in PointExt p, in Fe51 zInv)
    {
        FeMul(out var x, in p.X, in zInv);
        FeMul(out var y, in p.Y, in zInv);
        FeToBytes(r, in y);
        r[31] ^= (byte)(FeIsNegative(in x) << 7);
    }

    private static bool UnpackNeg(out PointExt r, ReadOnlySpan<byte> p)
    {
        r = default;
        r.Z = FeOne;
        FeFromBytes(out r.Y, p);

        FeSqr(out var y2, in r.Y);
        FeMul(out var y2d, in y2, in ExactD);
        FeSub(out var num, in y2, in FeOne);
        FeAdd(out var den, in FeOne, in y2d);

        FeSqr(out var den2, in den);
        FeSqr(out var den4, in den2);
        FeMul(out var den6, in den4, in den2);
        FeMul(out var t0, in den6, in num);
        FeMul(out var t1, in t0, in den);

        FePow2523(out var t2, in t1);
        FeMul(out var t3, in t2, in num);
        FeMul(out var t4, in t3, in den);
        FeMul(out var t5, in t4, in den);
        FeMul(out r.X, in t5, in den);

        FeSqr(out var chk0, in r.X);
        FeMul(out var chk1, in chk0, in den);
        FeSub(out var diff, in chk1, in num);
        if (!FeIsZero(in diff))
        {
            FeMul(out r.X, in r.X, in ExactSqrtM1);
        }

        FeSqr(out var chk2, in r.X);
        FeMul(out var chk3, in chk2, in den);
        FeSub(out diff, in chk3, in num);
        if (!FeIsZero(in diff))
        {
            return false;
        }

        if (FeIsNegative(in r.X) == (p[31] >> 7))
        {
            FeNeg(out r.X, in r.X);
        }

        FeMul(out r.T, in r.X, in r.Y);
        return true;
    }

    /// <summary>
    /// Constant-time fixed-base scalar multiplication <c>[s]B</c> using the 32x8 precomputed table
    /// (64 signed radix-16 digits -> 64 mixed adds + 4 doublings).
    /// </summary>
    private static void ScalarBase(out PointExt r, ReadOnlySpan<byte> s)
    {
        Span<int> e = stackalloc int[64];
        try
        {
            for (var i = 0; i < 32; i++)
            {
                e[2 * i] = s[i] & 0x0F;
                e[(2 * i) + 1] = (s[i] >> 4) & 0x0F;
            }

            var carry = 0;
            for (var i = 0; i < 63; i++)
            {
                e[i] += carry;
                carry = (e[i] + 8) >> 4;
                e[i] -= carry << 4;
            }

            e[63] += carry;
            var overflowCarry = (e[63] + 8) >> 4;
            e[63] -= overflowCarry << 4;

            SetIdentity(out r);
            PointPrecomp t;

            // Odd digits (indices 1, 3, ..., 63)
            for (var i = 1; i < 64; i += 2)
            {
                SelectPrecomp(out t, i >> 1, e[i]);
                PointAddPrecomp(ref r, in t, negate: false);
            }

            // Multiply by 16 (first 3 doublings skip T coordinate)
            PointDoubleP2(ref r);
            PointDoubleP2(ref r);
            PointDoubleP2(ref r);
            PointDouble(ref r);

            // Even digits (indices 0, 2, ..., 62)
            for (var i = 0; i < 64; i += 2)
            {
                SelectPrecomp(out t, i >> 1, e[i]);
                PointAddPrecomp(ref r, in t, negate: false);
            }

            // If bit 255 carried out (16^64 = 2^256), add 2^256 * B in constant time
            t = PrecompIdentity;
            CMovPrecomp(ref t, in Base2Pow256, overflowCarry & 1);
            PointAddPrecomp(ref r, in t, negate: false);
        }
        finally
        {
            for (var i = 0; i < 64; i++)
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

        FeCSwap(ref t.YPlusX, ref t.YMinusX, bnegative);
        FeSub2P(out var negXy2d, in FeZero, in t.XY2d);
        FeCMov(ref t.XY2d, in negXy2d, bnegative);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int Equal(int a, int b)
    {
        var x = (uint)(a ^ b);
        return (int)((x - 1) >> 31);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CMovPrecomp(ref PointPrecomp t, in PointPrecomp u, int move)
    {
        FeCMov(ref t.YPlusX, in u.YPlusX, move);
        FeCMov(ref t.YMinusX, in u.YMinusX, move);
        FeCMov(ref t.XY2d, in u.XY2d, move);
    }

    /// <summary>
    /// Variable-time width-5/8 wNAF Strauss double-scalar multiplication <c>[s]B + [a]A</c>
    /// for public signature verification inputs only.
    /// </summary>
    private static void DoubleScalarMultBaseAndPoint(
        out PointExt r,
        in PointExt aPoint,
        ReadOnlySpan<byte> aScalar,
        ReadOnlySpan<byte> bScalar)
    {
        Span<sbyte> aNaf = stackalloc sbyte[257];
        Span<sbyte> bNaf = stackalloc sbyte[257];
        ComputeWnaf(aScalar, width: 5, aNaf);
        ComputeWnaf(bScalar, width: 8, bNaf);

        // Precompute odd multiples [1]A, [3]A, ..., [15]A
        Span<PointCached> aTable = stackalloc PointCached[8];
        var twoA = aPoint;
        PointDouble(ref twoA);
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

        var top = 256;
        while (top > 0 && aNaf[top] == 0 && bNaf[top] == 0)
        {
            top--;
        }

        SetIdentity(out r);
        for (var i = top; i >= 0; i--)
        {
            var ad = aNaf[i];
            var bd = bNaf[i];
            if (ad == 0 && bd == 0)
            {
                PointDoubleP2(ref r);
                continue;
            }

            PointDouble(ref r);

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

    private static void ComputeWnaf(ReadOnlySpan<byte> scalar32, int width, Span<sbyte> naf)
    {
        var half = 1 << (width - 1);
        var window = 1 << width;
        var mask = (ulong)(window - 1);

        ulong w0 = ReadUInt64LE(scalar32, 0);
        ulong w1 = ReadUInt64LE(scalar32, 8);
        ulong w2 = ReadUInt64LE(scalar32, 16);
        ulong w3 = ReadUInt64LE(scalar32, 24);
        ulong w4 = 0;

        for (var i = 0; i <= 256; i++)
        {
            if ((w0 & 1) != 0)
            {
                var d = (int)(w0 & mask);
                if (d >= half)
                {
                    d -= window;
                }

                naf[i] = (sbyte)d;
                if (d > 0)
                {
                    w0 -= (ulong)d;
                }
                else
                {
                    ulong add = (ulong)(-d);
                    ulong prev = w0;
                    w0 += add;
                    if (w0 < prev)
                    {
                        if (++w1 == 0 && ++w2 == 0 && ++w3 == 0)
                        {
                            w4++;
                        }
                    }
                }
            }
            else
            {
                naf[i] = 0;
            }

            w0 = (w0 >> 1) | (w1 << 63);
            w1 = (w1 >> 1) | (w2 << 63);
            w2 = (w2 >> 1) | (w3 << 63);
            w3 = (w3 >> 1) | (w4 << 63);
            w4 >>= 1;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64LE(ReadOnlySpan<byte> s, int offset) =>
        s[offset]
        | ((ulong)s[offset + 1] << 8)
        | ((ulong)s[offset + 2] << 16)
        | ((ulong)s[offset + 3] << 24)
        | ((ulong)s[offset + 4] << 32)
        | ((ulong)s[offset + 5] << 40)
        | ((ulong)s[offset + 6] << 48)
        | ((ulong)s[offset + 7] << 56);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt64LE(Span<byte> d, int offset, ulong v)
    {
        d[offset] = (byte)v;
        d[offset + 1] = (byte)(v >> 8);
        d[offset + 2] = (byte)(v >> 16);
        d[offset + 3] = (byte)(v >> 24);
        d[offset + 4] = (byte)(v >> 32);
        d[offset + 5] = (byte)(v >> 40);
        d[offset + 6] = (byte)(v >> 48);
        d[offset + 7] = (byte)(v >> 56);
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

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal U128 Add(ulong value)
        {
            ulong lo = Lo + value;
            ulong carry = lo < Lo ? 1UL : 0UL;
            return new U128(lo, Hi + carry);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal ulong ShiftRight51() => (Lo >> 51) | (Hi << 13);
    }
#endif

    private static void ModL(Span<byte> r, int roff, Span<long> x)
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

    private static void Reduce(Span<byte> r)
    {
        Span<long> x = stackalloc long[64];
        try
        {
            for (var i = 0; i < 64; i++)
            {
                x[i] = r[i];
            }

            r.Clear();
            ModL(r, 0, x);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(x);
        }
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
        SHA512.TryHashData(data, destination, out _);
#endif
    }

    private static void Sha512(ReadOnlySpan<byte> part1, ReadOnlySpan<byte> part2, Span<byte> destination)
    {
#if !NETSTANDARD
        var totalLength = checked(part1.Length + part2.Length);
        if (totalLength <= Sha512StackAllocThreshold)
        {
            Span<byte> buffer = stackalloc byte[totalLength];
            try
            {
                part1.CopyTo(buffer);
                part2.CopyTo(buffer[part1.Length..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(buffer);
            }

            return;
        }

        if (totalLength <= Sha512PoolThreshold)
        {
            var rented = ArrayPool<byte>.Shared.Rent(totalLength);
            try
            {
                var buffer = rented.AsSpan(0, totalLength);
                part1.CopyTo(buffer);
                part2.CopyTo(buffer[part1.Length..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(rented.AsSpan(0, totalLength));
                ArrayPool<byte>.Shared.Return(rented);
            }

            return;
        }
#endif
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
#if NETSTANDARD2_0
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        FinishHash(hasher, destination);
#else
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.TryGetHashAndReset(destination, out _);
#endif
    }

    private static void Sha512(
        ReadOnlySpan<byte> part1,
        ReadOnlySpan<byte> part2,
        ReadOnlySpan<byte> part3,
        Span<byte> destination)
    {
#if !NETSTANDARD
        var totalLength = checked(part1.Length + part2.Length + part3.Length);
        if (totalLength <= Sha512StackAllocThreshold)
        {
            Span<byte> buffer = stackalloc byte[totalLength];
            try
            {
                part1.CopyTo(buffer);
                part2.CopyTo(buffer[part1.Length..]);
                part3.CopyTo(buffer[(part1.Length + part2.Length)..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(buffer);
            }

            return;
        }

        if (totalLength <= Sha512PoolThreshold)
        {
            var rented = ArrayPool<byte>.Shared.Rent(totalLength);
            try
            {
                var buffer = rented.AsSpan(0, totalLength);
                part1.CopyTo(buffer);
                part2.CopyTo(buffer[part1.Length..]);
                part3.CopyTo(buffer[(part1.Length + part2.Length)..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(rented.AsSpan(0, totalLength));
                ArrayPool<byte>.Shared.Return(rented);
            }

            return;
        }
#endif
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
#if NETSTANDARD2_0
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        AppendSpan(hasher, part3);
        FinishHash(hasher, destination);
#else
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.AppendData(part3);
        hasher.TryGetHashAndReset(destination, out _);
#endif
    }

    private static void Sha512(
        ReadOnlySpan<byte> part1,
        ReadOnlySpan<byte> part2,
        ReadOnlySpan<byte> part3,
        ReadOnlySpan<byte> part4,
        Span<byte> destination)
    {
#if !NETSTANDARD
        var totalLength = checked(part1.Length + part2.Length + part3.Length + part4.Length);
        if (totalLength <= Sha512StackAllocThreshold)
        {
            Span<byte> buffer = stackalloc byte[totalLength];
            try
            {
                var offset = 0;
                part1.CopyTo(buffer);
                offset += part1.Length;
                part2.CopyTo(buffer[offset..]);
                offset += part2.Length;
                part3.CopyTo(buffer[offset..]);
                offset += part3.Length;
                part4.CopyTo(buffer[offset..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(buffer);
            }

            return;
        }

        if (totalLength <= Sha512PoolThreshold)
        {
            var rented = ArrayPool<byte>.Shared.Rent(totalLength);
            try
            {
                var buffer = rented.AsSpan(0, totalLength);
                var offset = 0;
                part1.CopyTo(buffer);
                offset += part1.Length;
                part2.CopyTo(buffer[offset..]);
                offset += part2.Length;
                part3.CopyTo(buffer[offset..]);
                offset += part3.Length;
                part4.CopyTo(buffer[offset..]);
                SHA512.TryHashData(buffer, destination, out _);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(rented.AsSpan(0, totalLength));
                ArrayPool<byte>.Shared.Return(rented);
            }

            return;
        }
#endif
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
#if NETSTANDARD2_0
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        AppendSpan(hasher, part3);
        AppendSpan(hasher, part4);
        FinishHash(hasher, destination);
#else
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.AppendData(part3);
        hasher.AppendData(part4);
        hasher.TryGetHashAndReset(destination, out _);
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
}
