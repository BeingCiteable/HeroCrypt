using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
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
        SecureRandomNumberGenerator.Fill(privateKey);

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
    /// Statelessly signs a message into a caller-provided buffer using the current security policy without heap allocations.
    /// </summary>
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
    private const int Sha512StackAllocThreshold = 4096;
    private const int Sha512PoolThreshold = 1024 * 1024;

    [StructLayout(LayoutKind.Sequential)]
    private struct Gf16
    {
        internal long V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15;

        internal Gf16(
            long v0, long v1, long v2, long v3,
            long v4, long v5, long v6, long v7,
            long v8, long v9, long v10, long v11,
            long v12, long v13, long v14, long v15)
        {
            V0 = v0; V1 = v1; V2 = v2; V3 = v3;
            V4 = v4; V5 = v5; V6 = v6; V7 = v7;
            V8 = v8; V9 = v9; V10 = v10; V11 = v11;
            V12 = v12; V13 = v13; V14 = v14; V15 = v15;
        }

#if !NET8_0_OR_GREATER
        internal readonly void CopyTo(Span<long> destination)
        {
            destination[0] = V0; destination[1] = V1; destination[2] = V2; destination[3] = V3;
            destination[4] = V4; destination[5] = V5; destination[6] = V6; destination[7] = V7;
            destination[8] = V8; destination[9] = V9; destination[10] = V10; destination[11] = V11;
            destination[12] = V12; destination[13] = V13; destination[14] = V14; destination[15] = V15;
        }
#endif

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref V0, 0);
            Volatile.Write(ref V1, 0);
            Volatile.Write(ref V2, 0);
            Volatile.Write(ref V3, 0);
            Volatile.Write(ref V4, 0);
            Volatile.Write(ref V5, 0);
            Volatile.Write(ref V6, 0);
            Volatile.Write(ref V7, 0);
            Volatile.Write(ref V8, 0);
            Volatile.Write(ref V9, 0);
            Volatile.Write(ref V10, 0);
            Volatile.Write(ref V11, 0);
            Volatile.Write(ref V12, 0);
            Volatile.Write(ref V13, 0);
            Volatile.Write(ref V14, 0);
            Volatile.Write(ref V15, 0);
            Thread.MemoryBarrier();
        }
    }

    private struct Point4
    {
        internal Gf16 X;
        internal Gf16 Y;
        internal Gf16 Z;
        internal Gf16 T;

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            X.Clear();
            Y.Clear();
            Z.Clear();
            T.Clear();
        }
    }

    // Static readonly field element constants for Ed25519 curve (zero heap allocation on access)
    private static readonly Gf16 Gf0 = new(
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0);

    private static readonly Gf16 Gf1 = new(
        1, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0);

    private static readonly Gf16 GfD = new(
        0x78a3, 0x1359, 0x4dca, 0x75eb,
        0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7,
        0xfe73, 0x2b6f, 0x6cee, 0x5203);

    private static readonly Gf16 GfD2 = new(
        0xf159, 0x26b2, 0x9b94, 0xebd6,
        0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e,
        0xfce7, 0x56df, 0xd9dc, 0x2406);

    private static readonly Gf16 GfX = new(
        0xd51a, 0x8f25, 0x2d60, 0xc956,
        0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
        0x53fe, 0xcd6e, 0x36d3, 0x2169);

    private static readonly Gf16 GfY = new(
        0x6658, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666);

    private static readonly Gf16 GfI = new(
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee,
        0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
        0xdf0b, 0x4fc1, 0x2480, 0x2b83);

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
        var pk = new byte[32];
        DerivePublicKey(seed, pk);
        return pk;
    }

    /// <summary>
    /// Derives a 32-byte public key from the given seed into <paramref name="publicKey"/> without heap allocations.
    /// </summary>
    /// <param name="seed">The 32-byte seed to derive the public key from.</param>
    /// <param name="publicKey">The 32-byte destination span for the public key.</param>
    public void DerivePublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
    {
        Span<byte> h = stackalloc byte[64];
        Point4 p = default;
        try
        {
            Sha512(seed, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            Scalarbase(ref p, h);
            Pack(publicKey, in p);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            p.Clear();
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
        var sig = new byte[64];
        Sign(m, sk, sig);
        return sig;
    }

    /// <summary>
    /// Signs a message into a caller-provided 64-byte buffer without heap allocations.
    /// </summary>
    /// <param name="m">The message to sign.</param>
    /// <param name="sk">The 32-byte secret key (seed).</param>
    /// <param name="sig">The 64-byte destination buffer for the signature.</param>
    public void Sign(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sk, Span<byte> sig)
    {
        Span<byte> h = stackalloc byte[64];
        Span<byte> pk = stackalloc byte[32];
        Span<byte> r = stackalloc byte[64];
        Span<byte> hram = stackalloc byte[64];
        Span<long> x = stackalloc long[64];
        Point4 p = default;
        try
        {
            Sha512(sk, h);
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;

            // Derive public key A = aB
            Scalarbase(ref p, h);
            Pack(pk, in p);

            // r = H(h[32..64] || m)
            Sha512(h[32..], m, r);
            Reduce(r);

            // R = rB
            Scalarbase(ref p, r);
            Pack(sig, in p);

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
            p.Clear();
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
        Point4 q = default;
        try
        {
            if (!Unpackneg(ref q, pk))
            {
                return false;
            }

            Pack25519(xBytes, in q.X);
            if ((pk[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(xBytes);
            q.Clear();
        }
    }

    /// <summary>
    /// Verifies an Ed25519 signature with strict RFC 8032 canonical checks
    /// and small-order rejection for both the public key and R point, without heap allocations.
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
        Point4 p = default;
        Point4 q = default;
        Point4 rPoint = default;

        try
        {
            if (!Unpackneg(ref q, pk) || !Unpackneg(ref rPoint, rSpan))
            {
                return false;
            }

            // Reject non-canonical sign-bit=1 encodings of points with x == 0.
            Pack25519(xBytes, in q.X);
            if ((pk[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            Pack25519(xBytes, in rPoint.X);
            if ((rSpan[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            // Reject small-order public keys A (q holds -A, same order) and R points (8*P == O).
            if (IsSmallOrder(in q) || IsSmallOrder(in rPoint))
            {
                return false;
            }

            // k = H(R || A || m) without heap allocations.
            Sha512(rSpan, pk, m, h);
            Reduce(h);

            Scalarmult(ref p, ref q, h);
            Scalarbase(ref q, sSpan);
            Add(ref p, in q);
            Pack(t, in p);

            return SecureMemoryOperations.ConstantTimeEquals(rSpan, t);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(xBytes);
            SecureMemoryOperations.SecureClear(h);
            p.Clear();
            q.Clear();
            rPoint.Clear();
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

    private static bool IsSmallOrder(in Point4 point)
    {
        Point4 doubled = point;
        try
        {
            // Compute 8*P; if it equals the neutral element (0, 1) (x == 0 && y == z), P has small order.
            Add(ref doubled, in doubled);
            Add(ref doubled, in doubled);
            Add(ref doubled, in doubled);

            return Neq25519(in doubled.X, in Gf0) && Neq25519(in doubled.Y, in doubled.Z);
        }
        finally
        {
            doubled.Clear();
        }
    }

    private static void Car25519(ref Gf16 o)
    {
        long c;
        o.V0 += 1L << 16; c = o.V0 >> 16; o.V1 += c - 1; o.V0 -= c << 16;
        o.V1 += 1L << 16; c = o.V1 >> 16; o.V2 += c - 1; o.V1 -= c << 16;
        o.V2 += 1L << 16; c = o.V2 >> 16; o.V3 += c - 1; o.V2 -= c << 16;
        o.V3 += 1L << 16; c = o.V3 >> 16; o.V4 += c - 1; o.V3 -= c << 16;
        o.V4 += 1L << 16; c = o.V4 >> 16; o.V5 += c - 1; o.V4 -= c << 16;
        o.V5 += 1L << 16; c = o.V5 >> 16; o.V6 += c - 1; o.V5 -= c << 16;
        o.V6 += 1L << 16; c = o.V6 >> 16; o.V7 += c - 1; o.V6 -= c << 16;
        o.V7 += 1L << 16; c = o.V7 >> 16; o.V8 += c - 1; o.V7 -= c << 16;
        o.V8 += 1L << 16; c = o.V8 >> 16; o.V9 += c - 1; o.V8 -= c << 16;
        o.V9 += 1L << 16; c = o.V9 >> 16; o.V10 += c - 1; o.V9 -= c << 16;
        o.V10 += 1L << 16; c = o.V10 >> 16; o.V11 += c - 1; o.V10 -= c << 16;
        o.V11 += 1L << 16; c = o.V11 >> 16; o.V12 += c - 1; o.V11 -= c << 16;
        o.V12 += 1L << 16; c = o.V12 >> 16; o.V13 += c - 1; o.V12 -= c << 16;
        o.V13 += 1L << 16; c = o.V13 >> 16; o.V14 += c - 1; o.V13 -= c << 16;
        o.V14 += 1L << 16; c = o.V14 >> 16; o.V15 += c - 1; o.V14 -= c << 16;
        o.V15 += 1L << 16; c = o.V15 >> 16; o.V0 += 38 * (c - 1); o.V15 -= c << 16;
    }

    private static void Sel25519(ref Gf16 p, ref Gf16 q, int b)
    {
        long c = ~(b - 1);
        long t;
        t = c & (p.V0 ^ q.V0); p.V0 ^= t; q.V0 ^= t;
        t = c & (p.V1 ^ q.V1); p.V1 ^= t; q.V1 ^= t;
        t = c & (p.V2 ^ q.V2); p.V2 ^= t; q.V2 ^= t;
        t = c & (p.V3 ^ q.V3); p.V3 ^= t; q.V3 ^= t;
        t = c & (p.V4 ^ q.V4); p.V4 ^= t; q.V4 ^= t;
        t = c & (p.V5 ^ q.V5); p.V5 ^= t; q.V5 ^= t;
        t = c & (p.V6 ^ q.V6); p.V6 ^= t; q.V6 ^= t;
        t = c & (p.V7 ^ q.V7); p.V7 ^= t; q.V7 ^= t;
        t = c & (p.V8 ^ q.V8); p.V8 ^= t; q.V8 ^= t;
        t = c & (p.V9 ^ q.V9); p.V9 ^= t; q.V9 ^= t;
        t = c & (p.V10 ^ q.V10); p.V10 ^= t; q.V10 ^= t;
        t = c & (p.V11 ^ q.V11); p.V11 ^= t; q.V11 ^= t;
        t = c & (p.V12 ^ q.V12); p.V12 ^= t; q.V12 ^= t;
        t = c & (p.V13 ^ q.V13); p.V13 ^= t; q.V13 ^= t;
        t = c & (p.V14 ^ q.V14); p.V14 ^= t; q.V14 ^= t;
        t = c & (p.V15 ^ q.V15); p.V15 ^= t; q.V15 ^= t;
    }

    private static void Pack25519(Span<byte> o, in Gf16 n)
    {
        Gf16 t = n;
        Gf16 m = default;
        try
        {
            Car25519(ref t);
            Car25519(ref t);
            Car25519(ref t);

            for (var j = 0; j < 2; j++)
            {
                m.V0 = t.V0 - 0xFFED;
                m.V1 = t.V1 - 0xFFFF - ((m.V0 >> 16) & 1); m.V0 &= 0xFFFF;
                m.V2 = t.V2 - 0xFFFF - ((m.V1 >> 16) & 1); m.V1 &= 0xFFFF;
                m.V3 = t.V3 - 0xFFFF - ((m.V2 >> 16) & 1); m.V2 &= 0xFFFF;
                m.V4 = t.V4 - 0xFFFF - ((m.V3 >> 16) & 1); m.V3 &= 0xFFFF;
                m.V5 = t.V5 - 0xFFFF - ((m.V4 >> 16) & 1); m.V4 &= 0xFFFF;
                m.V6 = t.V6 - 0xFFFF - ((m.V5 >> 16) & 1); m.V5 &= 0xFFFF;
                m.V7 = t.V7 - 0xFFFF - ((m.V6 >> 16) & 1); m.V6 &= 0xFFFF;
                m.V8 = t.V8 - 0xFFFF - ((m.V7 >> 16) & 1); m.V7 &= 0xFFFF;
                m.V9 = t.V9 - 0xFFFF - ((m.V8 >> 16) & 1); m.V8 &= 0xFFFF;
                m.V10 = t.V10 - 0xFFFF - ((m.V9 >> 16) & 1); m.V9 &= 0xFFFF;
                m.V11 = t.V11 - 0xFFFF - ((m.V10 >> 16) & 1); m.V10 &= 0xFFFF;
                m.V12 = t.V12 - 0xFFFF - ((m.V11 >> 16) & 1); m.V11 &= 0xFFFF;
                m.V13 = t.V13 - 0xFFFF - ((m.V12 >> 16) & 1); m.V12 &= 0xFFFF;
                m.V14 = t.V14 - 0xFFFF - ((m.V13 >> 16) & 1); m.V13 &= 0xFFFF;
                m.V15 = t.V15 - 0x7FFF - ((m.V14 >> 16) & 1);
                var b = (int)((m.V15 >> 16) & 1);
                m.V14 &= 0xFFFF;
                Sel25519(ref t, ref m, 1 - b);
            }

            o[0] = (byte)(t.V0 & 0xFF); o[1] = (byte)(t.V0 >> 8);
            o[2] = (byte)(t.V1 & 0xFF); o[3] = (byte)(t.V1 >> 8);
            o[4] = (byte)(t.V2 & 0xFF); o[5] = (byte)(t.V2 >> 8);
            o[6] = (byte)(t.V3 & 0xFF); o[7] = (byte)(t.V3 >> 8);
            o[8] = (byte)(t.V4 & 0xFF); o[9] = (byte)(t.V4 >> 8);
            o[10] = (byte)(t.V5 & 0xFF); o[11] = (byte)(t.V5 >> 8);
            o[12] = (byte)(t.V6 & 0xFF); o[13] = (byte)(t.V6 >> 8);
            o[14] = (byte)(t.V7 & 0xFF); o[15] = (byte)(t.V7 >> 8);
            o[16] = (byte)(t.V8 & 0xFF); o[17] = (byte)(t.V8 >> 8);
            o[18] = (byte)(t.V9 & 0xFF); o[19] = (byte)(t.V9 >> 8);
            o[20] = (byte)(t.V10 & 0xFF); o[21] = (byte)(t.V10 >> 8);
            o[22] = (byte)(t.V11 & 0xFF); o[23] = (byte)(t.V11 >> 8);
            o[24] = (byte)(t.V12 & 0xFF); o[25] = (byte)(t.V12 >> 8);
            o[26] = (byte)(t.V13 & 0xFF); o[27] = (byte)(t.V13 >> 8);
            o[28] = (byte)(t.V14 & 0xFF); o[29] = (byte)(t.V14 >> 8);
            o[30] = (byte)(t.V15 & 0xFF); o[31] = (byte)(t.V15 >> 8);
        }
        finally
        {
            m.Clear();
            t.Clear();
        }
    }

    private static void Unpack25519(out Gf16 o, ReadOnlySpan<byte> n)
    {
        o = new Gf16(
            (n[0] & 0xFF) + ((long)(n[1] & 0xFF) << 8),
            (n[2] & 0xFF) + ((long)(n[3] & 0xFF) << 8),
            (n[4] & 0xFF) + ((long)(n[5] & 0xFF) << 8),
            (n[6] & 0xFF) + ((long)(n[7] & 0xFF) << 8),
            (n[8] & 0xFF) + ((long)(n[9] & 0xFF) << 8),
            (n[10] & 0xFF) + ((long)(n[11] & 0xFF) << 8),
            (n[12] & 0xFF) + ((long)(n[13] & 0xFF) << 8),
            (n[14] & 0xFF) + ((long)(n[15] & 0xFF) << 8),
            (n[16] & 0xFF) + ((long)(n[17] & 0xFF) << 8),
            (n[18] & 0xFF) + ((long)(n[19] & 0xFF) << 8),
            (n[20] & 0xFF) + ((long)(n[21] & 0xFF) << 8),
            (n[22] & 0xFF) + ((long)(n[23] & 0xFF) << 8),
            (n[24] & 0xFF) + ((long)(n[25] & 0xFF) << 8),
            (n[26] & 0xFF) + ((long)(n[27] & 0xFF) << 8),
            (n[28] & 0xFF) + ((long)(n[29] & 0xFF) << 8),
            ((n[30] & 0xFF) + ((long)(n[31] & 0xFF) << 8)) & 0x7FFF);
    }

    private static void A(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        o.V0 = a.V0 + b.V0;
        o.V1 = a.V1 + b.V1;
        o.V2 = a.V2 + b.V2;
        o.V3 = a.V3 + b.V3;
        o.V4 = a.V4 + b.V4;
        o.V5 = a.V5 + b.V5;
        o.V6 = a.V6 + b.V6;
        o.V7 = a.V7 + b.V7;
        o.V8 = a.V8 + b.V8;
        o.V9 = a.V9 + b.V9;
        o.V10 = a.V10 + b.V10;
        o.V11 = a.V11 + b.V11;
        o.V12 = a.V12 + b.V12;
        o.V13 = a.V13 + b.V13;
        o.V14 = a.V14 + b.V14;
        o.V15 = a.V15 + b.V15;
    }

    private static void Z(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        o.V0 = a.V0 - b.V0;
        o.V1 = a.V1 - b.V1;
        o.V2 = a.V2 - b.V2;
        o.V3 = a.V3 - b.V3;
        o.V4 = a.V4 - b.V4;
        o.V5 = a.V5 - b.V5;
        o.V6 = a.V6 - b.V6;
        o.V7 = a.V7 - b.V7;
        o.V8 = a.V8 - b.V8;
        o.V9 = a.V9 - b.V9;
        o.V10 = a.V10 - b.V10;
        o.V11 = a.V11 - b.V11;
        o.V12 = a.V12 - b.V12;
        o.V13 = a.V13 - b.V13;
        o.V14 = a.V14 - b.V14;
        o.V15 = a.V15 - b.V15;
    }

    private static void M(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        Span<long> t = stackalloc long[31];
#if NET8_0_OR_GREATER
        var sa = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AsRef(in a.V0), 16);
        var sb = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AsRef(in b.V0), 16);
        try
        {
            for (var i = 0; i < 16; i++)
            {
                var ai = sa[i];
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += ai * sb[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            o = new Gf16(
                t[0], t[1], t[2], t[3],
                t[4], t[5], t[6], t[7],
                t[8], t[9], t[10], t[11],
                t[12], t[13], t[14], t[15]);

            Car25519(ref o);
            Car25519(ref o);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
        }
#else
        Span<long> sa = stackalloc long[16];
        Span<long> sb = stackalloc long[16];
        try
        {
            a.CopyTo(sa);
            b.CopyTo(sb);
            for (var i = 0; i < 16; i++)
            {
                var ai = sa[i];
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += ai * sb[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            o = new Gf16(
                t[0], t[1], t[2], t[3],
                t[4], t[5], t[6], t[7],
                t[8], t[9], t[10], t[11],
                t[12], t[13], t[14], t[15]);

            Car25519(ref o);
            Car25519(ref o);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(sa);
            SecureMemoryOperations.SecureClear(sb);
        }
#endif
    }

    private static void S(ref Gf16 o, in Gf16 a)
    {
        M(ref o, in a, in a);
    }

    private static void Inv25519(ref Gf16 o, in Gf16 i)
    {
        Gf16 c = i;
        try
        {
            for (var a = 253; a >= 0; a--)
            {
                S(ref c, in c);
                if (a is not 2 and not 4)
                {
                    M(ref c, in c, in i);
                }
            }

            o = c;
        }
        finally
        {
            c.Clear();
        }
    }

    private static void Pow2523(ref Gf16 o, in Gf16 i)
    {
        Gf16 c = i;
        try
        {
            for (var a = 250; a >= 0; a--)
            {
                S(ref c, in c);
                if (a != 1)
                {
                    M(ref c, in c, in i);
                }
            }

            o = c;
        }
        finally
        {
            c.Clear();
        }
    }

    private static void Pack(Span<byte> r, in Point4 p)
    {
        Gf16 tx = default;
        Gf16 ty = default;
        Gf16 zi = default;
        try
        {
            Inv25519(ref zi, in p.Z);
            M(ref tx, in p.X, in zi);
            M(ref ty, in p.Y, in zi);

            Pack25519(r, in ty);
            r[31] ^= (byte)(Par25519(in tx) << 7);
        }
        finally
        {
            tx.Clear();
            ty.Clear();
            zi.Clear();
        }
    }

    private static int Par25519(in Gf16 a)
    {
        Span<byte> d = stackalloc byte[32];
        try
        {
            Pack25519(d, in a);
            return d[0] & 1;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(d);
        }
    }

    private static bool Unpackneg(ref Point4 r, ReadOnlySpan<byte> p)
    {
        Gf16 t = default;
        Gf16 chk = default;
        Gf16 num = default;
        Gf16 den = default;
        Gf16 den2 = default;
        Gf16 den4 = default;
        Gf16 den6 = default;
        try
        {
            r.Z = Gf1;
            Unpack25519(out r.Y, p);
            S(ref num, in r.Y);
            M(ref den, in num, in GfD);
            Z(ref num, in num, in r.Z);
            A(ref den, in r.Z, in den);

            S(ref den2, in den);
            S(ref den4, in den2);
            M(ref den6, in den4, in den2);
            M(ref t, in den6, in num);
            M(ref t, in t, in den);

            Pow2523(ref t, in t);
            M(ref t, in t, in num);
            M(ref t, in t, in den);
            M(ref t, in t, in den);
            M(ref r.X, in t, in den);

            S(ref chk, in r.X);
            M(ref chk, in chk, in den);
            if (!Neq25519(in chk, in num))
            {
                M(ref r.X, in r.X, in GfI);
            }

            S(ref chk, in r.X);
            M(ref chk, in chk, in den);
            if (!Neq25519(in chk, in num))
            {
                return false;
            }

            if (Par25519(in r.X) == (p[31] >> 7))
            {
                Z(ref r.X, in Gf0, in r.X);
            }

            M(ref r.T, in r.X, in r.Y);
            return true;
        }
        finally
        {
            t.Clear();
            chk.Clear();
            num.Clear();
            den.Clear();
            den2.Clear();
            den4.Clear();
            den6.Clear();
        }
    }

    private static bool Neq25519(in Gf16 a, in Gf16 b)
    {
        Span<byte> c = stackalloc byte[32];
        Span<byte> d = stackalloc byte[32];
        try
        {
            Pack25519(c, in a);
            Pack25519(d, in b);
            return CryptoVerify32(c, d);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(c);
            SecureMemoryOperations.SecureClear(d);
        }
    }

    private static void Add(ref Point4 p, in Point4 q)
    {
        Gf16 a = default;
        Gf16 b = default;
        Gf16 c = default;
        Gf16 d = default;
        Gf16 e = default;
        Gf16 f = default;
        Gf16 g = default;
        Gf16 h = default;
        Gf16 t = default;
        try
        {
            Z(ref a, in p.Y, in p.X);
            Z(ref t, in q.Y, in q.X);
            M(ref a, in a, in t);
            A(ref b, in p.X, in p.Y);
            A(ref t, in q.X, in q.Y);
            M(ref b, in b, in t);
            M(ref c, in p.T, in q.T);
            M(ref c, in c, in GfD2);
            M(ref d, in p.Z, in q.Z);
            A(ref d, in d, in d);
            Z(ref e, in b, in a);
            Z(ref f, in d, in c);
            A(ref g, in d, in c);
            A(ref h, in b, in a);

            M(ref p.X, in e, in f);
            M(ref p.Y, in h, in g);
            M(ref p.Z, in g, in f);
            M(ref p.T, in e, in h);
        }
        finally
        {
            a.Clear();
            b.Clear();
            c.Clear();
            d.Clear();
            e.Clear();
            f.Clear();
            g.Clear();
            h.Clear();
            t.Clear();
        }
    }

    private static void Cswap(ref Point4 p, ref Point4 q, int b)
    {
        Sel25519(ref p.X, ref q.X, b);
        Sel25519(ref p.Y, ref q.Y, b);
        Sel25519(ref p.Z, ref q.Z, b);
        Sel25519(ref p.T, ref q.T, b);
    }

    private static void Scalarbase(ref Point4 p, ReadOnlySpan<byte> s)
    {
        Point4 q = default;
        try
        {
            q.X = GfX;
            q.Y = GfY;
            q.Z = Gf1;
            M(ref q.T, in GfX, in GfY);

            Scalarmult(ref p, ref q, s);
        }
        finally
        {
            q.Clear();
        }
    }

    private static void Scalarmult(ref Point4 p, ref Point4 q, ReadOnlySpan<byte> s)
    {
        p.X = Gf0;
        p.Y = Gf1;
        p.Z = Gf1;
        p.T = Gf0;

        for (var i = 255; i >= 0; i--)
        {
            var b = (s[i / 8] >> (i & 7)) & 1;
            Cswap(ref p, ref q, b);
            Add(ref q, in p);
            Add(ref p, in p);
            Cswap(ref p, ref q, b);
        }
    }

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

    /// <summary>
    /// Performs constant-time comparison of two 32-byte spans.
    /// Uses SecureMemoryOperations.ConstantTimeEquals for timing attack resistance.
    /// </summary>
    private static bool CryptoVerify32(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        return SecureMemoryOperations.ConstantTimeEquals(x[..32], y[..32]);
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
#elif NETSTANDARD2_1
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.TryGetHashAndReset(destination, out _);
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
#elif NETSTANDARD2_1
        hasher.AppendData(part1);
        hasher.AppendData(part2);
        hasher.AppendData(part3);
        hasher.TryGetHashAndReset(destination, out _);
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
