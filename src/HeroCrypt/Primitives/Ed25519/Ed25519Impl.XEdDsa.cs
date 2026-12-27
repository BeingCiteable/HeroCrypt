using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed25519;

internal sealed partial class Ed25519Impl
{
    internal byte[] SignXEdDsa(ReadOnlySpan<byte> message, ReadOnlySpan<byte> clampedPrivateKey, ReadOnlySpan<byte> randomness)
    {
        if (clampedPrivateKey.Length != 32 || randomness.Length != 64)
            throw new ArgumentException("XEdDSA requires a 32-byte scalar and 64-byte randomness.");
        Span<byte> scalar = stackalloc byte[32];
        Span<byte> negative = stackalloc byte[32];
        Span<byte> publicKey = stackalloc byte[32];
        Span<byte> prefix = stackalloc byte[32];
        Span<byte> nonce = stackalloc byte[64];
        Span<byte> challenge = stackalloc byte[64];
        Span<long> work = stackalloc long[64];
        Point4 point = default;
        try
        {
            clampedPrivateKey.CopyTo(scalar);
            Scalarbase(ref point, scalar);
            Pack(publicKey, in point);
            var sign = publicKey[31] >> 7;
            for (var i = 0; i < 32; i++) work[i] = -scalar[i];
            ModL(negative, 0, work);
            var mask = -sign;
            for (var i = 0; i < 32; i++) scalar[i] = (byte)((scalar[i] & ~mask) | (negative[i] & mask));
            publicKey[31] &= 127;

            prefix[0] = 0xFE;
            for (var i = 1; i < 32; i++) prefix[i] = 0xFF;

            Sha512(prefix, scalar, message, randomness, nonce);
            Reduce(nonce);

            Scalarbase(ref point, nonce);
            var signature = new byte[64];
            Pack(signature, in point);

            Sha512(signature.AsSpan(0, 32), publicKey, message, challenge);
            Reduce(challenge);

            work.Clear();
            for (var i = 0; i < 32; i++) work[i] = nonce[i];
            for (var i = 0; i < 32; i++)
                for (var j = 0; j < 32; j++) work[i + j] += (long)challenge[i] * scalar[j];
            ModL(signature, 32, work);
            return signature;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(scalar);
            SecureMemoryOperations.SecureClear(negative);
            SecureMemoryOperations.SecureClear(publicKey);
            SecureMemoryOperations.SecureClear(prefix);
            SecureMemoryOperations.SecureClear(nonce);
            SecureMemoryOperations.SecureClear(challenge);
            SecureMemoryOperations.SecureClear(work);
            point.Clear();
        }
    }

    internal bool VerifyXEdDsa(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> montgomeryPublicKey)
    {
        if (signature.Length != 64 || !XEdCanonical(montgomeryPublicKey, false) || !XEdCanonical(signature[..32], true))
            return false;
        for (var i = 31; i >= 0; i--)
        {
            if (signature[32 + i] < L[i]) break;
            if (signature[32 + i] > L[i] || i == 0) return false;
        }
        foreach (var key in XEdLowOrder)
            if (SecureMemoryOperations.ConstantTimeEquals(key, montgomeryPublicKey)) return false;

        Gf16 u = default;
        Gf16 numerator = default;
        Gf16 denominator = default;
        Gf16 inverse = default;
        Span<byte> ed = stackalloc byte[32];
        Span<byte> x = stackalloc byte[32];
        Point4 publicPoint = default;
        Point4 rPoint = default;
        try
        {
            Unpack25519(out u, montgomeryPublicKey);
            Z(ref numerator, in u, in Gf1);
            A(ref denominator, in u, in Gf1);
            Inv25519(ref inverse, in denominator);
            M(ref numerator, in numerator, in inverse);
            Pack25519(ed, in numerator);

            if (!Unpackneg(ref publicPoint, ed) || !Unpackneg(ref rPoint, signature[..32]))
                return false;
            // Reject the noncanonical sign-one encoding of a point whose x is zero.
            Pack25519(x, in rPoint.X);
            if ((signature[31] & 128) != 0 && IsAllZero32(x))
                return false;
            return Verify(message, signature, ed);
        }
        finally
        {
            u.Clear();
            numerator.Clear();
            denominator.Clear();
            inverse.Clear();
            SecureMemoryOperations.SecureClear(ed);
            SecureMemoryOperations.SecureClear(x);
            publicPoint.Clear();
            rPoint.Clear();
        }
    }

    private static bool XEdCanonical(ReadOnlySpan<byte> key, bool signBit)
    {
        if (key.Length != 32 || (!signBit && (key[31] & 128) != 0)) return false;
        for (var i = 31; i >= 0; i--)
        {
            var b = i == 31 ? key[i] & 127 : key[i];
            var p = i == 31 ? 127 : i == 0 ? 237 : 255;
            if (b < p) return true;
            if (b > p) return false;
        }
        return false;
    }

    private static readonly byte[][] XEdLowOrder =
    [
        new byte[32], [1, .. new byte[31]],
        [0xE0,0xEB,0x7A,0x7C,0x3B,0x41,0xB8,0xAE,0x16,0x56,0xE3,0xFA,0xF1,0x9F,0xC4,0x6A,0xDA,0x09,0x8D,0xEB,0x9C,0x32,0xB1,0xFD,0x86,0x62,0x05,0x16,0x5F,0x49,0xB8,0x00],
        [0x5F,0x9C,0x95,0xBC,0xA3,0x50,0x8C,0x24,0xB1,0xD0,0xB1,0x55,0x9C,0x83,0xEF,0x5B,0x04,0x44,0x5C,0xC4,0x58,0x1C,0x8E,0x86,0xD8,0x22,0x4E,0xDD,0xD0,0x9F,0x11,0x57],
        [0xEC, .. Enumerable.Repeat((byte)0xFF, 30), 0x7F]
    ];
}
