using System.Buffers.Binary;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Sha;

/// <summary>
/// Pure-managed NIST FIPS 202 Keccak-f[1600] sponge implementation supporting
/// SHA3-256, SHA3-384, SHA3-512, SHAKE128, and SHAKE256 across all target frameworks and platforms.
/// </summary>
internal static class KeccakCore
{
    internal const int StateLanes = 25;
    internal const int StateBytes = 200;

    internal const int Sha3_256Rate = 136;
    internal const int Sha3_384Rate = 104;
    internal const int Sha3_512Rate = 72;
    internal const int Shake128Rate = 168;
    internal const int Shake256Rate = 136;

    internal const byte Sha3DomainSuffix = 0x06;
    internal const byte ShakeDomainSuffix = 0x1F;

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
    ];

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_256(ReadOnlySpan<byte> data)
    {
        var output = new byte[32];
        Sha3_256(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_256(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 32)
        {
            throw new ArgumentException("Destination buffer must be at least 32 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..32], Sha3_256Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_384(ReadOnlySpan<byte> data)
    {
        var output = new byte[48];
        Sha3_384(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_384(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 48)
        {
            throw new ArgumentException("Destination buffer must be at least 48 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..48], Sha3_384Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_512(ReadOnlySpan<byte> data)
    {
        var output = new byte[64];
        Sha3_512(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_512(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 64)
        {
            throw new ArgumentException("Destination buffer must be at least 64 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..64], Sha3_512Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE128 into <paramref name="destination"/>.
    /// </summary>
    public static void Shake128(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ComputeOneShot(data, destination, Shake128Rate, ShakeDomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE128 of the specified length.
    /// </summary>
    public static byte[] Shake128(ReadOnlySpan<byte> data, int outputLength)
    {
        if (outputLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be non-negative.");
        }

        var output = new byte[outputLength];
        if (outputLength > 0)
        {
            ComputeOneShot(data, output, Shake128Rate, ShakeDomainSuffix);
        }

        return output;
    }

    /// <summary>
    /// Computes SHAKE256 into <paramref name="destination"/>.
    /// </summary>
    public static void Shake256(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ComputeOneShot(data, destination, Shake256Rate, ShakeDomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE256 of the specified length.
    /// </summary>
    public static byte[] Shake256(ReadOnlySpan<byte> data, int outputLength)
    {
        if (outputLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be non-negative.");
        }

        var output = new byte[outputLength];
        if (outputLength > 0)
        {
            ComputeOneShot(data, output, Shake256Rate, ShakeDomainSuffix);
        }

        return output;
    }

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_256(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_256(data, destination);

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_384(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_384(data, destination);

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_512(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_512(data, destination);

    /// <summary>
    /// Computes SHAKE128 into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeShake128(ReadOnlySpan<byte> data, Span<byte> destination) => Shake128(data, destination);

    /// <summary>
    /// Computes SHAKE256 into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeShake256(ReadOnlySpan<byte> data, Span<byte> destination) => Shake256(data, destination);

    /// <summary>
    /// Creates an incremental SHAKE128 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateShake128() => new(Shake128Rate, ShakeDomainSuffix);

    /// <summary>
    /// Creates an incremental SHAKE256 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateShake256() => new(Shake256Rate, ShakeDomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-256 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_256() => new(Sha3_256Rate, Sha3DomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-384 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_384() => new(Sha3_384Rate, Sha3DomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-512 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_512() => new(Sha3_512Rate, Sha3DomainSuffix);

    private static void ComputeOneShot(ReadOnlySpan<byte> data, Span<byte> destination, int rate, byte domainSuffix)
    {
        Span<ulong> state = stackalloc ulong[StateLanes];
        try
        {
            var offset = 0;
            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
            }

            XorByte(state, remaining, domainSuffix);
            XorByte(state, rate - 1, 0x80);
            Permute(state);

            var outOffset = 0;
            while (outOffset < destination.Length)
            {
                var toCopy = Math.Min(rate, destination.Length - outOffset);
                ExtractBytes(state, 0, destination.Slice(outOffset, toCopy));
                outOffset += toCopy;
                if (outOffset < destination.Length)
                {
                    Permute(state);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(state);
        }
    }

    internal static void Permute(Span<ulong> state)
    {
        // Standard 25-register, 2-round unrolled Keccak-f[1600] (zero stackalloc, compile-time rotations)
        var aba = state[0]; var abe = state[1]; var abi = state[2]; var abo = state[3]; var abu = state[4];
        var aga = state[5]; var age = state[6]; var agi = state[7]; var ago = state[8]; var agu = state[9];
        var aka = state[10]; var ake = state[11]; var aki = state[12]; var ako = state[13]; var aku = state[14];
        var ama = state[15]; var ame = state[16]; var ami = state[17]; var amo = state[18]; var amu = state[19];
        var asa = state[20]; var ase = state[21]; var asi = state[22]; var aso = state[23]; var asu = state[24];

        for (var round = 0; round < 24; round += 2)
        {
            // Round r: a -> e
            var bca = aba ^ aga ^ aka ^ ama ^ asa;
            var bce = abe ^ age ^ ake ^ ame ^ ase;
            var bci = abi ^ agi ^ aki ^ ami ^ asi;
            var bco = abo ^ ago ^ ako ^ amo ^ aso;
            var bcu = abu ^ agu ^ aku ^ amu ^ asu;

            var da = bcu ^ RotateLeft(bce, 1);
            var de = bca ^ RotateLeft(bci, 1);
            var di = bce ^ RotateLeft(bco, 1);
            var @do = bci ^ RotateLeft(bcu, 1);
            var du = bco ^ RotateLeft(bca, 1);

            aba ^= da; var b0 = aba;
            age ^= de; var b1 = RotateLeft(age, 44);
            aki ^= di; var b2 = RotateLeft(aki, 43);
            amo ^= @do; var b3 = RotateLeft(amo, 21);
            asu ^= du; var b4 = RotateLeft(asu, 14);
            var eba = b0 ^ (~b1 & b2) ^ RoundConstants[round];
            var ebe = b1 ^ (~b2 & b3);
            var ebi = b2 ^ (~b3 & b4);
            var ebo = b3 ^ (~b4 & b0);
            var ebu = b4 ^ (~b0 & b1);

            abo ^= @do; b0 = RotateLeft(abo, 28);
            agu ^= du; b1 = RotateLeft(agu, 20);
            aka ^= da; b2 = RotateLeft(aka, 3);
            ame ^= de; b3 = RotateLeft(ame, 45);
            asi ^= di; b4 = RotateLeft(asi, 61);
            var ega = b0 ^ (~b1 & b2);
            var ege = b1 ^ (~b2 & b3);
            var egi = b2 ^ (~b3 & b4);
            var ego = b3 ^ (~b4 & b0);
            var egu = b4 ^ (~b0 & b1);

            abe ^= de; b0 = RotateLeft(abe, 1);
            agi ^= di; b1 = RotateLeft(agi, 6);
            ako ^= @do; b2 = RotateLeft(ako, 25);
            amu ^= du; b3 = RotateLeft(amu, 8);
            asa ^= da; b4 = RotateLeft(asa, 18);
            var eka = b0 ^ (~b1 & b2);
            var eke = b1 ^ (~b2 & b3);
            var eki = b2 ^ (~b3 & b4);
            var eko = b3 ^ (~b4 & b0);
            var eku = b4 ^ (~b0 & b1);

            abu ^= du; b0 = RotateLeft(abu, 27);
            aga ^= da; b1 = RotateLeft(aga, 36);
            ake ^= de; b2 = RotateLeft(ake, 10);
            ami ^= di; b3 = RotateLeft(ami, 15);
            aso ^= @do; b4 = RotateLeft(aso, 56);
            var ema = b0 ^ (~b1 & b2);
            var eme = b1 ^ (~b2 & b3);
            var emi = b2 ^ (~b3 & b4);
            var emo = b3 ^ (~b4 & b0);
            var emu = b4 ^ (~b0 & b1);

            abi ^= di; b0 = RotateLeft(abi, 62);
            ago ^= @do; b1 = RotateLeft(ago, 55);
            aku ^= du; b2 = RotateLeft(aku, 39);
            ama ^= da; b3 = RotateLeft(ama, 41);
            ase ^= de; b4 = RotateLeft(ase, 2);
            var esa = b0 ^ (~b1 & b2);
            var ese = b1 ^ (~b2 & b3);
            var esi = b2 ^ (~b3 & b4);
            var eso = b3 ^ (~b4 & b0);
            var esu = b4 ^ (~b0 & b1);

            // Round r + 1: e -> a
            bca = eba ^ ega ^ eka ^ ema ^ esa;
            bce = ebe ^ ege ^ eke ^ eme ^ ese;
            bci = ebi ^ egi ^ eki ^ emi ^ esi;
            bco = ebo ^ ego ^ eko ^ emo ^ eso;
            bcu = ebu ^ egu ^ eku ^ emu ^ esu;

            da = bcu ^ RotateLeft(bce, 1);
            de = bca ^ RotateLeft(bci, 1);
            di = bce ^ RotateLeft(bco, 1);
            @do = bci ^ RotateLeft(bcu, 1);
            du = bco ^ RotateLeft(bca, 1);

            eba ^= da; b0 = eba;
            ege ^= de; b1 = RotateLeft(ege, 44);
            eki ^= di; b2 = RotateLeft(eki, 43);
            emo ^= @do; b3 = RotateLeft(emo, 21);
            esu ^= du; b4 = RotateLeft(esu, 14);
            aba = b0 ^ (~b1 & b2) ^ RoundConstants[round + 1];
            abe = b1 ^ (~b2 & b3);
            abi = b2 ^ (~b3 & b4);
            abo = b3 ^ (~b4 & b0);
            abu = b4 ^ (~b0 & b1);

            ebo ^= @do; b0 = RotateLeft(ebo, 28);
            egu ^= du; b1 = RotateLeft(egu, 20);
            eka ^= da; b2 = RotateLeft(eka, 3);
            eme ^= de; b3 = RotateLeft(eme, 45);
            esi ^= di; b4 = RotateLeft(esi, 61);
            aga = b0 ^ (~b1 & b2);
            age = b1 ^ (~b2 & b3);
            agi = b2 ^ (~b3 & b4);
            ago = b3 ^ (~b4 & b0);
            agu = b4 ^ (~b0 & b1);

            ebe ^= de; b0 = RotateLeft(ebe, 1);
            egi ^= di; b1 = RotateLeft(egi, 6);
            eko ^= @do; b2 = RotateLeft(eko, 25);
            emu ^= du; b3 = RotateLeft(emu, 8);
            esa ^= da; b4 = RotateLeft(esa, 18);
            aka = b0 ^ (~b1 & b2);
            ake = b1 ^ (~b2 & b3);
            aki = b2 ^ (~b3 & b4);
            ako = b3 ^ (~b4 & b0);
            aku = b4 ^ (~b0 & b1);

            ebu ^= du; b0 = RotateLeft(ebu, 27);
            ega ^= da; b1 = RotateLeft(ega, 36);
            eke ^= de; b2 = RotateLeft(eke, 10);
            emi ^= di; b3 = RotateLeft(emi, 15);
            eso ^= @do; b4 = RotateLeft(eso, 56);
            ama = b0 ^ (~b1 & b2);
            ame = b1 ^ (~b2 & b3);
            ami = b2 ^ (~b3 & b4);
            amo = b3 ^ (~b4 & b0);
            amu = b4 ^ (~b0 & b1);

            ebi ^= di; b0 = RotateLeft(ebi, 62);
            ego ^= @do; b1 = RotateLeft(ego, 55);
            eku ^= du; b2 = RotateLeft(eku, 39);
            ema ^= da; b3 = RotateLeft(ema, 41);
            ese ^= de; b4 = RotateLeft(ese, 2);
            asa = b0 ^ (~b1 & b2);
            ase = b1 ^ (~b2 & b3);
            asi = b2 ^ (~b3 & b4);
            aso = b3 ^ (~b4 & b0);
            asu = b4 ^ (~b0 & b1);
        }

        state[0] = aba; state[1] = abe; state[2] = abi; state[3] = abo; state[4] = abu;
        state[5] = aga; state[6] = age; state[7] = agi; state[8] = ago; state[9] = agu;
        state[10] = aka; state[11] = ake; state[12] = aki; state[13] = ako; state[14] = aku;
        state[15] = ama; state[16] = ame; state[17] = ami; state[18] = amo; state[19] = amu;
        state[20] = asa; state[21] = ase; state[22] = asi; state[23] = aso; state[24] = asu;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong RotateLeft(ulong value, int shift) => (value << shift) | (value >> (64 - shift));

#if NET8_0_OR_GREATER
    /// <summary>
    /// Executes 4 independent Keccak-f[1600] permutations in parallel using AVX2 <see cref="Vector256{UInt64}"/> lanes.
    /// </summary>
    internal static void Permute4Avx2(Span<Vector256<ulong>> state)
    {
        Span<Vector256<ulong>> e = stackalloc Vector256<ulong>[StateLanes];
        ref var aRef = ref MemoryMarshal.GetReference(state);
        ref var eRef = ref MemoryMarshal.GetReference(e);
        try
        {
            for (var round = 0; round < 24; round += 2)
            {
                KeccakRound4Avx2(ref aRef, ref eRef, RoundConstants[round]);
                KeccakRound4Avx2(ref eRef, ref aRef, RoundConstants[round + 1]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(e));
        }
    }

    private static void KeccakRound4Avx2(
        ref Vector256<ulong> src,
        ref Vector256<ulong> dst,
        ulong roundConstant)
    {
        var bca = Unsafe.Add(ref src, 0) ^ Unsafe.Add(ref src, 5) ^ Unsafe.Add(ref src, 10) ^ Unsafe.Add(ref src, 15) ^ Unsafe.Add(ref src, 20);
        var bce = Unsafe.Add(ref src, 1) ^ Unsafe.Add(ref src, 6) ^ Unsafe.Add(ref src, 11) ^ Unsafe.Add(ref src, 16) ^ Unsafe.Add(ref src, 21);
        var bci = Unsafe.Add(ref src, 2) ^ Unsafe.Add(ref src, 7) ^ Unsafe.Add(ref src, 12) ^ Unsafe.Add(ref src, 17) ^ Unsafe.Add(ref src, 22);
        var bco = Unsafe.Add(ref src, 3) ^ Unsafe.Add(ref src, 8) ^ Unsafe.Add(ref src, 13) ^ Unsafe.Add(ref src, 18) ^ Unsafe.Add(ref src, 23);
        var bcu = Unsafe.Add(ref src, 4) ^ Unsafe.Add(ref src, 9) ^ Unsafe.Add(ref src, 14) ^ Unsafe.Add(ref src, 19) ^ Unsafe.Add(ref src, 24);

        var da = bcu ^ RotateLeft4(bce, 1);
        var de = bca ^ RotateLeft4(bci, 1);
        var di = bce ^ RotateLeft4(bco, 1);
        var @do = bci ^ RotateLeft4(bcu, 1);
        var du = bco ^ RotateLeft4(bca, 1);

        var b0 = Unsafe.Add(ref src, 0) ^ da;
        var b1 = RotateLeft4(Unsafe.Add(ref src, 6) ^ de, 44);
        var b2 = RotateLeft4(Unsafe.Add(ref src, 12) ^ di, 43);
        var b3 = RotateLeft4(Unsafe.Add(ref src, 18) ^ @do, 21);
        var b4 = RotateLeft4(Unsafe.Add(ref src, 24) ^ du, 14);
        Unsafe.Add(ref dst, 0) = b0 ^ Avx2.AndNot(b1, b2) ^ Vector256.Create(roundConstant);
        Unsafe.Add(ref dst, 1) = b1 ^ Avx2.AndNot(b2, b3);
        Unsafe.Add(ref dst, 2) = b2 ^ Avx2.AndNot(b3, b4);
        Unsafe.Add(ref dst, 3) = b3 ^ Avx2.AndNot(b4, b0);
        Unsafe.Add(ref dst, 4) = b4 ^ Avx2.AndNot(b0, b1);

        b0 = RotateLeft4(Unsafe.Add(ref src, 3) ^ @do, 28);
        b1 = RotateLeft4(Unsafe.Add(ref src, 9) ^ du, 20);
        b2 = RotateLeft4(Unsafe.Add(ref src, 10) ^ da, 3);
        b3 = RotateLeft4(Unsafe.Add(ref src, 16) ^ de, 45);
        b4 = RotateLeft4(Unsafe.Add(ref src, 22) ^ di, 61);
        Unsafe.Add(ref dst, 5) = b0 ^ Avx2.AndNot(b1, b2);
        Unsafe.Add(ref dst, 6) = b1 ^ Avx2.AndNot(b2, b3);
        Unsafe.Add(ref dst, 7) = b2 ^ Avx2.AndNot(b3, b4);
        Unsafe.Add(ref dst, 8) = b3 ^ Avx2.AndNot(b4, b0);
        Unsafe.Add(ref dst, 9) = b4 ^ Avx2.AndNot(b0, b1);

        b0 = RotateLeft4(Unsafe.Add(ref src, 1) ^ de, 1);
        b1 = RotateLeft4(Unsafe.Add(ref src, 7) ^ di, 6);
        b2 = RotateLeft4(Unsafe.Add(ref src, 13) ^ @do, 25);
        b3 = RotateLeft4(Unsafe.Add(ref src, 19) ^ du, 8);
        b4 = RotateLeft4(Unsafe.Add(ref src, 20) ^ da, 18);
        Unsafe.Add(ref dst, 10) = b0 ^ Avx2.AndNot(b1, b2);
        Unsafe.Add(ref dst, 11) = b1 ^ Avx2.AndNot(b2, b3);
        Unsafe.Add(ref dst, 12) = b2 ^ Avx2.AndNot(b3, b4);
        Unsafe.Add(ref dst, 13) = b3 ^ Avx2.AndNot(b4, b0);
        Unsafe.Add(ref dst, 14) = b4 ^ Avx2.AndNot(b0, b1);

        b0 = RotateLeft4(Unsafe.Add(ref src, 4) ^ du, 27);
        b1 = RotateLeft4(Unsafe.Add(ref src, 5) ^ da, 36);
        b2 = RotateLeft4(Unsafe.Add(ref src, 11) ^ de, 10);
        b3 = RotateLeft4(Unsafe.Add(ref src, 17) ^ di, 15);
        b4 = RotateLeft4(Unsafe.Add(ref src, 23) ^ @do, 56);
        Unsafe.Add(ref dst, 15) = b0 ^ Avx2.AndNot(b1, b2);
        Unsafe.Add(ref dst, 16) = b1 ^ Avx2.AndNot(b2, b3);
        Unsafe.Add(ref dst, 17) = b2 ^ Avx2.AndNot(b3, b4);
        Unsafe.Add(ref dst, 18) = b3 ^ Avx2.AndNot(b4, b0);
        Unsafe.Add(ref dst, 19) = b4 ^ Avx2.AndNot(b0, b1);

        b0 = RotateLeft4(Unsafe.Add(ref src, 2) ^ di, 62);
        b1 = RotateLeft4(Unsafe.Add(ref src, 8) ^ @do, 55);
        b2 = RotateLeft4(Unsafe.Add(ref src, 14) ^ du, 39);
        b3 = RotateLeft4(Unsafe.Add(ref src, 15) ^ da, 41);
        b4 = RotateLeft4(Unsafe.Add(ref src, 21) ^ de, 2);
        Unsafe.Add(ref dst, 20) = b0 ^ Avx2.AndNot(b1, b2);
        Unsafe.Add(ref dst, 21) = b1 ^ Avx2.AndNot(b2, b3);
        Unsafe.Add(ref dst, 22) = b2 ^ Avx2.AndNot(b3, b4);
        Unsafe.Add(ref dst, 23) = b3 ^ Avx2.AndNot(b4, b0);
        Unsafe.Add(ref dst, 24) = b4 ^ Avx2.AndNot(b0, b1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> RotateLeft4(Vector256<ulong> value, int shift) =>
        Vector256.ShiftLeft(value, shift) | Vector256.ShiftRightLogical(value, 64 - shift);
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XorFullBlock(Span<ulong> state, ReadOnlySpan<byte> block)
    {
        var lanes = block.Length >> 3;
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref var stateRef = ref MemoryMarshal.GetReference(state);
            ref var blockRef = ref MemoryMarshal.GetReference(block);
            for (var i = 0; i < lanes; i++)
            {
                Unsafe.Add(ref stateRef, i) ^= Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref blockRef, i << 3));
            }

            return;
        }
#endif
        for (var i = 0; i < lanes; i++)
        {
            state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(i << 3, 8));
        }
    }

    internal static void XorPartialBlock(Span<ulong> state, ReadOnlySpan<byte> data, int stateByteOffset)
    {
        var i = 0;
        var pos = stateByteOffset;

        while (i < data.Length && (pos & 7) != 0)
        {
            XorByte(state, pos, data[i]);
            i++;
            pos++;
        }

        while (data.Length - i >= 8)
        {
            state[pos >> 3] ^= BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(i, 8));
            i += 8;
            pos += 8;
        }

        while (i < data.Length)
        {
            XorByte(state, pos, data[i]);
            i++;
            pos++;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XorByte(Span<ulong> state, int byteOffset, byte value)
    {
        state[byteOffset >> 3] ^= (ulong)value << ((byteOffset & 7) << 3);
    }

    internal static void ExtractBytes(ReadOnlySpan<ulong> state, int stateByteOffset, Span<byte> destination)
    {
        var i = 0;
        var pos = stateByteOffset;

        while (i < destination.Length && (pos & 7) != 0)
        {
            destination[i] = (byte)(state[pos >> 3] >> ((pos & 7) << 3));
            i++;
            pos++;
        }

#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref var stateRef = ref MemoryMarshal.GetReference(state);
            ref var dstRef = ref MemoryMarshal.GetReference(destination);
            while (destination.Length - i >= 8)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, i), Unsafe.Add(ref stateRef, pos >> 3));
                i += 8;
                pos += 8;
            }
        }
        else
#endif
        {
            while (destination.Length - i >= 8)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(i, 8), state[pos >> 3]);
                i += 8;
                pos += 8;
            }
        }

        while (i < destination.Length)
        {
            destination[i] = (byte)(state[pos >> 3] >> ((pos & 7) << 3));
            i++;
            pos++;
        }
    }

    /// <summary>
    /// Incremental FIPS 202 Keccak sponge supporting multi-part absorb and incremental squeeze.
    /// Always dispose or call <see cref="Clear"/> inside a <c>finally</c> block.
    /// </summary>
    internal sealed class KeccakSponge : IDisposable
    {
        private readonly ulong[] state = new ulong[StateLanes];
        private readonly int rate;
        private readonly byte domainSuffix;
        private int position;
        private bool squeezing;

        internal KeccakSponge(int rate, byte domainSuffix)
        {
            this.rate = rate;
            this.domainSuffix = domainSuffix;
        }

        /// <summary>
        /// Resets the sponge to its initial all-zero absorbing state.
        /// </summary>
        public void Reset()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Absorbs a single byte into the sponge.
        /// </summary>
        public void AbsorbByte(byte value)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            XorByte(state, position, value);
            position++;
            if (position == rate)
            {
                Permute(state);
                position = 0;
            }
        }

        /// <summary>
        /// Absorbs a span of bytes into the sponge.
        /// </summary>
        public void Absorb(ReadOnlySpan<byte> data)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            var offset = 0;
            if (position > 0)
            {
                var space = rate - position;
                var toCopy = Math.Min(space, data.Length);
                XorPartialBlock(state, data[..toCopy], position);
                position += toCopy;
                offset += toCopy;

                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }
            }

            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
                position = remaining;
            }
        }

        /// <summary>
        /// Squeezes bytes from the sponge into <paramref name="destination"/>.
        /// Finalizes absorption on the first squeeze call.
        /// </summary>
        public void Squeeze(Span<byte> destination)
        {
            if (!squeezing)
            {
                XorByte(state, position, domainSuffix);
                XorByte(state, rate - 1, 0x80);
                Permute(state);
                position = 0;
                squeezing = true;
            }

            var offset = 0;
            while (offset < destination.Length)
            {
                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }

                var available = rate - position;
                var toCopy = Math.Min(available, destination.Length - offset);
                ExtractBytes(state, position, destination.Slice(offset, toCopy));
                position += toCopy;
                offset += toCopy;
            }
        }

        /// <summary>
        /// Securely clears the internal sponge state.
        /// </summary>
        public void Clear()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Disposes the sponge and securely clears its internal state.
        /// </summary>
        public void Dispose()
        {
            Clear();
        }
    }

    /// <summary>
    /// Stack-only incremental FIPS 202 Keccak sponge backed by a caller-supplied 25-lane state span
    /// (typically <c>stackalloc ulong[KeccakCore.StateLanes]</c>) for strictly zero-allocation incremental hashing.
    /// Always use with <c>using</c> or call <see cref="Clear"/> inside a <c>finally</c> block.
    /// </summary>
    internal ref struct KeccakStackSponge
    {
        private readonly Span<ulong> state;
        private readonly int rate;
        private readonly byte domainSuffix;
        private int position;
        private bool squeezing;

        private KeccakStackSponge(Span<ulong> stateBuffer, int rate, byte domainSuffix)
        {
            if (stateBuffer.Length < StateLanes)
            {
                throw new ArgumentException($"State buffer must have at least {StateLanes} lanes.", nameof(stateBuffer));
            }

            state = stateBuffer[..StateLanes];
            state.Clear();
            this.rate = rate;
            this.domainSuffix = domainSuffix;
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Creates a stack-only incremental SHA3-256 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_256(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_256Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHA3-384 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_384(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_384Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHA3-512 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_512(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_512Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHAKE128 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateShake128(Span<ulong> stateBuffer) =>
            new(stateBuffer, Shake128Rate, ShakeDomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHAKE256 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateShake256(Span<ulong> stateBuffer) =>
            new(stateBuffer, Shake256Rate, ShakeDomainSuffix);

        /// <summary>
        /// Resets the sponge to its initial all-zero absorbing state.
        /// </summary>
        public void Reset()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Absorbs a single byte into the sponge.
        /// </summary>
        public void AbsorbByte(byte value)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            XorByte(state, position, value);
            position++;
            if (position == rate)
            {
                Permute(state);
                position = 0;
            }
        }

        /// <summary>
        /// Absorbs a span of bytes into the sponge.
        /// </summary>
        public void Absorb(ReadOnlySpan<byte> data)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            var offset = 0;
            if (position > 0)
            {
                var space = rate - position;
                var toCopy = Math.Min(space, data.Length);
                XorPartialBlock(state, data[..toCopy], position);
                position += toCopy;
                offset += toCopy;

                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }
            }

            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
                position = remaining;
            }
        }

        /// <summary>
        /// Squeezes bytes from the sponge into <paramref name="destination"/>.
        /// Finalizes absorption on the first squeeze call.
        /// </summary>
        public void Squeeze(Span<byte> destination)
        {
            if (!squeezing)
            {
                XorByte(state, position, domainSuffix);
                XorByte(state, rate - 1, 0x80);
                Permute(state);
                position = 0;
                squeezing = true;
            }

            var offset = 0;
            while (offset < destination.Length)
            {
                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }

                var available = rate - position;
                var toCopy = Math.Min(available, destination.Length - offset);
                ExtractBytes(state, position, destination.Slice(offset, toCopy));
                position += toCopy;
                offset += toCopy;
            }
        }

        /// <summary>
        /// Securely clears the internal sponge state.
        /// </summary>
        public void Clear()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Disposes the sponge and securely clears its internal state.
        /// </summary>
        public void Dispose()
        {
            Clear();
        }
    }
}
