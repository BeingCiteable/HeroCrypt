using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Argon2;

/// <summary>
/// Core implementation of the Argon2 password hashing algorithm
/// Implements RFC 9106 specification for Argon2d, Argon2i, and Argon2id variants
/// </summary>
internal sealed class Argon2Core
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="Argon2Core"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Argon2Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    private const int BLOCK_SIZE = 1024;
    private const int BLOCK_WORDS = 128;
    private const int VERSION = 0x13; // Argon2 VERSION 19

#if NET8_0_OR_GREATER
    private static readonly Vector256<byte> Rot24Mask = Vector256.Create(
        (byte)3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10,
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10);

    private static readonly Vector256<byte> Rot16Mask = Vector256.Create(
        (byte)2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9,
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9);
#endif

    /// <summary>
    /// Computes an Argon2 hash using the specified parameters
    /// </summary>
    /// <param name="password">Password to hash</param>
    /// <param name="salt">Salt value (should be at least 8 bytes)</param>
    /// <param name="iterations">Number of iterations (time cost)</param>
    /// <param name="memorySize">Memory usage in KB (must be at least 8 * parallelism)</param>
    /// <param name="parallelism">Parallelism level (number of lanes)</param>
    /// <param name="hashLength">Output hash length in bytes</param>
    /// <param name="type">Argon2 variant to use</param>
    /// <param name="associatedData">Optional associated data</param>
    /// <param name="secret">Optional secret key</param>
    /// <returns>Computed hash as byte array</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid</exception>
    public byte[] Hash(
        byte[] password,
        byte[] salt,
        int iterations,
        int memorySize,
        int parallelism,
        int hashLength,
        Argon2Type type,
        byte[]? associatedData = null,
        byte[]? secret = null)
    {
        // Validate inputs
        if (iterations < 1)
        {
            throw new ArgumentException("Iterations must be positive", nameof(iterations));
        }
        if (memorySize < 1)
        {
            throw new ArgumentException("Memory size must be positive", nameof(memorySize));
        }
        if (parallelism < 1)
        {
            throw new ArgumentException("Parallelism must be positive", nameof(parallelism));
        }
        if (hashLength < 1)
        {
            throw new ArgumentException("Hash length must be positive", nameof(hashLength));
        }
        if (parallelism > memorySize)
        {
            throw new ArgumentException("Parallelism cannot exceed memory size", nameof(parallelism));
        }

        // RFC 9106: The memory size m MUST be at least 8*p KB
        if (memorySize < 8 * parallelism)
        {
            throw new ArgumentException($"Memory size must be at least {8 * parallelism} KB for {parallelism} parallelism", nameof(memorySize));
        }

        // Password and salt can be empty for Argon2, but not null
        password ??= [];
        salt ??= [];

        var context = new Argon2Context
        {
            Password = password,
            Salt = salt,
            Secret = secret ?? [],
            AssociatedData = associatedData ?? [],
            Iterations = iterations,
            Memory = memorySize,
            Lanes = parallelism,
            HashLength = hashLength,
            Type = type
        };

        return ComputeHash(context);
    }

    private byte[] ComputeHash(Argon2Context context)
    {
        // RFC 9106 Section 3.1: q = m' / p where m' = 4 * p * floor(m / (4 * p))
        var actualMemoryBlocks = context.ActualMemoryBlocks;
        var segmentLength = context.SegmentLength;
        var totalWords = checked(actualMemoryBlocks * BLOCK_WORDS);

        var memory = ArrayPool<ulong>.Shared.Rent(totalWords);
        try
        {
            var memSpan = memory.AsSpan(0, totalWords);
            InitializeMemory(context, memSpan);

            for (var pass = 0; pass < context.Iterations; pass++)
            {
                for (var slice = 0; slice < 4; slice++)
                {
                    for (var lane = 0; lane < context.Lanes; lane++)
                    {
                        FillSegment(context, memSpan, pass, lane, slice, segmentLength);
                    }
                }
            }

            return Finalize(context, memSpan);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(memory.AsSpan(0, totalWords)));
            ArrayPool<ulong>.Shared.Return(memory);
        }
    }

    /// <summary>
    /// Initialize memory with first two blocks per lane
    /// RFC 9106 Section 3.2
    /// </summary>
    private void InitializeMemory(Argon2Context context, Span<ulong> memory)
    {
        var blake2bCore = new Blake2bCore(policy);

        // Calculate H_0 as per RFC 9106 Section 3.2
        var h0Input = BuildH0Input(context);
        Span<byte> h0 = stackalloc byte[64];
        Span<byte> blockInput = stackalloc byte[72];

        try
        {
            blake2bCore.ComputeHash(h0Input, h0);
            h0.CopyTo(blockInput);

            var blocksPerLane = context.BlocksPerLane;

            // Initialize first two blocks of each lane
            for (var lane = 0; lane < context.Lanes; lane++)
            {
                var startIdx = lane * blocksPerLane;

                // B[i][0] = H'^(1024)(H_0 || LE32(0) || LE32(i))
                BinaryHelpers.WriteInt32LittleEndian(blockInput, 64, 0);
                BinaryHelpers.WriteInt32LittleEndian(blockInput, 68, lane);
                var block0Data = blake2bCore.ComputeLongHash(blockInput, BLOCK_SIZE);
                try
                {
                    BytesToBlock(block0Data, memory.Slice(startIdx * BLOCK_WORDS, BLOCK_WORDS));
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(block0Data);
                }

                // B[i][1] = H'^(1024)(H_0 || LE32(1) || LE32(i))
                BinaryHelpers.WriteInt32LittleEndian(blockInput, 64, 1);
                BinaryHelpers.WriteInt32LittleEndian(blockInput, 68, lane);
                var block1Data = blake2bCore.ComputeLongHash(blockInput, BLOCK_SIZE);
                try
                {
                    BytesToBlock(block1Data, memory.Slice((startIdx + 1) * BLOCK_WORDS, BLOCK_WORDS));
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(block1Data);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h0Input);
            SecureMemoryOperations.SecureClear(h0);
            SecureMemoryOperations.SecureClear(blockInput);
        }
    }

    /// <summary>
    /// Build input for H_0 calculation according to RFC 9106
    /// H_0 = H^(64)(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v) || LE32(y) ||
    ///               LE32(length(P)) || P || LE32(length(S)) || S ||
    ///               LE32(length(K)) || K || LE32(length(X)) || X)
    /// </summary>
    private static byte[] BuildH0Input(Argon2Context context)
    {
        var length = 40 +
                     context.Password.Length +
                     context.Salt.Length +
                     context.Secret.Length +
                     context.AssociatedData.Length;

        var buffer = new byte[length];
        var offset = 0;

        // p: parallelism degree
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Lanes);
        offset += 4;

        // T: tag length in bytes
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.HashLength);
        offset += 4;

        // m: memory size in KB
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Memory);
        offset += 4;

        // t: number of iterations
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Iterations);
        offset += 4;

        // v: VERSION number (19 = 0x13)
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, VERSION);
        offset += 4;

        // y: Argon2 type (0=Argon2d, 1=Argon2i, 2=Argon2id)
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, (int)context.Type);
        offset += 4;

        // Password with length prefix
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Password.Length);
        offset += 4;
        Array.Copy(context.Password, 0, buffer, offset, context.Password.Length);
        offset += context.Password.Length;

        // Salt with length prefix
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Salt.Length);
        offset += 4;
        Array.Copy(context.Salt, 0, buffer, offset, context.Salt.Length);
        offset += context.Salt.Length;

        // Secret with length prefix
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.Secret.Length);
        offset += 4;
        Array.Copy(context.Secret, 0, buffer, offset, context.Secret.Length);
        offset += context.Secret.Length;

        // Associated data with length prefix
        BinaryHelpers.WriteInt32LittleEndian(buffer, offset, context.AssociatedData.Length);
        offset += 4;
        Array.Copy(context.AssociatedData, 0, buffer, offset, context.AssociatedData.Length);

        return buffer;
    }

    /// <summary>
    /// Fill a segment of memory blocks
    /// RFC 9106 Section 3.4
    /// </summary>
    private static void FillSegment(Argon2Context context, Span<ulong> memory, int pass, int lane, int slice, int segmentLength)
    {
        // Determine addressing mode
        var dataIndependentAddressing = context.Type == Argon2Type.Argon2i ||
                                       (context.Type == Argon2Type.Argon2id && pass == 0 && slice < 2);

        var blocksPerLane = context.BlocksPerLane;
        var laneOffset = lane * blocksPerLane;
        var laneEnd = laneOffset + blocksPerLane;
        var startingIndex = laneOffset + (slice * segmentLength);
        var currentIndex = startingIndex;

        // Skip first two blocks in first segment of first pass
        if (pass == 0 && slice == 0)
        {
            currentIndex += 2;
        }

        // Stack-allocated reusable scratch blocks (zero heap allocations)
        Span<ulong> blockR = stackalloc ulong[BLOCK_WORDS];
        Span<ulong> blockZ = stackalloc ulong[BLOCK_WORDS];
        Span<ulong> addressBlock = dataIndependentAddressing ? stackalloc ulong[BLOCK_WORDS] : default;
        Span<ulong> inputBlock = dataIndependentAddressing ? stackalloc ulong[BLOCK_WORDS] : default;

        try
        {
            if (dataIndependentAddressing)
            {
                inputBlock.Clear();
                inputBlock[0] = (ulong)pass;
                inputBlock[1] = (ulong)lane;
                inputBlock[2] = (ulong)slice;
                inputBlock[3] = (ulong)context.ActualMemoryBlocks;
                inputBlock[4] = (ulong)context.Iterations;
                inputBlock[5] = (ulong)context.Type;
                inputBlock[6] = 1; // Counter for address generation (starts at 1 per RFC)

                GenerateAddresses(inputBlock, addressBlock, blockR, blockZ);
            }

            var endIndex = startingIndex + segmentLength;
            var withXor = pass > 0;
            var lanes = (ulong)context.Lanes;

            for (var i = currentIndex; i < endIndex; i++)
            {
                var segmentIndex = i - startingIndex;
                var prevBlockIndex = i - 1;
                if (prevBlockIndex < laneOffset)
                {
                    prevBlockIndex = laneEnd - 1; // Wrap to end of lane
                }

                ulong pseudoRandom;
                if (dataIndependentAddressing)
                {
                    var addressIndex = segmentIndex & 127;
                    if (addressIndex == 0 && segmentIndex != 0)
                    {
                        GenerateAddresses(inputBlock, addressBlock, blockR, blockZ);
                    }

                    pseudoRandom = addressBlock[addressIndex];
                }
                else
                {
                    // Data-dependent addressing: use previous block's first word
                    pseudoRandom = memory[prevBlockIndex * BLOCK_WORDS];
                }

                // Determine reference lane
                var refLane = (int)((pseudoRandom >> 32) % lanes);

                // First slice of first pass can only reference same lane
                if (pass == 0 && slice == 0)
                {
                    refLane = lane;
                }

                // Calculate reference block index
                var refIndex = IndexAlpha(context, pass, slice, segmentIndex, (uint)pseudoRandom, refLane == lane);
                var refBlockIndex = (refLane * blocksPerLane) + refIndex;

                var prevBlock = memory.Slice(prevBlockIndex * BLOCK_WORDS, BLOCK_WORDS);
                var refBlock = memory.Slice(refBlockIndex * BLOCK_WORDS, BLOCK_WORDS);
                var nextBlock = memory.Slice(i * BLOCK_WORDS, BLOCK_WORDS);

                FillBlock(prevBlock, refBlock, nextBlock, withXor, blockR, blockZ);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(blockR));
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(blockZ));
            if (dataIndependentAddressing)
            {
                SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(addressBlock));
                SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(inputBlock));
            }
        }
    }

    /// <summary>
    /// IndexAlpha: Calculate block reference index
    /// RFC 9106 Section 3.4
    /// </summary>
    private static int IndexAlpha(Argon2Context context, int pass, int slice, int index, uint pseudoRandom, bool sameLane)
    {
        var blocksPerLane = context.BlocksPerLane;
        var segmentLength = context.SegmentLength;

        // Calculate reference area size W
        int referenceAreaSize;

        if (pass == 0)
        {
            // First pass
            if (slice == 0)
            {
                // First slice: can only reference previous blocks in same lane
                referenceAreaSize = index - 1;
            }
            else
            {
                if (sameLane)
                {
                    // Same lane: all previous segments + current segment up to index
                    referenceAreaSize = (slice * segmentLength) + index - 1;
                }
                else
                {
                    // Different lane: all previous complete segments
                    referenceAreaSize = (slice * segmentLength) + (index == 0 ? -1 : 0);
                }
            }
        }
        else
        {
            // Subsequent passes: can reference all memory except current segment
            if (sameLane)
            {
                // Same lane: all blocks except current segment + blocks in current segment up to index
                referenceAreaSize = blocksPerLane - segmentLength + index - 1;
            }
            else
            {
                // Different lane: all blocks except current segment
                referenceAreaSize = blocksPerLane - segmentLength + (index == 0 ? -1 : 0);
            }
        }

        if (referenceAreaSize <= 0)
        {
            return 0;
        }

        // Apply mapping function: phi(x) = W * (1 - x^2 / 2^64)
        var x = (ulong)pseudoRandom;
        var xSquared = x * x;
        var relativePosition = (ulong)referenceAreaSize - 1UL - (((ulong)referenceAreaSize * (xSquared >> 32)) >> 32);

        // Calculate starting position in lane
        var startPosition = 0;
        if (pass != 0)
        {
            // For subsequent passes, start from next segment (wrapping to 0 for slice 3)
            startPosition = ((slice + 1) & 3) * segmentLength;
        }

        return (int)(((ulong)startPosition + relativePosition) % (ulong)blocksPerLane);
    }

    /// <summary>
    /// FillBlock: Argon2 compression function (fused XOR + permutation, zero originalNext copy)
    /// RFC 9106 Section 3.4
    /// </summary>
    private static void FillBlock(
        ReadOnlySpan<ulong> prevBlock,
        ReadOnlySpan<ulong> refBlock,
        Span<ulong> nextBlock,
        bool withXor,
        Span<ulong> blockR,
        Span<ulong> blockZ)
    {
#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var prevRef = ref MemoryMarshal.GetReference(prevBlock);
            ref var refRef = ref MemoryMarshal.GetReference(refBlock);
            ref var nextRef = ref MemoryMarshal.GetReference(nextBlock);
            ref var rRef = ref MemoryMarshal.GetReference(blockR);
            ref var zRef = ref MemoryMarshal.GetReference(blockZ);

            if (withXor)
            {
                for (var i = 0; i < BLOCK_WORDS; i += 4)
                {
                    var r = Vector256.LoadUnsafe(ref prevRef, (nuint)i) ^ Vector256.LoadUnsafe(ref refRef, (nuint)i);
                    r.StoreUnsafe(ref zRef, (nuint)i);
                    (r ^ Vector256.LoadUnsafe(ref nextRef, (nuint)i)).StoreUnsafe(ref rRef, (nuint)i);
                }
            }
            else
            {
                for (var i = 0; i < BLOCK_WORDS; i += 4)
                {
                    var r = Vector256.LoadUnsafe(ref prevRef, (nuint)i) ^ Vector256.LoadUnsafe(ref refRef, (nuint)i);
                    r.StoreUnsafe(ref zRef, (nuint)i);
                    r.StoreUnsafe(ref rRef, (nuint)i);
                }
            }

            ApplyBlake2bPermutation(blockZ);

            for (var i = 0; i < BLOCK_WORDS; i += 4)
            {
                (Vector256.LoadUnsafe(ref zRef, (nuint)i) ^ Vector256.LoadUnsafe(ref rRef, (nuint)i))
                    .StoreUnsafe(ref nextRef, (nuint)i);
            }

            return;
        }
#endif
        if (withXor)
        {
            for (var i = 0; i < BLOCK_WORDS; i++)
            {
                var r = prevBlock[i] ^ refBlock[i];
                blockZ[i] = r;
                blockR[i] = r ^ nextBlock[i];
            }
        }
        else
        {
            for (var i = 0; i < BLOCK_WORDS; i++)
            {
                var r = prevBlock[i] ^ refBlock[i];
                blockZ[i] = r;
                blockR[i] = r;
            }
        }

        ApplyBlake2bPermutation(blockZ);

        for (var i = 0; i < BLOCK_WORDS; i++)
        {
            nextBlock[i] = blockZ[i] ^ blockR[i];
        }
    }

    /// <summary>
    /// Specialized FillBlock for address generation where prevBlock is all zeros.
    /// Safe when <paramref name="refBlock"/> and <paramref name="nextBlock"/> alias.
    /// </summary>
    private static void FillBlockZeroFirst(
        ReadOnlySpan<ulong> refBlock,
        Span<ulong> nextBlock,
        Span<ulong> blockR,
        Span<ulong> blockZ)
    {
        refBlock.CopyTo(blockR);
        refBlock.CopyTo(blockZ);
        ApplyBlake2bPermutation(blockZ);

#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var rRef = ref MemoryMarshal.GetReference(blockR);
            ref var zRef = ref MemoryMarshal.GetReference(blockZ);
            ref var nextRef = ref MemoryMarshal.GetReference(nextBlock);
            for (var i = 0; i < BLOCK_WORDS; i += 4)
            {
                (Vector256.LoadUnsafe(ref zRef, (nuint)i) ^ Vector256.LoadUnsafe(ref rRef, (nuint)i))
                    .StoreUnsafe(ref nextRef, (nuint)i);
            }

            return;
        }
#endif
        for (var i = 0; i < BLOCK_WORDS; i++)
        {
            nextBlock[i] = blockZ[i] ^ blockR[i];
        }
    }

    /// <summary>
    /// Apply Blake2b-based permutation P to a 128-word block.
    /// </summary>
    internal static void ApplyBlake2bPermutation(Span<ulong> block)
    {
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            ApplyBlake2bPermutationAvx2(block);
            return;
        }
#endif
        ApplyBlake2bPermutationScalar(block);
    }

#if NET8_0_OR_GREATER
    internal static void ApplyBlake2bPermutationAvx2(Span<ulong> block)
    {
        ref var bRef = ref MemoryMarshal.GetReference(block);

        // Apply column-wise mixing (8 columns of 16 elements each)
        for (var col = 0; col < 8; col++)
        {
            var baseIdx = (nuint)(col * 16);
            var r0 = Vector256.LoadUnsafe(ref bRef, baseIdx);
            var r1 = Vector256.LoadUnsafe(ref bRef, baseIdx + 4);
            var r2 = Vector256.LoadUnsafe(ref bRef, baseIdx + 8);
            var r3 = Vector256.LoadUnsafe(ref bRef, baseIdx + 12);

            Blake2bRoundAvx2(ref r0, ref r1, ref r2, ref r3);

            r0.StoreUnsafe(ref bRef, baseIdx);
            r1.StoreUnsafe(ref bRef, baseIdx + 4);
            r2.StoreUnsafe(ref bRef, baseIdx + 8);
            r3.StoreUnsafe(ref bRef, baseIdx + 12);
        }

        // Apply row-wise mixing (8 rows of 16 elements each: 2 elements from each column)
        for (var row = 0; row < 8; row++)
        {
            var o = (nuint)(row * 2);
            var r0 = Vector256.Create(
                Vector128.LoadUnsafe(ref bRef, o),
                Vector128.LoadUnsafe(ref bRef, o + 16));
            var r1 = Vector256.Create(
                Vector128.LoadUnsafe(ref bRef, o + 32),
                Vector128.LoadUnsafe(ref bRef, o + 48));
            var r2 = Vector256.Create(
                Vector128.LoadUnsafe(ref bRef, o + 64),
                Vector128.LoadUnsafe(ref bRef, o + 80));
            var r3 = Vector256.Create(
                Vector128.LoadUnsafe(ref bRef, o + 96),
                Vector128.LoadUnsafe(ref bRef, o + 112));

            Blake2bRoundAvx2(ref r0, ref r1, ref r2, ref r3);

            r0.GetLower().StoreUnsafe(ref bRef, o);
            r0.GetUpper().StoreUnsafe(ref bRef, o + 16);
            r1.GetLower().StoreUnsafe(ref bRef, o + 32);
            r1.GetUpper().StoreUnsafe(ref bRef, o + 48);
            r2.GetLower().StoreUnsafe(ref bRef, o + 64);
            r2.GetUpper().StoreUnsafe(ref bRef, o + 80);
            r3.GetLower().StoreUnsafe(ref bRef, o + 96);
            r3.GetUpper().StoreUnsafe(ref bRef, o + 112);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Blake2bRoundAvx2(
        ref Vector256<ulong> r0,
        ref Vector256<ulong> r1,
        ref Vector256<ulong> r2,
        ref Vector256<ulong> r3)
    {
        // Column step
        GBAvx2(ref r0, ref r1, ref r2, ref r3);

        // Diagonalize
        r1 = Avx2.Permute4x64(r1, 0x39);
        r2 = Avx2.Permute4x64(r2, 0x4E);
        r3 = Avx2.Permute4x64(r3, 0x93);

        // Diagonal step
        GBAvx2(ref r0, ref r1, ref r2, ref r3);

        // Undiagonalize
        r1 = Avx2.Permute4x64(r1, 0x93);
        r2 = Avx2.Permute4x64(r2, 0x4E);
        r3 = Avx2.Permute4x64(r3, 0x39);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GBAvx2(
        ref Vector256<ulong> a,
        ref Vector256<ulong> b,
        ref Vector256<ulong> c,
        ref Vector256<ulong> d)
    {
        a = a + b + Vector256.ShiftLeft(Avx2.Multiply(a.AsUInt32(), b.AsUInt32()), 1);
        d ^= a;
        d = Avx2.Shuffle(d.AsUInt32(), 0xB1).AsUInt64(); // RotR 32

        c = c + d + Vector256.ShiftLeft(Avx2.Multiply(c.AsUInt32(), d.AsUInt32()), 1);
        b ^= c;
        b = Avx2.Shuffle(b.AsByte(), Rot24Mask).AsUInt64(); // RotR 24

        a = a + b + Vector256.ShiftLeft(Avx2.Multiply(a.AsUInt32(), b.AsUInt32()), 1);
        d ^= a;
        d = Avx2.Shuffle(d.AsByte(), Rot16Mask).AsUInt64(); // RotR 16

        c = c + d + Vector256.ShiftLeft(Avx2.Multiply(c.AsUInt32(), d.AsUInt32()), 1);
        b ^= c;
        b = Vector256.ShiftRightLogical(b, 63) | Vector256.ShiftLeft(b, 1); // RotR 63
    }
#endif

    internal static void ApplyBlake2bPermutationScalar(Span<ulong> block)
    {
        // Column-wise mixing (8 columns of 16 elements each)
        for (var col = 0; col < 8; col++)
        {
            var o = col * 16;
            ulong v0 = block[o], v1 = block[o + 1], v2 = block[o + 2], v3 = block[o + 3];
            ulong v4 = block[o + 4], v5 = block[o + 5], v6 = block[o + 6], v7 = block[o + 7];
            ulong v8 = block[o + 8], v9 = block[o + 9], v10 = block[o + 10], v11 = block[o + 11];
            ulong v12 = block[o + 12], v13 = block[o + 13], v14 = block[o + 14], v15 = block[o + 15];

            Blake2bRoundScalar(
                ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7,
                ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);

            block[o] = v0; block[o + 1] = v1; block[o + 2] = v2; block[o + 3] = v3;
            block[o + 4] = v4; block[o + 5] = v5; block[o + 6] = v6; block[o + 7] = v7;
            block[o + 8] = v8; block[o + 9] = v9; block[o + 10] = v10; block[o + 11] = v11;
            block[o + 12] = v12; block[o + 13] = v13; block[o + 14] = v14; block[o + 15] = v15;
        }

        // Row-wise mixing (8 rows of 16 elements each)
        for (var row = 0; row < 8; row++)
        {
            var o = row * 2;
            ulong v0 = block[o], v1 = block[o + 1];
            ulong v2 = block[o + 16], v3 = block[o + 17];
            ulong v4 = block[o + 32], v5 = block[o + 33];
            ulong v6 = block[o + 48], v7 = block[o + 49];
            ulong v8 = block[o + 64], v9 = block[o + 65];
            ulong v10 = block[o + 80], v11 = block[o + 81];
            ulong v12 = block[o + 96], v13 = block[o + 97];
            ulong v14 = block[o + 112], v15 = block[o + 113];

            Blake2bRoundScalar(
                ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7,
                ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);

            block[o] = v0; block[o + 1] = v1;
            block[o + 16] = v2; block[o + 17] = v3;
            block[o + 32] = v4; block[o + 33] = v5;
            block[o + 48] = v6; block[o + 49] = v7;
            block[o + 64] = v8; block[o + 65] = v9;
            block[o + 80] = v10; block[o + 81] = v11;
            block[o + 96] = v12; block[o + 97] = v13;
            block[o + 112] = v14; block[o + 113] = v15;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Blake2bRoundScalar(
        ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3,
        ref ulong v4, ref ulong v5, ref ulong v6, ref ulong v7,
        ref ulong v8, ref ulong v9, ref ulong v10, ref ulong v11,
        ref ulong v12, ref ulong v13, ref ulong v14, ref ulong v15)
    {
        // Column step
        GB(ref v0, ref v4, ref v8, ref v12);
        GB(ref v1, ref v5, ref v9, ref v13);
        GB(ref v2, ref v6, ref v10, ref v14);
        GB(ref v3, ref v7, ref v11, ref v15);

        // Diagonal step
        GB(ref v0, ref v5, ref v10, ref v15);
        GB(ref v1, ref v6, ref v11, ref v12);
        GB(ref v2, ref v7, ref v8, ref v13);
        GB(ref v3, ref v4, ref v9, ref v14);
    }

    /// <summary>
    /// GB function: Modified Blake2b mixing function with multiplication
    /// RFC 9106 Section 3.4
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GB(ref ulong a, ref ulong b, ref ulong c, ref ulong d)
    {
        a = a + b + (2UL * Mul(a, b));
        d = BitOperations.RotateRight(d ^ a, 32);
        c = c + d + (2UL * Mul(c, d));
        b = BitOperations.RotateRight(b ^ c, 24);
        a = a + b + (2UL * Mul(a, b));
        d = BitOperations.RotateRight(d ^ a, 16);
        c = c + d + (2UL * Mul(c, d));
        b = BitOperations.RotateRight(b ^ c, 63);
    }

    /// <summary>
    /// Multiplication function for Argon2: Mul(x,y) = (x &amp; 0xFFFFFFFF) * (y &amp; 0xFFFFFFFF)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Mul(ulong x, ulong y) => (x & 0xFFFFFFFFUL) * (y & 0xFFFFFFFFUL);

    /// <summary>
    /// Generate addresses for data-independent addressing (Argon2i / Argon2id)
    /// RFC 9106 Section 3.4
    /// </summary>
    private static void GenerateAddresses(Span<ulong> input, Span<ulong> output, Span<ulong> blockR, Span<ulong> blockZ)
    {
        FillBlockZeroFirst(input, output, blockR, blockZ);
        FillBlockZeroFirst(output, output, blockR, blockZ);
        input[6]++; // Increment counter after generating addresses
    }

    private byte[] Finalize(Argon2Context context, ReadOnlySpan<ulong> memory)
    {
        var blake2bCore = new Blake2bCore(policy);
        var blocksPerLane = context.BlocksPerLane;
        Span<ulong> finalBlock = stackalloc ulong[BLOCK_WORDS];
        Span<byte> finalBlockBytes = stackalloc byte[BLOCK_SIZE];

        try
        {
            for (var lane = 0; lane < context.Lanes; lane++)
            {
                var lastBlockInLane = memory.Slice((((lane + 1) * blocksPerLane) - 1) * BLOCK_WORDS, BLOCK_WORDS);
                for (var i = 0; i < BLOCK_WORDS; i++)
                {
                    finalBlock[i] ^= lastBlockInLane[i];
                }
            }

            BlockToBytes(finalBlock, finalBlockBytes);
            return blake2bCore.ComputeLongHash(finalBlockBytes, context.HashLength);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(finalBlock));
            SecureMemoryOperations.SecureClear(finalBlockBytes);
        }
    }

    private static void BlockToBytes(ReadOnlySpan<ulong> block, Span<byte> bytes)
    {
        for (var i = 0; i < BLOCK_WORDS; i++)
        {
            BinaryHelpers.WriteUInt64LittleEndian(bytes, i * 8, block[i]);
        }
    }

    private static void BytesToBlock(ReadOnlySpan<byte> bytes, Span<ulong> block)
    {
        for (var i = 0; i < BLOCK_WORDS; i++)
        {
            block[i] = BinaryHelpers.ReadUInt64LittleEndian(bytes, i * 8);
        }
    }

    /// <summary>
    /// Represents parameters for an Argon2 computation.
    /// </summary>
    internal sealed class Argon2Context
    {
        public byte[] Password { get; init; } = [];
        public byte[] Salt { get; init; } = [];
        public byte[] Secret { get; init; } = [];
        public byte[] AssociatedData { get; init; } = [];
        public int Iterations { get; init; }
        public int Memory { get; init; }
        public int Lanes { get; init; }
        public int HashLength { get; init; }
        public Argon2Type Type { get; init; }

        /// <summary>Gets the number of 1024-byte blocks per segment (floor(m / (4 * p))).</summary>
        public int SegmentLength => Memory / (4 * Lanes);

        /// <summary>Gets the number of 1024-byte blocks per lane (4 * SegmentLength).</summary>
        public int BlocksPerLane => SegmentLength * 4;

        /// <summary>Gets the actual memory block count rounded down to a multiple of 4 * p (m').</summary>
        public int ActualMemoryBlocks => BlocksPerLane * Lanes;
    }
}
