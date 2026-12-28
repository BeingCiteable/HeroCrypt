using System.Buffers;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// Pure-managed BZip2 decoder with block/stream CRC-32 verification and strict output-size bomb protection.
/// </summary>
internal static class Bzip2Decoder
{
    private const int GroupSize = 50;
    private const int MaxGroups = 6;
    private const int MaxAlphaSize = 258;
    private const int MaxCodeLength = 20;
    private const int MaxSelectors = 2 + (900_000 / GroupSize);
    private const int RunA = 0;
    private const int RunB = 1;
    private const ulong BlockMagic = 0x314159265359UL;
    private const ulong EndOfStreamMagic = 0x177245385090UL;

    // Standard BZip2 512-entry randomization interval table (required to decode legacy randomized blocks).
    private static readonly ushort[] RNums =
    [
        619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491,
        741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
        278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697,
        867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
        684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
        73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
        882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604,
        958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
        911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186,
        263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
        184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918,
        873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
        970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99,
        820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
        680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
        170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
        737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375,
        748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
        249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
        926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
        946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502,
        894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
        457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693,
        342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
        497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305,
        170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
        150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831,
        547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
        745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644,
        986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
        780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265,
        203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
    ];

    internal static byte[] Decode(ReadOnlySpan<byte> compressedData, int maxDecompressedSize)
    {
        if (compressedData.Length < 10)
        {
            throw new InvalidDataException("BZip2 stream is too short.");
        }

        if (compressedData[0] != (byte)'B' || compressedData[1] != (byte)'Z' || compressedData[2] != (byte)'h')
        {
            throw new InvalidDataException("Invalid BZip2 header magic. Expected 'BZh'.");
        }

        int blockSize100k = compressedData[3] - '0';
        if (blockSize100k < Bzip2Compression.MinBlockSize100k || blockSize100k > Bzip2Compression.MaxBlockSize100k)
        {
            throw new InvalidDataException($"Invalid BZip2 block size level: '{(char)compressedData[3]}'. Expected '1'-'9'.");
        }

        int maxBlockSize = blockSize100k * 100_000;
        var reader = new BitReader(compressedData, startOffset: 4);

        using var output = new MemoryStream();
        uint computedCombinedCrc = 0;

        int[] tt = ArrayPool<int>.Shared.Rent(maxBlockSize);
        try
        {
            while (true)
            {
                ulong magic = reader.ReadMagic48();
                if (magic == EndOfStreamMagic)
                {
                    uint storedCombinedCrc = reader.ReadUInt32();
                    if (storedCombinedCrc != computedCombinedCrc)
                    {
                        throw new InvalidDataException("BZip2 stream combined CRC mismatch.");
                    }

                    break;
                }

                if (magic != BlockMagic)
                {
                    throw new InvalidDataException("Invalid BZip2 block header magic.");
                }

                uint storedBlockCrc = reader.ReadUInt32();
                bool blockRandomized = reader.ReadBits(1) != 0;

                int origPtr = (int)reader.ReadBits(24);
                int blockLen = DecodeBlockSymbols(ref reader, tt, maxBlockSize, out var unzftab);

                if (blockLen <= 0 || origPtr < 0 || origPtr >= blockLen)
                {
                    throw new InvalidDataException("Invalid BZip2 block origin pointer.");
                }

                uint computedBlockCrc = InverseBwtAndRle1(
                    tt,
                    blockLen,
                    origPtr,
                    blockRandomized,
                    unzftab,
                    output,
                    maxDecompressedSize);

                if (computedBlockCrc != storedBlockCrc)
                {
                    throw new InvalidDataException("BZip2 block CRC mismatch.");
                }

                computedCombinedCrc = Bzip2Crc32.Combine(computedCombinedCrc, computedBlockCrc);
            }
        }
        finally
        {
            ArrayPool<int>.Shared.Return(tt);
        }

        return output.ToArray();
    }

    private static int DecodeBlockSymbols(
        ref BitReader reader,
        int[] tt,
        int maxBlockSize,
        out int[] unzftab)
    {
        // 1. Symbol map
        Span<byte> seqToUnseq = stackalloc byte[256];
        int nInUse = 0;
        uint inUse16 = reader.ReadBits(16);
        for (int group = 0; group < 16; group++)
        {
            if (((inUse16 >> (15 - group)) & 1u) != 0)
            {
                uint groupMask = reader.ReadBits(16);
                int baseVal = group * 16;
                for (int j = 0; j < 16; j++)
                {
                    if (((groupMask >> (15 - j)) & 1u) != 0)
                    {
                        seqToUnseq[nInUse++] = (byte)(baseVal + j);
                    }
                }
            }
        }

        if (nInUse == 0)
        {
            throw new InvalidDataException("BZip2 block has no symbols in use.");
        }

        int alphaSize = nInUse + 2;
        int eob = nInUse + 1;

        // 2. Huffman table count and selector count
        int nGroups = (int)reader.ReadBits(3);
        if (nGroups < 2 || nGroups > MaxGroups)
        {
            throw new InvalidDataException($"Invalid BZip2 Huffman table count: {nGroups}.");
        }

        int nSelectors = (int)reader.ReadBits(15);
        if (nSelectors < 1 || nSelectors > MaxSelectors)
        {
            throw new InvalidDataException($"Invalid BZip2 selector count: {nSelectors}.");
        }

        byte[] selectors = ArrayPool<byte>.Shared.Rent(nSelectors);
        try
        {
            // 3. Unary selector MTF decoding + inverse MTF
            Span<byte> pos = stackalloc byte[MaxGroups];
            for (int t = 0; t < nGroups; t++)
            {
                pos[t] = (byte)t;
            }

            for (int i = 0; i < nSelectors; i++)
            {
                int j = 0;
                while (reader.ReadBit() != 0)
                {
                    j++;
                    if (j >= nGroups)
                    {
                        throw new InvalidDataException("Invalid BZip2 selector MTF value.");
                    }
                }

                byte tmp = pos[j];
                while (j > 0)
                {
                    pos[j] = pos[j - 1];
                    j--;
                }

                pos[0] = tmp;
                selectors[i] = tmp;
            }

            // 4. Delta-encoded canonical Huffman code lengths
            int[][] limit = new int[nGroups][];
            int[][] baseTables = new int[nGroups][];
            int[][] perm = new int[nGroups][];
            Span<int> minLens = stackalloc int[MaxGroups];
            Span<int> maxLens = stackalloc int[MaxGroups];
            Span<byte> lengths = stackalloc byte[MaxAlphaSize];

            for (int t = 0; t < nGroups; t++)
            {
                int curr = (int)reader.ReadBits(5);
                if (curr < 1 || curr > MaxCodeLength)
                {
                    throw new InvalidDataException($"Invalid initial BZip2 Huffman code length: {curr}.");
                }

                int minLen = MaxCodeLength + 1;
                int maxLen = 0;

                for (int v = 0; v < alphaSize; v++)
                {
                    while (reader.ReadBit() != 0)
                    {
                        curr += reader.ReadBit() == 0 ? 1 : -1;
                        if (curr < 1 || curr > MaxCodeLength)
                        {
                            throw new InvalidDataException($"Invalid BZip2 Huffman code length: {curr}.");
                        }
                    }

                    lengths[v] = (byte)curr;
                    if (curr < minLen)
                    {
                        minLen = curr;
                    }

                    if (curr > maxLen)
                    {
                        maxLen = curr;
                    }
                }

                limit[t] = new int[MaxCodeLength + 3];
                baseTables[t] = new int[MaxCodeLength + 3];
                perm[t] = new int[alphaSize];
                minLens[t] = minLen;
                maxLens[t] = maxLen;

                BuildDecodeTables(
                    limit[t],
                    baseTables[t],
                    perm[t],
                    lengths.Slice(0, alphaSize),
                    minLen,
                    maxLen);
            }

            // 5. Decode Huffman symbols -> inverse RLE2 + inverse MTF into tt[]
            unzftab = new int[256];
            Span<byte> yy = stackalloc byte[256];
            for (int i = 0; i < nInUse; i++)
            {
                yy[i] = seqToUnseq[i];
            }

            int groupNo = -1;
            int groupPos = 0;
            int currentTable = 0;
            int blockLen = 0;

            int nextSym = ReadNextSymbol(
                ref reader,
                selectors,
                nSelectors,
                ref groupNo,
                ref groupPos,
                ref currentTable,
                limit,
                baseTables,
                perm,
                minLens,
                maxLens,
                alphaSize);

            while (nextSym != eob)
            {
                if (nextSym == RunA || nextSym == RunB)
                {
                    int es = -1;
                    int n = 1;
                    do
                    {
                        if (nextSym == RunA)
                        {
                            es += n;
                        }
                        else
                        {
                            es += 2 * n;
                        }

                        if (es >= maxBlockSize)
                        {
                            throw new InvalidDataException("BZip2 block size limit exceeded.");
                        }

                        n <<= 1;
                        nextSym = ReadNextSymbol(
                            ref reader,
                            selectors,
                            nSelectors,
                            ref groupNo,
                            ref groupPos,
                            ref currentTable,
                            limit,
                            baseTables,
                            perm,
                            minLens,
                            maxLens,
                            alphaSize);
                    }
                    while (nextSym == RunA || nextSym == RunB);

                    es++;
                    if (blockLen > maxBlockSize - es)
                    {
                        throw new InvalidDataException("BZip2 block size limit exceeded.");
                    }

                    byte ch = yy[0];
                    unzftab[ch] += es;
                    for (int k = 0; k < es; k++)
                    {
                        tt[blockLen++] = ch;
                    }
                }
                else
                {
                    int mtfIdx = nextSym - 1;
                    if (mtfIdx >= nInUse)
                    {
                        throw new InvalidDataException("Invalid BZip2 MTF symbol index.");
                    }

                    byte ch = yy[mtfIdx];
                    for (int k = mtfIdx; k > 0; k--)
                    {
                        yy[k] = yy[k - 1];
                    }

                    yy[0] = ch;

                    if (blockLen >= maxBlockSize)
                    {
                        throw new InvalidDataException("BZip2 block size limit exceeded.");
                    }

                    unzftab[ch]++;
                    tt[blockLen++] = ch;

                    nextSym = ReadNextSymbol(
                        ref reader,
                        selectors,
                        nSelectors,
                        ref groupNo,
                        ref groupPos,
                        ref currentTable,
                        limit,
                        baseTables,
                        perm,
                        minLens,
                        maxLens,
                        alphaSize);
                }
            }

            return blockLen;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(selectors);
        }
    }

    private static int ReadNextSymbol(
        ref BitReader reader,
        byte[] selectors,
        int nSelectors,
        ref int groupNo,
        ref int groupPos,
        ref int currentTable,
        int[][] limit,
        int[][] baseTables,
        int[][] perm,
        scoped ReadOnlySpan<int> minLens,
        scoped ReadOnlySpan<int> maxLens,
        int alphaSize)
    {
        if (groupPos == 0)
        {
            groupNo++;
            if (groupNo >= nSelectors)
            {
                throw new InvalidDataException("BZip2 block exceeds selector count.");
            }

            groupPos = GroupSize;
            currentTable = selectors[groupNo];
        }

        groupPos--;

        int zn = minLens[currentTable];
        int maxLen = maxLens[currentTable];
        int[] tableLimit = limit[currentTable];
        int zvec = (int)reader.ReadBits(zn);

        while (zvec > tableLimit[zn])
        {
            zn++;
            if (zn > maxLen)
            {
                throw new InvalidDataException("Invalid BZip2 Huffman code.");
            }

            zvec = (zvec << 1) | (int)reader.ReadBit();
        }

        int idx = zvec - baseTables[currentTable][zn];
        if ((uint)idx >= (uint)alphaSize)
        {
            throw new InvalidDataException("Invalid BZip2 Huffman symbol index.");
        }

        return perm[currentTable][idx];
    }

    private static void BuildDecodeTables(
        int[] limit,
        int[] baseTable,
        int[] perm,
        ReadOnlySpan<byte> lengths,
        int minLen,
        int maxLen)
    {
        int alphaSize = lengths.Length;
        int pp = 0;
        for (int i = minLen; i <= maxLen; i++)
        {
            for (int j = 0; j < alphaSize; j++)
            {
                if (lengths[j] == i)
                {
                    perm[pp++] = j;
                }
            }
        }

        for (int i = 0; i < alphaSize; i++)
        {
            baseTable[lengths[i] + 1]++;
        }

        for (int i = 1; i < baseTable.Length; i++)
        {
            baseTable[i] += baseTable[i - 1];
        }

        int vec = 0;
        for (int i = minLen; i <= maxLen; i++)
        {
            vec += baseTable[i + 1] - baseTable[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }

        for (int i = minLen + 1; i <= maxLen; i++)
        {
            baseTable[i] = ((limit[i - 1] + 1) << 1) - baseTable[i];
        }
    }

    private static uint InverseBwtAndRle1(
        int[] tt,
        int blockLen,
        int origPtr,
        bool blockRandomized,
        int[] unzftab,
        MemoryStream output,
        int maxDecompressedSize)
    {
        Span<int> cftab = stackalloc int[256];
        int sum = 0;
        for (int i = 0; i < 256; i++)
        {
            cftab[i] = sum;
            sum += unzftab[i];
        }

        for (int i = 0; i < blockLen; i++)
        {
            byte ch = (byte)(tt[i] & 0xFF);
            tt[cftab[ch]] |= i << 8;
            cftab[ch]++;
        }

        uint crc = Bzip2Crc32.InitialValue;
        int tPos = tt[origPtr] >> 8;
        int remaining = blockLen;
        int prevByte = -1;
        int runLen = 0;
        int rNToGo = 0;
        int rTPos = 0;

        while (remaining > 0)
        {
            int val = tt[tPos];
            byte ch = (byte)(val & 0xFF);
            tPos = val >> 8;
            remaining--;

            if (blockRandomized)
            {
                if (rNToGo == 0)
                {
                    rNToGo = RNums[rTPos];
                    rTPos++;
                    if (rTPos == 512)
                    {
                        rTPos = 0;
                    }
                }

                rNToGo--;
                if (rNToGo == 1)
                {
                    ch ^= 1;
                }
            }

            if (output.Length >= maxDecompressedSize)
            {
                throw new InvalidDataException("Decompressed data exceeds the maximum allowed size.");
            }

            output.WriteByte(ch);
            crc = Bzip2Crc32.Update(crc, ch);

            if (ch == prevByte)
            {
                runLen++;
            }
            else
            {
                prevByte = ch;
                runLen = 1;
            }

            if (runLen == 4)
            {
                if (remaining == 0)
                {
                    throw new InvalidDataException("Unexpected end of BZip2 block during RLE1 decoding.");
                }

                int countVal = tt[tPos];
                byte extraByte = (byte)(countVal & 0xFF);
                tPos = countVal >> 8;
                remaining--;

                if (blockRandomized)
                {
                    if (rNToGo == 0)
                    {
                        rNToGo = RNums[rTPos];
                        rTPos++;
                        if (rTPos == 512)
                        {
                            rTPos = 0;
                        }
                    }

                    rNToGo--;
                    if (rNToGo == 1)
                    {
                        extraByte ^= 1;
                    }
                }

                int extraCount = extraByte;
                if (output.Length > maxDecompressedSize - extraCount)
                {
                    throw new InvalidDataException("Decompressed data exceeds the maximum allowed size.");
                }

                for (int k = 0; k < extraCount; k++)
                {
                    output.WriteByte(ch);
                    crc = Bzip2Crc32.Update(crc, ch);
                }

                prevByte = -1;
                runLen = 0;
            }
        }

        return Bzip2Crc32.Finalize(crc);
    }

    private ref struct BitReader
    {
        private readonly ReadOnlySpan<byte> data;
        private int byteOffset;
        private ulong buffer;
        private int bitCount;

        internal BitReader(ReadOnlySpan<byte> data, int startOffset)
        {
            this.data = data;
            byteOffset = startOffset;
            buffer = 0;
            bitCount = 0;
        }

        internal uint ReadBit() => ReadBits(1);

        internal uint ReadUInt32()
        {
            uint hi = ReadBits(16);
            uint lo = ReadBits(16);
            return (hi << 16) | lo;
        }

        internal ulong ReadMagic48()
        {
            ulong hi = ReadBits(24);
            ulong lo = ReadBits(24);
            return (hi << 24) | lo;
        }

        internal uint ReadBits(int count)
        {
            while (bitCount < count)
            {
                if (byteOffset >= data.Length)
                {
                    throw new InvalidDataException("Unexpected end of BZip2 stream.");
                }

                buffer = (buffer << 8) | data[byteOffset++];
                bitCount += 8;
            }

            bitCount -= count;
            return (uint)((buffer >> bitCount) & ((1UL << count) - 1UL));
        }
    }
}
