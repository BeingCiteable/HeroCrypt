using System.Buffers;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// Pure-managed BZip2 encoder producing standard <c>BZh[1-9]</c> streams.
/// </summary>
internal static class Bzip2Encoder
{
    private const int GroupSize = 50;
    private const int MaxGroups = 6;
    private const int MaxAlphaSize = 258;
    private const int MaxEncoderCodeLength = 17;
    private const int RefinementIterations = 4;
    private const int RunA = 0;
    private const int RunB = 1;
    private const ulong BlockMagic = 0x314159265359UL;
    private const ulong EndOfStreamMagic = 0x177245385090UL;

    internal static byte[] Encode(ReadOnlySpan<byte> data, int blockSize100k)
    {
        int maxBlockSize = blockSize100k * 100_000;
        int allowableBlockSize = maxBlockSize - 20;

        using var output = new MemoryStream(Math.Max(64, data.Length / 2));
        var writer = new BitWriter(output);

        // Stream header: "BZh" + ('1'..'9')
        writer.WriteByte((byte)'B');
        writer.WriteByte((byte)'Z');
        writer.WriteByte((byte)'h');
        writer.WriteByte((byte)('0' + blockSize100k));

        uint combinedCrc = 0;

        if (!data.IsEmpty)
        {
            byte[] block = ArrayPool<byte>.Shared.Rent(maxBlockSize);
            try
            {
                int blockLen = 0;
                uint blockCrc = Bzip2Crc32.InitialValue;
                int runByte = -1;
                int runLen = 0;

                for (int i = 0; i < data.Length; i++)
                {
                    byte b = data[i];
                    if (b == runByte && runLen < 255)
                    {
                        runLen++;
                        blockCrc = Bzip2Crc32.Update(blockCrc, b);
                    }
                    else
                    {
                        if (runLen > 0)
                        {
                            FlushRun(block, ref blockLen, (byte)runByte, runLen);
                            if (blockLen > allowableBlockSize)
                            {
                                uint finalizedBlockCrc = Bzip2Crc32.Finalize(blockCrc);
                                WriteBlock(ref writer, block.AsSpan(0, blockLen), finalizedBlockCrc);
                                combinedCrc = Bzip2Crc32.Combine(combinedCrc, finalizedBlockCrc);
                                blockLen = 0;
                                blockCrc = Bzip2Crc32.InitialValue;
                            }
                        }

                        runByte = b;
                        runLen = 1;
                        blockCrc = Bzip2Crc32.Update(blockCrc, b);
                    }
                }

                if (runLen > 0)
                {
                    FlushRun(block, ref blockLen, (byte)runByte, runLen);
                }

                if (blockLen > 0)
                {
                    uint finalizedBlockCrc = Bzip2Crc32.Finalize(blockCrc);
                    WriteBlock(ref writer, block.AsSpan(0, blockLen), finalizedBlockCrc);
                    combinedCrc = Bzip2Crc32.Combine(combinedCrc, finalizedBlockCrc);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(block);
            }
        }

        // End-of-stream magic + combined CRC-32
        writer.WriteMagic48(EndOfStreamMagic);
        writer.WriteUInt32(combinedCrc);
        writer.Flush();

        return output.ToArray();
    }

    private static void FlushRun(byte[] block, ref int blockLen, byte value, int runLen)
    {
        if (runLen == 1)
        {
            block[blockLen++] = value;
        }
        else if (runLen == 2)
        {
            block[blockLen++] = value;
            block[blockLen++] = value;
        }
        else if (runLen == 3)
        {
            block[blockLen++] = value;
            block[blockLen++] = value;
            block[blockLen++] = value;
        }
        else
        {
            block[blockLen++] = value;
            block[blockLen++] = value;
            block[blockLen++] = value;
            block[blockLen++] = value;
            block[blockLen++] = (byte)(runLen - 4);
        }
    }

    private static void WriteBlock(ref BitWriter writer, ReadOnlySpan<byte> block, uint blockCrc)
    {
        int n = block.Length;

        // 1. Block header
        writer.WriteMagic48(BlockMagic);
        writer.WriteUInt32(blockCrc);
        writer.WriteBits(1, 0); // blockRandomized = 0

        // 2. Burrows-Wheeler Transform
        byte[] lastColumn = ArrayPool<byte>.Shared.Rent(n);
        ushort[] mtfv = ArrayPool<ushort>.Shared.Rent(n + 2);
        try
        {
            int origPtr = Bzip2Bwt.Forward(block, lastColumn.AsSpan(0, n));
            writer.WriteBits(24, (uint)origPtr);

            // 3. Symbol map (inUse bitmap)
            Span<bool> inUse = stackalloc bool[256];
            for (int i = 0; i < n; i++)
            {
                inUse[block[i]] = true;
            }

            Span<byte> unseqToSeq = stackalloc byte[256];
            int nInUse = 0;
            for (int i = 0; i < 256; i++)
            {
                if (inUse[i])
                {
                    unseqToSeq[i] = (byte)nInUse++;
                }
            }

            WriteInUseBitmap(ref writer, inUse);

            // 4. Move-To-Front + bijective base-2 zero-run RLE2
            int alphaSize = nInUse + 2;
            int eob = nInUse + 1;
            Span<int> mtfFreq = stackalloc int[MaxAlphaSize];
            mtfFreq.Clear();

            int nMtf = EncodeMtfAndRle2(
                lastColumn.AsSpan(0, n),
                unseqToSeq,
                nInUse,
                eob,
                mtfv,
                mtfFreq);

            // 5. Canonical Huffman tables + symbol emission
            WriteHuffmanCodedData(ref writer, mtfv.AsSpan(0, nMtf), mtfFreq.Slice(0, alphaSize), alphaSize);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(lastColumn);
            ArrayPool<ushort>.Shared.Return(mtfv);
        }
    }

    private static void WriteInUseBitmap(ref BitWriter writer, ReadOnlySpan<bool> inUse)
    {
        uint inUse16Mask = 0;
        for (int group = 0; group < 16; group++)
        {
            bool any = false;
            int baseIdx = group * 16;
            for (int j = 0; j < 16; j++)
            {
                if (inUse[baseIdx + j])
                {
                    any = true;
                    break;
                }
            }

            inUse16Mask = (inUse16Mask << 1) | (any ? 1u : 0u);
        }

        writer.WriteBits(16, inUse16Mask);

        for (int group = 0; group < 16; group++)
        {
            if (((inUse16Mask >> (15 - group)) & 1u) != 0)
            {
                uint groupMask = 0;
                int baseIdx = group * 16;
                for (int j = 0; j < 16; j++)
                {
                    groupMask = (groupMask << 1) | (inUse[baseIdx + j] ? 1u : 0u);
                }

                writer.WriteBits(16, groupMask);
            }
        }
    }

    private static int EncodeMtfAndRle2(
        ReadOnlySpan<byte> lastColumn,
        ReadOnlySpan<byte> unseqToSeq,
        int nInUse,
        int eob,
        ushort[] mtfv,
        Span<int> mtfFreq)
    {
        Span<byte> yy = stackalloc byte[256];
        for (int i = 0; i < nInUse; i++)
        {
            yy[i] = (byte)i;
        }

        int wr = 0;
        int zPend = 0;

        for (int i = 0; i < lastColumn.Length; i++)
        {
            byte ll = unseqToSeq[lastColumn[i]];
            if (yy[0] == ll)
            {
                zPend++;
            }
            else
            {
                if (zPend > 0)
                {
                    EmitZeroRun(mtfv, ref wr, mtfFreq, zPend);
                    zPend = 0;
                }

                byte tmp = yy[0];
                int j = 1;
                while (yy[j] != ll)
                {
                    (yy[j], tmp) = (tmp, yy[j]);
                    j++;
                }

                yy[j] = tmp;
                yy[0] = ll;

                ushort sym = (ushort)(j + 1);
                mtfv[wr++] = sym;
                mtfFreq[sym]++;
            }
        }

        if (zPend > 0)
        {
            EmitZeroRun(mtfv, ref wr, mtfFreq, zPend);
        }

        mtfv[wr++] = (ushort)eob;
        mtfFreq[eob]++;
        return wr;
    }

    private static void EmitZeroRun(ushort[] mtfv, ref int wr, Span<int> mtfFreq, int zPend)
    {
        while (zPend > 0)
        {
            zPend--;
            if ((zPend & 1) == 0)
            {
                mtfv[wr++] = RunA;
                mtfFreq[RunA]++;
            }
            else
            {
                mtfv[wr++] = RunB;
                mtfFreq[RunB]++;
            }

            zPend >>= 1;
        }
    }

    private static void WriteHuffmanCodedData(
        ref BitWriter writer,
        ReadOnlySpan<ushort> mtfv,
        ReadOnlySpan<int> mtfFreq,
        int alphaSize)
    {
        int nMtf = mtfv.Length;
        int nGroups = nMtf switch
        {
            < 200 => 2,
            < 600 => 3,
            < 1200 => 4,
            < 2400 => 5,
            _ => 6,
        };

        int nSelectors = (nMtf + GroupSize - 1) / GroupSize;
        byte[][] len = new byte[nGroups][];
        int[][] rfreq = new int[nGroups][];
        for (int t = 0; t < nGroups; t++)
        {
            len[t] = new byte[alphaSize];
            rfreq[t] = new int[alphaSize];
        }

        // Initial partition of symbol frequency mass across the nGroups tables
        int nPart = nGroups;
        int remF = nMtf;
        int gs = 0;
        while (nPart > 0)
        {
            int tFreq = remF / nPart;
            int ge = gs - 1;
            int aFreq = 0;
            while (aFreq < tFreq && ge < alphaSize - 1)
            {
                ge++;
                aFreq += mtfFreq[ge];
            }

            if (ge > gs && nPart != nGroups && nPart != 1 && ((nGroups - nPart) % 2 == 1))
            {
                aFreq -= mtfFreq[ge];
                ge--;
            }

            byte[] targetLen = len[nPart - 1];
            for (int v = 0; v < alphaSize; v++)
            {
                targetLen[v] = (v >= gs && v <= ge) ? (byte)0 : (byte)15;
            }

            nPart--;
            gs = ge + 1;
            remF -= aFreq;
        }

        byte[] selectors = ArrayPool<byte>.Shared.Rent(nSelectors);
        byte[] selectorMtf = ArrayPool<byte>.Shared.Rent(nSelectors);
        try
        {
            Span<int> cost = stackalloc int[MaxGroups];

            // Iterative refinement of table selection & code lengths
            for (int iter = 0; iter < RefinementIterations; iter++)
            {
                for (int t = 0; t < nGroups; t++)
                {
                    Array.Clear(rfreq[t], 0, alphaSize);
                }

                int gStart = 0;
                int selIdx = 0;
                while (gStart < nMtf)
                {
                    int gEnd = Math.Min(gStart + GroupSize - 1, nMtf - 1);

                    for (int t = 0; t < nGroups; t++)
                    {
                        int c = 0;
                        byte[] tableLen = len[t];
                        for (int i = gStart; i <= gEnd; i++)
                        {
                            c += tableLen[mtfv[i]];
                        }

                        cost[t] = c;
                    }

                    int bestTable = 0;
                    int bestCost = cost[0];
                    for (int t = 1; t < nGroups; t++)
                    {
                        if (cost[t] < bestCost)
                        {
                            bestCost = cost[t];
                            bestTable = t;
                        }
                    }

                    selectors[selIdx++] = (byte)bestTable;
                    int[] bestFreq = rfreq[bestTable];
                    for (int i = gStart; i <= gEnd; i++)
                    {
                        bestFreq[mtfv[i]]++;
                    }

                    gStart = gEnd + 1;
                }

                for (int t = 0; t < nGroups; t++)
                {
                    MakeCodeLengths(len[t], rfreq[t], alphaSize, MaxEncoderCodeLength);
                }
            }

            // MTF-encode selectors
            Span<byte> pos = stackalloc byte[MaxGroups];
            for (int t = 0; t < nGroups; t++)
            {
                pos[t] = (byte)t;
            }

            for (int i = 0; i < nSelectors; i++)
            {
                byte ll = selectors[i];
                int j = 0;
                byte tmp = pos[0];
                while (ll != tmp)
                {
                    j++;
                    (tmp, pos[j]) = (pos[j], tmp);
                }

                pos[0] = tmp;
                selectorMtf[i] = (byte)j;
            }

            // Emit nGroups (3 bits) and nSelectors (15 bits)
            writer.WriteBits(3, (uint)nGroups);
            writer.WriteBits(15, (uint)nSelectors);

            // Emit unary-encoded selector MTF values
            for (int i = 0; i < nSelectors; i++)
            {
                int count = selectorMtf[i];
                for (int j = 0; j < count; j++)
                {
                    writer.WriteBits(1, 1);
                }

                writer.WriteBits(1, 0);
            }

            // Emit delta-encoded code lengths for each table
            for (int t = 0; t < nGroups; t++)
            {
                byte[] tableLen = len[t];
                int curr = tableLen[0];
                writer.WriteBits(5, (uint)curr);
                for (int v = 0; v < alphaSize; v++)
                {
                    int target = tableLen[v];
                    while (curr < target)
                    {
                        writer.WriteBits(2, 2); // 10 -> increment
                        curr++;
                    }

                    while (curr > target)
                    {
                        writer.WriteBits(2, 3); // 11 -> decrement
                        curr--;
                    }

                    writer.WriteBits(1, 0); // 0 -> done with symbol
                }
            }

            // Assign canonical Huffman codes for each table
            int[][] codes = new int[nGroups][];
            for (int t = 0; t < nGroups; t++)
            {
                codes[t] = new int[alphaSize];
                AssignCanonicalCodes(codes[t], len[t], alphaSize);
            }

            // Emit Huffman-coded MTF symbols in 50-symbol groups
            int posIdx = 0;
            int groupIdx = 0;
            while (posIdx < nMtf)
            {
                int gEnd = Math.Min(posIdx + GroupSize - 1, nMtf - 1);
                int table = selectors[groupIdx++];
                byte[] tableLen = len[table];
                int[] tableCode = codes[table];
                for (int i = posIdx; i <= gEnd; i++)
                {
                    int sym = mtfv[i];
                    writer.WriteBits(tableLen[sym], (uint)tableCode[sym]);
                }

                posIdx = gEnd + 1;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(selectors);
            ArrayPool<byte>.Shared.Return(selectorMtf);
        }
    }

    private static void MakeCodeLengths(byte[] lengths, int[] freqs, int alphaSize, int maxLen)
    {
        const int maxNodes = MaxAlphaSize * 2 + 2;
        Span<int> heap = stackalloc int[maxNodes];
        Span<long> weight = stackalloc long[maxNodes];
        Span<int> parent = stackalloc int[maxNodes];

        for (int i = 0; i < alphaSize; i++)
        {
            long f = freqs[i] == 0 ? 1L : freqs[i];
            weight[i + 1] = f << 16;
        }

        while (true)
        {
            int nNodes = alphaSize;
            int nHeap = 0;
            heap[0] = 0;
            weight[0] = 0;
            parent[0] = -2;

            for (int i = 1; i <= alphaSize; i++)
            {
                parent[i] = -1;
                nHeap++;
                heap[nHeap] = i;
                UpHeap(heap, weight, nHeap);
            }

            while (nHeap > 1)
            {
                int n1 = PopMin(heap, weight, ref nHeap);
                int n2 = PopMin(heap, weight, ref nHeap);
                nNodes++;
                parent[n1] = nNodes;
                parent[n2] = nNodes;
                parent[nNodes] = -1;

                long w1 = weight[n1];
                long w2 = weight[n2];
                long d1 = w1 & 0xFFFFL;
                long d2 = w2 & 0xFFFFL;
                long depth = 1L + (d1 > d2 ? d1 : d2);
                weight[nNodes] = ((w1 & ~0xFFFFL) + (w2 & ~0xFFFFL)) | depth;

                nHeap++;
                heap[nHeap] = nNodes;
                UpHeap(heap, weight, nHeap);
            }

            bool tooLong = false;
            for (int i = 1; i <= alphaSize; i++)
            {
                int j = 0;
                int k = i;
                while (parent[k] >= 0)
                {
                    k = parent[k];
                    j++;
                }

                lengths[i - 1] = (byte)j;
                if (j > maxLen)
                {
                    tooLong = true;
                }
            }

            if (!tooLong)
            {
                break;
            }

            for (int i = 1; i <= alphaSize; i++)
            {
                long j = weight[i] >> 16;
                j = 1L + (j / 2L);
                weight[i] = j << 16;
            }
        }
    }

    private static void UpHeap(Span<int> heap, ReadOnlySpan<long> weight, int index)
    {
        int tmp = heap[index];
        while (weight[tmp] < weight[heap[index >> 1]])
        {
            heap[index] = heap[index >> 1];
            index >>= 1;
        }

        heap[index] = tmp;
    }

    private static int PopMin(Span<int> heap, ReadOnlySpan<long> weight, ref int nHeap)
    {
        int min = heap[1];
        heap[1] = heap[nHeap];
        nHeap--;

        int zz = 1;
        int tmp = heap[1];
        while (true)
        {
            int yy = zz << 1;
            if (yy > nHeap)
            {
                break;
            }

            if (yy < nHeap && weight[heap[yy + 1]] < weight[heap[yy]])
            {
                yy++;
            }

            if (weight[tmp] < weight[heap[yy]])
            {
                break;
            }

            heap[zz] = heap[yy];
            zz = yy;
        }

        heap[zz] = tmp;
        return min;
    }

    private static void AssignCanonicalCodes(int[] codes, byte[] lengths, int alphaSize)
    {
        int minLen = 32;
        int maxLen = 0;
        for (int i = 0; i < alphaSize; i++)
        {
            int l = lengths[i];
            if (l < minLen)
            {
                minLen = l;
            }

            if (l > maxLen)
            {
                maxLen = l;
            }
        }

        int vec = 0;
        for (int n = minLen; n <= maxLen; n++)
        {
            for (int i = 0; i < alphaSize; i++)
            {
                if (lengths[i] == n)
                {
                    codes[i] = vec;
                    vec++;
                }
            }

            vec <<= 1;
        }
    }

    private struct BitWriter
    {
        private readonly MemoryStream output;
        private ulong buffer;
        private int bitCount;

        internal BitWriter(MemoryStream output)
        {
            this.output = output;
            buffer = 0;
            bitCount = 0;
        }

        internal void WriteByte(byte value) => WriteBits(8, value);

        internal void WriteUInt32(uint value)
        {
            WriteBits(16, value >> 16);
            WriteBits(16, value & 0xFFFFu);
        }

        internal void WriteMagic48(ulong magic)
        {
            WriteBits(24, (uint)(magic >> 24));
            WriteBits(24, (uint)(magic & 0xFFFFFFUL));
        }

        internal void WriteBits(int count, uint value)
        {
            buffer = (buffer << count) | (value & ((1UL << count) - 1UL));
            bitCount += count;
            while (bitCount >= 8)
            {
                bitCount -= 8;
                output.WriteByte((byte)((buffer >> bitCount) & 0xFFUL));
            }
        }

        internal void Flush()
        {
            if (bitCount > 0)
            {
                output.WriteByte((byte)((buffer << (8 - bitCount)) & 0xFFUL));
                bitCount = 0;
                buffer = 0;
            }
        }
    }
}
