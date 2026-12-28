using System.Runtime.CompilerServices;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// BZip2 big-endian (MSB-first) CRC-32 using polynomial 0x04C11DB7.
/// </summary>
internal static class Bzip2Crc32
{
    internal const uint InitialValue = 0xFFFFFFFFu;
    private const uint Polynomial = 0x04C11DB7u;
    private static readonly uint[] Table = BuildTable();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint Update(uint crc, byte value)
    {
        return (crc << 8) ^ Table[((crc >> 24) ^ value) & 0xFFu];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint Finalize(uint crc) => ~crc;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint Combine(uint combinedCrc, uint blockCrc)
    {
        return ((combinedCrc << 1) | (combinedCrc >> 31)) ^ blockCrc;
    }

    private static uint[] BuildTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i << 24;
            for (int bit = 0; bit < 8; bit++)
            {
                c = (c & 0x80000000u) != 0 ? (c << 1) ^ Polynomial : c << 1;
            }

            table[i] = c;
        }

        return table;
    }
}
