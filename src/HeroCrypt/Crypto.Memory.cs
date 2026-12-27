using System.Buffers;
using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Rents a pooled buffer wrapped in an <see cref="IMemoryOwner{T}"/> that exposes an exact slice of
    /// <paramref name="length"/> bytes and securely clears the entire rented array on disposal.
    /// </summary>
    /// <param name="length">The requested logical buffer length in bytes.</param>
    /// <returns>An <see cref="IMemoryOwner{T}"/> managing the rented buffer.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="length"/> is negative.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static IMemoryOwner<byte> RentMemory(int length)
        => SecureMemoryOperations.Rent(length);

    /// <summary>
    /// Rents a pooled buffer wrapped in a stack-only <see cref="SecureSpanScope"/> with zero heap allocations
    /// after pool warm-up, securely clearing the entire rented array on disposal.
    /// </summary>
    /// <param name="length">The requested logical buffer length in bytes.</param>
    /// <returns>A <see cref="SecureSpanScope"/> managing the rented buffer.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="length"/> is negative.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SecureSpanScope RentSpan(int length)
        => SecureMemoryOperations.RentSpan(length);

    /// <summary>
    /// Securely clears a span of sensitive bytes in memory.
    /// </summary>
    /// <param name="sensitiveData">The sensitive byte span to clear.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void ClearMemory(Span<byte> sensitiveData)
        => SecureMemoryOperations.SecureClear(sensitiveData);

    /// <summary>
    /// Securely clears a byte array of sensitive data in memory.
    /// </summary>
    /// <param name="sensitiveData">The sensitive byte array to clear.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void ClearMemory(byte[] sensitiveData)
        => SecureMemoryOperations.SecureClear(sensitiveData);

    /// <summary>
    /// Compares two byte spans in constant time to prevent timing side-channel attacks.
    /// </summary>
    /// <param name="a">The first byte span to compare.</param>
    /// <param name="b">The second byte span to compare.</param>
    /// <returns><see langword="true"/> if both spans have the same length and identical contents; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        => SecureMemoryOperations.ConstantTimeEquals(a, b);

    /// <summary>
    /// Fills a span with cryptographically strong random bytes.
    /// Zero-allocation on .NET Standard 2.1 and .NET 8+.
    /// </summary>
    /// <param name="buffer">The span to fill with random bytes.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void FillRandom(Span<byte> buffer)
        => SecureRandomNumberGenerator.Fill(buffer);

    /// <summary>
    /// Allocates and returns a byte array filled with cryptographically strong random bytes.
    /// </summary>
    /// <param name="length">The number of random bytes to generate (must be non-negative).</param>
    /// <returns>A newly allocated byte array filled with random bytes, or an empty array when <paramref name="length"/> is 0.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="length"/> is negative.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] RandomBytes(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Length must be non-negative.");
        }

        if (length == 0)
        {
            return [];
        }

        var buffer = new byte[length];
        SecureRandomNumberGenerator.Fill(buffer);
        return buffer;
    }
}
