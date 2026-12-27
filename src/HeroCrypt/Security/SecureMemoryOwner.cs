using System.Buffers;

namespace HeroCrypt.Security;

/// <summary>
/// Pooled <see cref="IMemoryOwner{T}"/> backed by <see cref="ArrayPool{T}.Shared"/> that exposes
/// an exact-length <see cref="Memory{T}"/> slice and cryptographically clears the entire rented
/// array before returning it to the pool on disposal.
/// </summary>
/// <remarks>
/// <para>
/// Unlike stack-only spans, <see cref="SecureMemoryOwner"/> can safely cross <see langword="async"/>/<see langword="await"/>
/// boundaries while avoiding steady-state large-buffer heap allocations.
/// </para>
/// <para>
/// For synchronous call paths needing runtime-sized buffers larger than a safe <c>stackalloc</c> threshold
/// with strictly zero heap allocations (0 B/op after pool warm-up), use <see cref="SecureSpanScope"/>
/// via <see cref="SecureMemoryOperations.RentSpan(int)"/>.
/// </para>
/// </remarks>
public sealed class SecureMemoryOwner : IMemoryOwner<byte>
{
    private byte[]? rentedBuffer;
    private readonly int length;

    /// <summary>
    /// Initializes a new <see cref="SecureMemoryOwner"/> renting a buffer of at least <paramref name="length"/> bytes.
    /// </summary>
    /// <param name="length">The requested logical buffer length in bytes.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="length"/> is negative.</exception>
    public SecureMemoryOwner(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Length must be non-negative.");
        }

        this.length = length;
        if (length == 0)
        {
            rentedBuffer = [];
        }
        else
        {
            var buffer = ArrayPool<byte>.Shared.Rent(length);
            buffer.AsSpan(0, length).Clear();
            rentedBuffer = buffer;
        }
    }

    /// <summary>
    /// Gets the exact-length <see cref="Memory{T}"/> slice backed by the pooled buffer.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this owner has already been disposed.</exception>
    public Memory<byte> Memory
    {
        get
        {
            var buffer = Volatile.Read(ref rentedBuffer);
            if (buffer is null)
            {
                ThrowDisposed();
            }

            return buffer!.AsMemory(0, length);
        }
    }

    /// <summary>
    /// Gets the exact-length <see cref="Span{T}"/> slice backed by the pooled buffer.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this owner has already been disposed.</exception>
    public Span<byte> Span
    {
        get
        {
            var buffer = Volatile.Read(ref rentedBuffer);
            if (buffer is null)
            {
                ThrowDisposed();
            }

            return buffer!.AsSpan(0, length);
        }
    }

    /// <summary>
    /// Gets the requested logical length of this rented buffer in bytes.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this owner has already been disposed.</exception>
    public int Length
    {
        get
        {
            if (Volatile.Read(ref rentedBuffer) is null)
            {
                ThrowDisposed();
            }

            return length;
        }
    }

    /// <summary>
    /// Securely clears the entire rented array and returns it to <see cref="ArrayPool{T}.Shared"/>.
    /// This method is thread-safe and idempotent.
    /// </summary>
    public void Dispose()
    {
        var buffer = Interlocked.Exchange(ref rentedBuffer, null);
        if (buffer is not null && buffer.Length > 0)
        {
            SecureMemoryOperations.SecureClear(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void ThrowDisposed()
    {
#if !NETSTANDARD
        ObjectDisposedException.ThrowIf(true, this);
#else
        throw new ObjectDisposedException(nameof(SecureMemoryOwner));
#endif
    }
}

/// <summary>
/// Stack-only disposable scope that rents a byte buffer from <see cref="ArrayPool{T}.Shared"/>,
/// exposes an exact-length <see cref="Span{T}"/>, and securely clears the entire rented array
/// before returning it to the pool on disposal.
/// </summary>
/// <remarks>
/// Because this type is a <see langword="ref struct"/>, renting, using, wiping, and returning
/// a buffer incurs strictly zero heap allocations (0 B/op) after pool warm-up.
/// </remarks>
public ref struct SecureSpanScope
{
    private byte[]? rentedBuffer;
    private readonly int length;

    /// <summary>
    /// Initializes a new <see cref="SecureSpanScope"/> renting a buffer of at least <paramref name="length"/> bytes.
    /// </summary>
    /// <param name="length">The requested logical buffer length in bytes.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="length"/> is negative.</exception>
    public SecureSpanScope(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Length must be non-negative.");
        }

        this.length = length;
        if (length == 0)
        {
            rentedBuffer = [];
        }
        else
        {
            var buffer = ArrayPool<byte>.Shared.Rent(length);
            buffer.AsSpan(0, length).Clear();
            rentedBuffer = buffer;
        }
    }

    /// <summary>
    /// Gets the exact-length <see cref="Span{T}"/> slice backed by the pooled buffer.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this scope has already been disposed.</exception>
    public readonly Span<byte> Span
    {
        get
        {
            if (rentedBuffer is null)
            {
                throw new ObjectDisposedException(nameof(SecureSpanScope));
            }

            return rentedBuffer.AsSpan(0, length);
        }
    }

    /// <summary>
    /// Gets the requested logical length of this rented buffer in bytes.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this scope has already been disposed.</exception>
    public readonly int Length
    {
        get
        {
            if (rentedBuffer is null)
            {
                throw new ObjectDisposedException(nameof(SecureSpanScope));
            }

            return length;
        }
    }

    /// <summary>
    /// Securely clears the entire rented array and returns it to <see cref="ArrayPool{T}.Shared"/>.
    /// Safe to call multiple times.
    /// </summary>
    public void Dispose()
    {
        var buffer = rentedBuffer;
        if (buffer is null)
        {
            return;
        }

        rentedBuffer = null;
        if (buffer.Length > 0)
        {
            SecureMemoryOperations.SecureClear(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
