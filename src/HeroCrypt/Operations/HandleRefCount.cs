using System.Runtime.CompilerServices;

namespace HeroCrypt.Operations;

/// <summary>
/// Lock-free, zero-allocation reference counter that coordinates concurrent handle operations
/// with idempotent, deferred disposal.
/// </summary>
internal struct HandleRefCount
{
    private const int DisposedFlag = unchecked((int)0x80000000);
    private const int CountMask = 0x7FFFFFFF;

    private int state;

    private HandleRefCount(int initialState)
    {
        state = initialState;
    }

    /// <summary>
    /// Creates a new reference counter initialized with an owner reference count of <c>1</c>.
    /// </summary>
    /// <returns>An initialized <see cref="HandleRefCount"/> value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HandleRefCount Create() => new(1);

    /// <summary>
    /// Gets a value indicating whether disposal has been requested.
    /// </summary>
    public bool IsDisposed
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => (Volatile.Read(ref state) & DisposedFlag) != 0;
    }

    /// <summary>
    /// Attempts to increment the active reference count while the handle has not been disposed.
    /// </summary>
    /// <returns>
    /// <see langword="true"/> if a reference was acquired and the caller must pair this call with
    /// <see cref="Release"/>; <see langword="false"/> if disposal has already been requested.
    /// </returns>
    /// <exception cref="OverflowException">Thrown if the active reference count would exceed <see cref="int.MaxValue"/>.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryAddRef()
    {
        var current = Volatile.Read(ref state);
        while (true)
        {
            if ((current & DisposedFlag) != 0)
            {
                return false;
            }

            if ((current & CountMask) == CountMask)
            {
                throw new OverflowException("Handle reference count exceeded maximum concurrent operations.");
            }

            var prior = Interlocked.CompareExchange(ref state, current + 1, current);
            if (prior == current)
            {
                return true;
            }

            current = prior;
        }
    }

    /// <summary>
    /// Releases a reference previously acquired via <see cref="TryAddRef"/>.
    /// </summary>
    /// <returns>
    /// <see langword="true"/> if disposal was requested and this release dropped the final reference,
    /// indicating the caller must release underlying resources; otherwise <see langword="false"/>.
    /// </returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Release()
    {
        var after = Interlocked.Decrement(ref state);
        return (after & CountMask) == 0;
    }

    /// <summary>
    /// Marks the handle as disposed and releases the owner's initial reference. Idempotent across concurrent callers.
    /// </summary>
    /// <returns>
    /// <see langword="true"/> if this call transitioned the handle to disposed and no active references remain,
    /// indicating the caller must release underlying resources immediately; otherwise <see langword="false"/>.
    /// </returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool RequestDispose()
    {
        var current = Volatile.Read(ref state);
        while (true)
        {
            if ((current & DisposedFlag) != 0)
            {
                return false;
            }

            var next = (current - 1) | DisposedFlag;
            var prior = Interlocked.CompareExchange(ref state, next, current);
            if (prior == current)
            {
                return (next & CountMask) == 0;
            }

            current = prior;
        }
    }
}
