namespace HeroCrypt.Operations.Internal;

/// <summary>
/// Zero-wrapper thread synchronization lock value type that uses <c>System.Threading.Lock</c> on .NET 10+
/// and falls back to object-based <see cref="Monitor"/> locking on .NET 9 and earlier frameworks.
/// </summary>
/// <remarks>
/// <para>
/// Implemented as a <see langword="readonly struct"/> to avoid allocating an extra wrapper object
/// around the underlying synchronization primitive on every builder or session instance.
/// </para>
/// <list type="bullet">
///   <item>
///     <term>.NET 10+</term>
///     <description>Uses the <c>System.Threading.Lock</c> type for improved performance</description>
///   </item>
///   <item>
///     <term>.NET 9 and earlier</term>
///     <description>Uses traditional <c>Monitor.Enter/Exit</c> with object-based locking (avoids .NET 9.0.8 <c>Lock.Exit</c> <c>SynchronizationLockException</c>)</description>
///   </item>
/// </list>
/// <para>
/// <b>Usage pattern:</b>
/// </para>
/// <code>
/// private readonly SyncLock syncLock = SyncLock.Create();
///
/// public void ThreadSafeMethod()
/// {
///     using var scope = syncLock.EnterScope();
///     // Protected code here
/// }
/// </code>
/// <para>
/// Always initialize via <see cref="Create"/> (or <c>new SyncLock()</c>); a <c>default(SyncLock)</c>
/// value does not own an underlying synchronization object.
/// </para>
/// </remarks>
internal readonly struct SyncLock
{
#if NET10_0_OR_GREATER
    private readonly Lock @lock;

    /// <summary>
    /// Initializes a new <see cref="SyncLock"/> wrapping a new <see cref="Lock"/>.
    /// </summary>
    public SyncLock()
    {
        @lock = new Lock();
    }

    private SyncLock(Lock lockObj)
    {
        @lock = lockObj;
    }

    /// <summary>
    /// Creates a new initialized <see cref="SyncLock"/>.
    /// </summary>
    /// <returns>A new <see cref="SyncLock"/> instance.</returns>
    public static SyncLock Create() => new(new Lock());

    /// <summary>
    /// Enters the lock and returns a scope that releases the lock when disposed.
    /// </summary>
    /// <returns>A disposable scope that exits the lock upon disposal.</returns>
    public Lock.Scope EnterScope() => @lock.EnterScope();
#else
    private readonly object @lock;

    /// <summary>
    /// Initializes a new <see cref="SyncLock"/> wrapping a new monitor object.
    /// </summary>
    public SyncLock()
    {
        @lock = new object();
    }

    private SyncLock(object lockObj)
    {
        @lock = lockObj;
    }

    /// <summary>
    /// Creates a new initialized <see cref="SyncLock"/>.
    /// </summary>
    /// <returns>A new <see cref="SyncLock"/> instance.</returns>
    public static SyncLock Create() => new(new object());

    /// <summary>
    /// Enters the lock and returns a scope that releases the lock when disposed.
    /// </summary>
    /// <returns>A disposable scope that exits the lock upon disposal.</returns>
    public LockScope EnterScope()
    {
        Monitor.Enter(@lock);
        return new LockScope(@lock);
    }

    /// <summary>
    /// Disposable scope that releases the lock when disposed.
    /// </summary>
    public readonly struct LockScope(object lockObj) : IDisposable
    {
        /// <summary>
        /// Releases the lock.
        /// </summary>
        public void Dispose() => Monitor.Exit(lockObj);
    }
#endif
}
