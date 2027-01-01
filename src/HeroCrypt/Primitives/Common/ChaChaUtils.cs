using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Shared utilities for ChaCha-based cipher implementations.
/// Contains common operations used by ChaCha20, XChaCha20, and related constructions.
/// </summary>
/// <remarks>
/// <para>
/// The ChaCha family of stream ciphers operates on a 4x4 matrix of 32-bit words (512 bits total):
/// </para>
/// <code>
/// State layout (16 x 32-bit words):
/// ┌────────┬────────┬────────┬────────┐
/// │ const0 │ const1 │ const2 │ const3 │  [0-3]   "expand 32-byte k"
/// ├────────┼────────┼────────┼────────┤
/// │ key0   │ key1   │ key2   │ key3   │  [4-7]   First 128 bits of key
/// ├────────┼────────┼────────┼────────┤
/// │ key4   │ key5   │ key6   │ key7   │  [8-11]  Second 128 bits of key
/// ├────────┼────────┼────────┼────────┤
/// │ counter│ nonce0 │ nonce1 │ nonce2 │  [12-15] Counter + 96-bit nonce
/// └────────┴────────┴────────┴────────┘
/// </code>
/// <para>
/// <b>Variants supported:</b>
/// </para>
/// <list type="bullet">
///   <item><term>ChaCha20</term><description>RFC 8439 - 96-bit nonce, 32-bit counter</description></item>
///   <item><term>XChaCha20</term><description>192-bit nonce via HChaCha20 subkey derivation</description></item>
///   <item><term>ChaCha20-Poly1305</term><description>AEAD construction (RFC 8439)</description></item>
/// </list>
/// </remarks>
internal static class ChaChaUtils
{
    /// <summary>
    /// ChaCha quarter round function.
    /// This is the core primitive shared by ChaCha20, XChaCha20, and HChaCha20.
    /// </summary>
    /// <param name="state">The cipher state</param>
    /// <param name="a">Index of first word</param>
    /// <param name="b">Index of second word</param>
    /// <param name="c">Index of third word</param>
    /// <param name="d">Index of fourth word</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void QuarterRound(Span<uint> state, int a, int b, int c, int d)
    {
        state[a] += state[b];
        state[d] ^= state[a];
        state[d] = BitOperations.RotateLeft(state[d], 16);

        state[c] += state[d];
        state[b] ^= state[c];
        state[b] = BitOperations.RotateLeft(state[b], 12);

        state[a] += state[b];
        state[d] ^= state[a];
        state[d] = BitOperations.RotateLeft(state[d], 8);

        state[c] += state[d];
        state[b] ^= state[c];
        state[b] = BitOperations.RotateLeft(state[b], 7);
    }

    /// <summary>
    /// Performs the full ChaCha double round (column rounds followed by diagonal rounds).
    /// Executes 10 iterations for a total of 20 rounds as per the ChaCha20 specification.
    /// </summary>
    /// <param name="state">The cipher state</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DoubleRound(Span<uint> state)
    {
        uint x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3];
        uint x4 = state[4], x5 = state[5], x6 = state[6], x7 = state[7];
        uint x8 = state[8], x9 = state[9], x10 = state[10], x11 = state[11];
        uint x12 = state[12], x13 = state[13], x14 = state[14], x15 = state[15];

        for (int i = 0; i < 10; i++)
        {
            // Odd round - column rounds
            QuarterRound(ref x0, ref x4, ref x8, ref x12);
            QuarterRound(ref x1, ref x5, ref x9, ref x13);
            QuarterRound(ref x2, ref x6, ref x10, ref x14);
            QuarterRound(ref x3, ref x7, ref x11, ref x15);

            // Even round - diagonal rounds
            QuarterRound(ref x0, ref x5, ref x10, ref x15);
            QuarterRound(ref x1, ref x6, ref x11, ref x12);
            QuarterRound(ref x2, ref x7, ref x8, ref x13);
            QuarterRound(ref x3, ref x4, ref x9, ref x14);
        }

        state[0] = x0; state[1] = x1; state[2] = x2; state[3] = x3;
        state[4] = x4; state[5] = x5; state[6] = x6; state[7] = x7;
        state[8] = x8; state[9] = x9; state[10] = x10; state[11] = x11;
        state[12] = x12; state[13] = x13; state[14] = x14; state[15] = x15;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a += b; d = BitOperations.RotateLeft(d ^ a, 16);
        c += d; b = BitOperations.RotateLeft(b ^ c, 12);
        a += b; d = BitOperations.RotateLeft(d ^ a, 8);
        c += d; b = BitOperations.RotateLeft(b ^ c, 7);
    }
}
