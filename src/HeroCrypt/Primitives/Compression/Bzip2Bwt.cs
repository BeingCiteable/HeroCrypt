using System.Buffers;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// Worst-case O(n log n) cyclic Burrows-Wheeler Transform using prefix doubling and counting sort.
/// </summary>
internal static class Bzip2Bwt
{
    /// <summary>
    /// Computes the Burrows-Wheeler Transform of <paramref name="block"/> into <paramref name="lastColumn"/>
    /// and returns the 0-based primary index (<c>origPtr</c>) of the original rotation.
    /// </summary>
    internal static int Forward(ReadOnlySpan<byte> block, Span<byte> lastColumn)
    {
        int n = block.Length;
        if (n <= 1)
        {
            if (n == 1)
            {
                lastColumn[0] = block[0];
            }

            return 0;
        }

        int[] sa = ArrayPool<int>.Shared.Rent(n);
        int[] pn = ArrayPool<int>.Shared.Rent(n);
        int[] rank = ArrayPool<int>.Shared.Rent(n);
        int[] newRank = ArrayPool<int>.Shared.Rent(n);
        int[] cnt = ArrayPool<int>.Shared.Rent(Math.Max(256, n));

        try
        {
            // Step 0: 1-byte counting sort
            Array.Clear(cnt, 0, 256);
            for (int i = 0; i < n; i++)
            {
                cnt[block[i]]++;
            }

            for (int i = 1; i < 256; i++)
            {
                cnt[i] += cnt[i - 1];
            }

            for (int i = n - 1; i >= 0; i--)
            {
                sa[--cnt[block[i]]] = i;
            }

            rank[sa[0]] = 0;
            int classes = 1;
            for (int i = 1; i < n; i++)
            {
                if (block[sa[i]] != block[sa[i - 1]])
                {
                    classes++;
                }

                rank[sa[i]] = classes - 1;
            }

            // Prefix doubling: sort cyclic rotations by lengths 2, 4, 8, ...
            for (int h = 1; h < n && classes < n; h <<= 1)
            {
                for (int i = 0; i < n; i++)
                {
                    int p = sa[i] - h;
                    if (p < 0)
                    {
                        p += n;
                    }

                    pn[i] = p;
                }

                Array.Clear(cnt, 0, classes);
                for (int i = 0; i < n; i++)
                {
                    cnt[rank[pn[i]]]++;
                }

                for (int i = 1; i < classes; i++)
                {
                    cnt[i] += cnt[i - 1];
                }

                for (int i = n - 1; i >= 0; i--)
                {
                    int p = pn[i];
                    sa[--cnt[rank[p]]] = p;
                }

                newRank[sa[0]] = 0;
                int nextClasses = 1;
                for (int i = 1; i < n; i++)
                {
                    int cur = sa[i];
                    int prev = sa[i - 1];
                    int cur2 = cur + h;
                    if (cur2 >= n)
                    {
                        cur2 -= n;
                    }

                    int prev2 = prev + h;
                    if (prev2 >= n)
                    {
                        prev2 -= n;
                    }

                    if (rank[cur] != rank[prev] || rank[cur2] != rank[prev2])
                    {
                        nextClasses++;
                    }

                    newRank[cur] = nextClasses - 1;
                }

                (rank, newRank) = (newRank, rank);
                classes = nextClasses;
            }

            int origPtr = 0;
            for (int i = 0; i < n; i++)
            {
                int pos = sa[i];
                if (pos == 0)
                {
                    origPtr = i;
                    lastColumn[i] = block[n - 1];
                }
                else
                {
                    lastColumn[i] = block[pos - 1];
                }
            }

            return origPtr;
        }
        finally
        {
            ArrayPool<int>.Shared.Return(sa);
            ArrayPool<int>.Shared.Return(pn);
            ArrayPool<int>.Shared.Return(rank);
            ArrayPool<int>.Shared.Return(newRank);
            ArrayPool<int>.Shared.Return(cnt);
        }
    }
}
