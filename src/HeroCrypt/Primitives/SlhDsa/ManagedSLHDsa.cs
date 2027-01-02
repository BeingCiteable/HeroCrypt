using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using ArmSha256 = System.Runtime.Intrinsics.Arm.Sha256;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.SlhDsa;

/// <summary>
/// Pure-managed NIST FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) implementation
/// covering all 12 official parameter sets (SHA2 and SHAKE families, 128/192/256, small and fast variants).
/// Provides portable post-quantum digital signatures across all target frameworks and operating systems.
/// </summary>
internal static class ManagedSLHDsa
{
    internal const int MaxContextSize = 255;

    private const int AdrsSize = 32;
    private const int CompressedAdrsSize = 22;
    private const int MaxN = 32;
    private const int MaxM = 49;
    private const int MaxWotsLen = 67; // 2 * 32 + 3
    private const int MaxForsK = 35;
    private const int W = 16;
    private const int LgW = 4;
    private const int WotsLen2 = 3;

    // FIPS 205 Table 1: ADRS type constants
    private const uint AdrsTypeWotsHash = 0;
    private const uint AdrsTypeWotsPk = 1;
    private const uint AdrsTypeTree = 2;
    private const uint AdrsTypeForsTree = 3;
    private const uint AdrsTypeForsRoots = 4;
    private const uint AdrsTypeWotsPrf = 5;
    private const uint AdrsTypeForsPrf = 6;

    internal readonly struct Parameters
    {
        internal readonly SlhDsaCore.SecurityLevel Level;
        internal readonly bool IsShake;
        internal readonly bool UseSha512;
        internal readonly int N;
        internal readonly int H;
        internal readonly int D;
        internal readonly int HPrime;
        internal readonly int A;
        internal readonly int K;
        internal readonly int M;
        internal readonly int WotsLen1;
        internal readonly int WotsLen;
        internal readonly int MdBytes;
        internal readonly int TreeIndexBytes;
        internal readonly int LeafIndexBytes;
        internal readonly ulong TreeIndexMask;
        internal readonly uint LeafIndexMask;
        internal readonly int ForsSignatureSize;
        internal readonly int XmssSignatureSize;
        internal readonly int PublicKeySize;
        internal readonly int PrivateKeySize;
        internal readonly int SignatureSize;
        internal readonly string Oid;

        private Parameters(
            SlhDsaCore.SecurityLevel level,
            bool isShake,
            int n,
            int h,
            int d,
            int a,
            int k,
            int m,
            string oid)
        {
            Level = level;
            IsShake = isShake;
            UseSha512 = !isShake && n > 16;
            N = n;
            H = h;
            D = d;
            HPrime = h / d;
            A = a;
            K = k;
            M = m;
            WotsLen1 = 2 * n;
            WotsLen = WotsLen1 + WotsLen2;
            MdBytes = ((k * a) + 7) / 8;
            var treeBits = h - HPrime;
            TreeIndexBytes = (treeBits + 7) / 8;
            LeafIndexBytes = (HPrime + 7) / 8;
            TreeIndexMask = treeBits == 64 ? ulong.MaxValue : ((1UL << treeBits) - 1UL);
            LeafIndexMask = (1U << HPrime) - 1U;
            ForsSignatureSize = k * (1 + a) * n;
            XmssSignatureSize = (WotsLen + HPrime) * n;
            PublicKeySize = 2 * n;
            PrivateKeySize = 4 * n;
            SignatureSize = (1 + (k * (1 + a)) + h + (d * WotsLen)) * n;
            Oid = oid;
        }

        // FIPS 205 Table 2 parameter sets
        internal static readonly Parameters Sha2_128s = new(
            SlhDsaCore.SecurityLevel.SlhDsa128s, isShake: false, n: 16, h: 63, d: 7, a: 12, k: 14, m: 30,
            PqcPemHelper.SlhDsaSha2_128sOid);

        internal static readonly Parameters Sha2_128f = new(
            SlhDsaCore.SecurityLevel.SlhDsa128f, isShake: false, n: 16, h: 66, d: 22, a: 6, k: 33, m: 34,
            PqcPemHelper.SlhDsaSha2_128fOid);

        internal static readonly Parameters Sha2_192s = new(
            SlhDsaCore.SecurityLevel.SlhDsa192s, isShake: false, n: 24, h: 63, d: 7, a: 14, k: 17, m: 39,
            PqcPemHelper.SlhDsaSha2_192sOid);

        internal static readonly Parameters Sha2_192f = new(
            SlhDsaCore.SecurityLevel.SlhDsa192f, isShake: false, n: 24, h: 66, d: 22, a: 8, k: 33, m: 42,
            PqcPemHelper.SlhDsaSha2_192fOid);

        internal static readonly Parameters Sha2_256s = new(
            SlhDsaCore.SecurityLevel.SlhDsa256s, isShake: false, n: 32, h: 64, d: 8, a: 14, k: 22, m: 47,
            PqcPemHelper.SlhDsaSha2_256sOid);

        internal static readonly Parameters Sha2_256f = new(
            SlhDsaCore.SecurityLevel.SlhDsa256f, isShake: false, n: 32, h: 68, d: 17, a: 9, k: 35, m: 49,
            PqcPemHelper.SlhDsaSha2_256fOid);

        internal static readonly Parameters Shake_128s = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake128s, isShake: true, n: 16, h: 63, d: 7, a: 12, k: 14, m: 30,
            PqcPemHelper.SlhDsaShake128sOid);

        internal static readonly Parameters Shake_128f = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake128f, isShake: true, n: 16, h: 66, d: 22, a: 6, k: 33, m: 34,
            PqcPemHelper.SlhDsaShake128fOid);

        internal static readonly Parameters Shake_192s = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake192s, isShake: true, n: 24, h: 63, d: 7, a: 14, k: 17, m: 39,
            PqcPemHelper.SlhDsaShake192sOid);

        internal static readonly Parameters Shake_192f = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake192f, isShake: true, n: 24, h: 66, d: 22, a: 8, k: 33, m: 42,
            PqcPemHelper.SlhDsaShake192fOid);

        internal static readonly Parameters Shake_256s = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake256s, isShake: true, n: 32, h: 64, d: 8, a: 14, k: 22, m: 47,
            PqcPemHelper.SlhDsaShake256sOid);

        internal static readonly Parameters Shake_256f = new(
            SlhDsaCore.SecurityLevel.SlhDsaShake256f, isShake: true, n: 32, h: 68, d: 17, a: 9, k: 35, m: 49,
            PqcPemHelper.SlhDsaShake256fOid);

        internal static Parameters FromLevel(SlhDsaCore.SecurityLevel level)
        {
            return level switch
            {
                SlhDsaCore.SecurityLevel.SlhDsa128s => Sha2_128s,
                SlhDsaCore.SecurityLevel.SlhDsa128f => Sha2_128f,
                SlhDsaCore.SecurityLevel.SlhDsa192s => Sha2_192s,
                SlhDsaCore.SecurityLevel.SlhDsa192f => Sha2_192f,
                SlhDsaCore.SecurityLevel.SlhDsa256s => Sha2_256s,
                SlhDsaCore.SecurityLevel.SlhDsa256f => Sha2_256f,
                SlhDsaCore.SecurityLevel.SlhDsaShake128s => Shake_128s,
                SlhDsaCore.SecurityLevel.SlhDsaShake128f => Shake_128f,
                SlhDsaCore.SecurityLevel.SlhDsaShake192s => Shake_192s,
                SlhDsaCore.SecurityLevel.SlhDsaShake192f => Shake_192f,
                SlhDsaCore.SecurityLevel.SlhDsaShake256s => Shake_256s,
                SlhDsaCore.SecurityLevel.SlhDsaShake256f => Shake_256f,
                _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SLH-DSA security level.")
            };
        }

        internal static Parameters FromOid(string oid)
        {
            return oid switch
            {
                PqcPemHelper.SlhDsaSha2_128sOid => Sha2_128s,
                PqcPemHelper.SlhDsaSha2_128fOid => Sha2_128f,
                PqcPemHelper.SlhDsaSha2_192sOid => Sha2_192s,
                PqcPemHelper.SlhDsaSha2_192fOid => Sha2_192f,
                PqcPemHelper.SlhDsaSha2_256sOid => Sha2_256s,
                PqcPemHelper.SlhDsaSha2_256fOid => Sha2_256f,
                PqcPemHelper.SlhDsaShake128sOid => Shake_128s,
                PqcPemHelper.SlhDsaShake128fOid => Shake_128f,
                PqcPemHelper.SlhDsaShake192sOid => Shake_192s,
                PqcPemHelper.SlhDsaShake192fOid => Shake_192f,
                PqcPemHelper.SlhDsaShake256sOid => Shake_256s,
                PqcPemHelper.SlhDsaShake256fOid => Shake_256f,
                _ => throw new CryptographicException($"Unsupported SLH-DSA OID '{oid}'.")
            };
        }
    }

    internal sealed class KeyState : IDisposable
    {
        private byte[]? privateKey; // SK.seed || SK.prf || PK.seed || PK.root (4n bytes)
        private readonly byte[] publicKey; // PK.seed || PK.root (2n bytes)
        private bool disposed;

        internal Parameters Params { get; }

        internal bool HasPrivateKey => privateKey != null;

        internal KeyState(Parameters parameters, byte[] publicKey, byte[]? privateKey)
        {
            Params = parameters;
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }

        internal byte[] ExportPublicKey()
        {
            ThrowIfDisposed();
            return (byte[])publicKey.Clone();
        }

        internal void ExportPublicKey(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (destination.Length != publicKey.Length)
            {
                throw new ArgumentException($"Destination buffer must be exactly {publicKey.Length} bytes.", nameof(destination));
            }

            publicKey.AsSpan().CopyTo(destination);
        }

        internal byte[] ExportPrivateKey()
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return (byte[])privateKey!.Clone();
        }

        internal void ExportPrivateKey(Span<byte> destination)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            if (destination.Length != privateKey!.Length)
            {
                throw new ArgumentException($"Destination buffer must be exactly {privateKey.Length} bytes.", nameof(destination));
            }

            privateKey.AsSpan().CopyTo(destination);
        }

        internal byte[] ExportSubjectPublicKeyInfo()
        {
            ThrowIfDisposed();
            return PqcPemHelper.EncodeSubjectPublicKeyInfo(Params.Oid, publicKey);
        }

        internal bool TryExportSubjectPublicKeyInfo(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
            return PqcPemHelper.TryEncodeSubjectPublicKeyInfo(Params.Oid, publicKey, destination, out bytesWritten);
        }

        internal string ExportSubjectPublicKeyInfoPem()
        {
            ThrowIfDisposed();
            return PqcPemHelper.EncodePem(PqcPemHelper.PublicKeyLabel, ExportSubjectPublicKeyInfo());
        }

        internal byte[] ExportPkcs8PrivateKey()
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return PqcPemHelper.EncodeRawPkcs8PrivateKey(Params.Oid, privateKey!);
        }

        internal bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return PqcPemHelper.TryEncodeRawPkcs8PrivateKey(Params.Oid, privateKey!, destination, out bytesWritten);
        }

        internal string ExportPkcs8PrivateKeyPem()
        {
            ThrowIfDisposed();
            var der = ExportPkcs8PrivateKey();
            try
            {
                return PqcPemHelper.EncodePem(PqcPemHelper.PrivateKeyLabel, der);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(der);
            }
        }

        internal void SignData(ReadOnlySpan<byte> data, Span<byte> destination, ReadOnlySpan<byte> context, bool deterministic = false)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            Sign(Params, privateKey!, data, destination, context, deterministic);
        }

        internal bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
        {
            ThrowIfDisposed();
            return Verify(Params, publicKey, data, signature, context);
        }

        /// <summary>
        /// Disposes this key state and securely clears private material.
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                if (privateKey != null)
                {
                    SecureMemoryOperations.SecureClear(privateKey);
                    privateKey = null;
                }

                disposed = true;
            }
        }

        private void EnsurePrivateKey()
        {
            if (privateKey == null)
            {
                throw new CryptographicException("This SLH-DSA key instance contains only a public key.");
            }
        }

        private void ThrowIfDisposed()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
        }
    }

    internal static KeyState GenerateKey(SlhDsaCore.SecurityLevel level)
    {
        var p = Parameters.FromLevel(level);
        Span<byte> seeds = stackalloc byte[3 * MaxN];
        var usedSeeds = seeds[..(3 * p.N)];
        try
        {
            PqcPemHelper.FillRandom(usedSeeds);
            return GenerateKeyFromSeeds(
                p,
                usedSeeds[..p.N],
                usedSeeds.Slice(p.N, p.N),
                usedSeeds.Slice(2 * p.N, p.N));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(usedSeeds);
        }
    }

    internal static KeyState GenerateKeyFromSeeds(
        SlhDsaCore.SecurityLevel level,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skPrf,
        ReadOnlySpan<byte> pkSeed)
    {
        return GenerateKeyFromSeeds(Parameters.FromLevel(level), skSeed, skPrf, pkSeed);
    }

    private static KeyState GenerateKeyFromSeeds(
        Parameters p,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skPrf,
        ReadOnlySpan<byte> pkSeed)
    {
        if (skSeed.Length != p.N || skPrf.Length != p.N || pkSeed.Length != p.N)
        {
            throw new ArgumentException($"SLH-DSA seeds must each be exactly {p.N} bytes.");
        }

        var sk = new byte[p.PrivateKeySize];
        var pk = new byte[p.PublicKeySize];
        var ctx = HashContext.Create(p, pkSeed);
        Span<byte> adrs = stackalloc byte[AdrsSize];
        try
        {
            skSeed.CopyTo(sk.AsSpan(0, p.N));
            skPrf.CopyTo(sk.AsSpan(p.N, p.N));
            pkSeed.CopyTo(sk.AsSpan(2 * p.N, p.N));
            pkSeed.CopyTo(pk.AsSpan(0, p.N));

            adrs.Clear();
            SetLayerAddress(adrs, (uint)(p.D - 1));
            XmssNode(in ctx, skSeed, 0, p.HPrime, adrs, pk.AsSpan(p.N, p.N));
            pk.AsSpan(p.N, p.N).CopyTo(sk.AsSpan(3 * p.N, p.N));

            var result = new KeyState(p, pk, sk);
            sk = null!;
            return result;
        }
        finally
        {
            ctx.Clear();
            SecureMemoryOperations.SecureClear(adrs);
            if (sk != null)
            {
                SecureMemoryOperations.SecureClear(sk);
            }
        }
    }

    internal static KeyState ImportRawPrivateKey(SlhDsaCore.SecurityLevel level, ReadOnlySpan<byte> privateKey)
    {
        return ImportRawPrivateKey(Parameters.FromLevel(level), privateKey);
    }

    private static KeyState ImportRawPrivateKey(Parameters p, ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != p.PrivateKeySize)
        {
            throw new ArgumentException(
                $"SLH-DSA private key must be exactly {p.PrivateKeySize} bytes.",
                nameof(privateKey));
        }

        var sk = privateKey.ToArray();
        var pk = new byte[p.PublicKeySize];
        privateKey.Slice(2 * p.N, p.PublicKeySize).CopyTo(pk);
        return new KeyState(p, pk, sk);
    }

    internal static KeyState ImportRawPublicKey(SlhDsaCore.SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        return ImportRawPublicKey(Parameters.FromLevel(level), publicKey);
    }

    private static KeyState ImportRawPublicKey(Parameters p, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != p.PublicKeySize)
        {
            throw new ArgumentException(
                $"SLH-DSA public key must be exactly {p.PublicKeySize} bytes.",
                nameof(publicKey));
        }

        return new KeyState(p, publicKey.ToArray(), privateKey: null);
    }

    internal static bool VerifyRaw(
        SlhDsaCore.SecurityLevel level,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context)
    {
        var p = Parameters.FromLevel(level);
        if (publicKey.Length != p.PublicKeySize)
        {
            throw new ArgumentException(
                $"SLH-DSA public key must be exactly {p.PublicKeySize} bytes.",
                nameof(publicKey));
        }

        return Verify(p, publicKey, data, signature, context);
    }

    internal static KeyState ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> spkiDer)
    {
        var (oid, rawPublicKey) = PqcPemHelper.DecodeSubjectPublicKeyInfo(spkiDer);
        var p = Parameters.FromOid(oid);
        if (rawPublicKey.Length != p.PublicKeySize)
        {
            throw new CryptographicException(
                $"Invalid SLH-DSA SubjectPublicKeyInfo: expected {p.PublicKeySize}-byte public key, found {rawPublicKey.Length} bytes.");
        }

        return new KeyState(p, rawPublicKey, privateKey: null);
    }

    internal static KeyState ImportPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8Der)
    {
        var (oid, rawPrivateKey) = PqcPemHelper.DecodeRawPkcs8PrivateKey(pkcs8Der);
        try
        {
            var p = Parameters.FromOid(oid);
            if (rawPrivateKey.Length != p.PrivateKeySize)
            {
                throw new CryptographicException(
                    $"Invalid SLH-DSA PKCS#8 PrivateKeyInfo: expected {p.PrivateKeySize}-byte private key, found {rawPrivateKey.Length} bytes.");
            }

            var pk = new byte[p.PublicKeySize];
            rawPrivateKey.AsSpan(2 * p.N, p.PublicKeySize).CopyTo(pk);
            var result = new KeyState(p, pk, rawPrivateKey);
            rawPrivateKey = null!;
            return result;
        }
        finally
        {
            if (rawPrivateKey != null)
            {
                SecureMemoryOperations.SecureClear(rawPrivateKey);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Algorithms 19, 20, 22, 24: Sign & Verify
    // ═══════════════════════════════════════════════════════════════════════════

    private static void Sign(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        ReadOnlySpan<byte> context,
        bool deterministic)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (destination.Length != p.SignatureSize)
        {
            throw new ArgumentException($"Destination buffer must be exactly {p.SignatureSize} bytes.", nameof(destination));
        }

        var n = p.N;
        var skSeed = sk[..n];
        var skPrf = sk.Slice(n, n);
        var pkSeed = sk.Slice(2 * n, n);
        var pkRoot = sk.Slice(3 * n, n);

        Span<byte> optRand = stackalloc byte[MaxN];
        var optRandSlice = optRand[..n];
        Span<byte> digest = stackalloc byte[MaxM];
        var digestSlice = digest[..p.M];
        Span<byte> adrs = stackalloc byte[AdrsSize];
        Span<byte> forsPk = stackalloc byte[MaxN];
        var forsPkSlice = forsPk[..n];

        var ctx = HashContext.Create(p, pkSeed);
        try
        {
            if (deterministic)
            {
                pkSeed.CopyTo(optRandSlice);
            }
            else
            {
                PqcPemHelper.FillRandom(optRandSlice);
            }

            // R = PRF_msg(SK.prf, opt_rand, M') where M' = 0x00 || len(ctx) || ctx || M
            var sigR = destination[..n];
            ComputePrfMsg(in ctx, skPrf, optRandSlice, context, data, sigR);

            // digest = H_msg(R, PK.seed, PK.root, M')
            ComputeHMsg(in ctx, sigR, pkRoot, context, data, digestSlice);

            var md = digestSlice[..p.MdBytes];
            var idxTree = ReadBigEndianUInt64(digestSlice.Slice(p.MdBytes, p.TreeIndexBytes)) & p.TreeIndexMask;
            var idxLeaf = ReadBigEndianUInt32(digestSlice.Slice(p.MdBytes + p.TreeIndexBytes, p.LeafIndexBytes)) & p.LeafIndexMask;

            // FORS signature & public key recovery
            adrs.Clear();
            SetTreeAddress(adrs, idxTree);
            SetTypeAndClear(adrs, AdrsTypeForsTree);
            SetKeyPairAddress(adrs, idxLeaf);

            var sigFors = destination.Slice(n, p.ForsSignatureSize);
            ForsSign(in ctx, md, skSeed, adrs, sigFors);
            ForsPkFromSig(in ctx, sigFors, md, adrs, forsPkSlice);

            // Hypertree signature
            var sigHt = destination[(n + p.ForsSignatureSize)..];
            HtSign(in ctx, forsPkSlice, skSeed, idxTree, idxLeaf, sigHt);
        }
        finally
        {
            ctx.Clear();
            SecureMemoryOperations.SecureClear(optRandSlice);
            SecureMemoryOperations.SecureClear(digestSlice);
            SecureMemoryOperations.SecureClear(adrs);
            SecureMemoryOperations.SecureClear(forsPkSlice);
        }
    }

    private static bool Verify(
        Parameters p,
        ReadOnlySpan<byte> pk,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (signature.Length != p.SignatureSize)
        {
            return false;
        }

        var n = p.N;
        var pkSeed = pk[..n];
        var pkRoot = pk.Slice(n, n);

        Span<byte> digest = stackalloc byte[MaxM];
        var digestSlice = digest[..p.M];
        Span<byte> adrs = stackalloc byte[AdrsSize];
        Span<byte> forsPk = stackalloc byte[MaxN];
        var forsPkSlice = forsPk[..n];

        var ctx = HashContext.Create(p, pkSeed);
        try
        {
            var sigR = signature[..n];
            var sigFors = signature.Slice(n, p.ForsSignatureSize);
            var sigHt = signature[(n + p.ForsSignatureSize)..];

            ComputeHMsg(in ctx, sigR, pkRoot, context, data, digestSlice);

            var md = digestSlice[..p.MdBytes];
            var idxTree = ReadBigEndianUInt64(digestSlice.Slice(p.MdBytes, p.TreeIndexBytes)) & p.TreeIndexMask;
            var idxLeaf = ReadBigEndianUInt32(digestSlice.Slice(p.MdBytes + p.TreeIndexBytes, p.LeafIndexBytes)) & p.LeafIndexMask;

            adrs.Clear();
            SetTreeAddress(adrs, idxTree);
            SetTypeAndClear(adrs, AdrsTypeForsTree);
            SetKeyPairAddress(adrs, idxLeaf);

            ForsPkFromSig(in ctx, sigFors, md, adrs, forsPkSlice);
            return HtVerify(in ctx, forsPkSlice, sigHt, idxTree, idxLeaf, pkRoot);
        }
        finally
        {
            ctx.Clear();
            SecureMemoryOperations.SecureClear(digestSlice);
            SecureMemoryOperations.SecureClear(adrs);
            SecureMemoryOperations.SecureClear(forsPkSlice);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Algorithms 5-8: WOTS+
    // ═══════════════════════════════════════════════════════════════════════════

    private static void Chain(
        in HashContext ctx,
        ReadOnlySpan<byte> input,
        int start,
        int steps,
        ReadOnlySpan<byte> adrs,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        if (steps == 0)
        {
            input[..n].CopyTo(output[..n]);
            return;
        }

        if (ctx.Params.IsShake)
        {
            ShakeChain(ctx.PkSeed, adrs, input[..n], start, steps, output[..n]);
        }
        else
        {
            Sha256Chain(in ctx, adrs, input[..n], start, steps, output[..n]);
        }
    }

    private static void WotsPkGen(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        Span<byte> adrs,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        var len = p.WotsLen;

        Span<byte> skAdrs = stackalloc byte[AdrsSize];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsTypeWotsPrf);
        SetKeyPairAddress(skAdrs, GetKeyPairAddress(adrs));

        Span<byte> skElem = stackalloc byte[MaxN];
        var skSlice = skElem[..n];
        var tmpSlice = ctx.WotsScratch;

        try
        {
            var i = 0;
#if NET8_0_OR_GREATER
            if (Avx2.IsSupported)
            {
                if (!p.IsShake)
                {
                    for (; i < len; i += 8)
                    {
                        var count = Math.Min(8, len - i);
                        WotsPkGenBatch8Avx2(in ctx, skSeed, adrs, skAdrs, i, count, tmpSlice.Slice(i * n, count * n));
                    }
                }
                else
                {
                    for (; i < len; i += 4)
                    {
                        var count = Math.Min(4, len - i);
                        WotsPkGenBatch4ShakeAvx2(ctx.PkSeed, skSeed, adrs, skAdrs, i, count, tmpSlice.Slice(i * n, count * n));
                    }
                }
            }
#endif
            for (; i < len; i++)
            {
                SetChainAddress(skAdrs, (uint)i);
                ComputePrf(in ctx, skSeed, skAdrs, skSlice);
                SetChainAddress(adrs, (uint)i);
                Chain(in ctx, skSlice, 0, W - 1, adrs, tmpSlice.Slice(i * n, n));
            }

            Span<byte> wotsPkAdrs = stackalloc byte[AdrsSize];
            adrs.CopyTo(wotsPkAdrs);
            SetTypeAndClear(wotsPkAdrs, AdrsTypeWotsPk);
            SetKeyPairAddress(wotsPkAdrs, GetKeyPairAddress(adrs));
            ComputeTl(in ctx, wotsPkAdrs, tmpSlice, output[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skSlice);
            SecureMemoryOperations.SecureClear(skAdrs);
        }
    }

    private static void WotsSign(
        in HashContext ctx,
        ReadOnlySpan<byte> msg,
        ReadOnlySpan<byte> skSeed,
        Span<byte> adrs,
        Span<byte> signature)
    {
        var p = ctx.Params;
        var n = p.N;
        var len = p.WotsLen;

        Span<int> lengths = stackalloc int[MaxWotsLen];
        ComputeWotsChainLengths(msg, p.WotsLen1, lengths[..len]);

        Span<byte> skAdrs = stackalloc byte[AdrsSize];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsTypeWotsPrf);
        SetKeyPairAddress(skAdrs, GetKeyPairAddress(adrs));

        Span<byte> skElem = stackalloc byte[MaxN];
        var skSlice = skElem[..n];

        try
        {
            var i = 0;
#if NET8_0_OR_GREATER
            if (Avx2.IsSupported)
            {
                if (!p.IsShake)
                {
                    for (; i < len; i += 8)
                    {
                        var count = Math.Min(8, len - i);
                        WotsSignBatch8Avx2(in ctx, skSeed, adrs, skAdrs, lengths, i, count, signature.Slice(i * n, count * n));
                    }
                }
                else
                {
                    for (; i < len; i += 4)
                    {
                        var count = Math.Min(4, len - i);
                        WotsSignBatch4ShakeAvx2(ctx.PkSeed, skSeed, adrs, skAdrs, lengths, i, count, signature.Slice(i * n, count * n));
                    }
                }
            }
#endif
            for (; i < len; i++)
            {
                SetChainAddress(skAdrs, (uint)i);
                ComputePrf(in ctx, skSeed, skAdrs, skSlice);
                SetChainAddress(adrs, (uint)i);
                Chain(in ctx, skSlice, 0, lengths[i], adrs, signature.Slice(i * n, n));
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skSlice);
            SecureMemoryOperations.SecureClear(skAdrs);
            lengths.Clear();
        }
    }

    private static void WotsPkFromSig(
        in HashContext ctx,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> msg,
        Span<byte> adrs,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        var len = p.WotsLen;

        Span<int> lengths = stackalloc int[MaxWotsLen];
        ComputeWotsChainLengths(msg, p.WotsLen1, lengths[..len]);

        var tmpSlice = ctx.WotsScratch;

        try
        {
            var i = 0;
#if NET8_0_OR_GREATER
            if (Avx2.IsSupported)
            {
                if (!p.IsShake)
                {
                    for (; i < len; i += 8)
                    {
                        var count = Math.Min(8, len - i);
                        WotsPkFromSigBatch8Avx2(in ctx, signature.Slice(i * n, count * n), adrs, lengths, i, count, tmpSlice.Slice(i * n, count * n));
                    }
                }
                else
                {
                    for (; i < len; i += 4)
                    {
                        var count = Math.Min(4, len - i);
                        WotsPkFromSigBatch4ShakeAvx2(ctx.PkSeed, signature.Slice(i * n, count * n), adrs, lengths, i, count, tmpSlice.Slice(i * n, count * n));
                    }
                }
            }
#endif
            for (; i < len; i++)
            {
                SetChainAddress(adrs, (uint)i);
                Chain(in ctx, signature.Slice(i * n, n), lengths[i], W - 1 - lengths[i], adrs, tmpSlice.Slice(i * n, n));
            }

            Span<byte> wotsPkAdrs = stackalloc byte[AdrsSize];
            adrs.CopyTo(wotsPkAdrs);
            SetTypeAndClear(wotsPkAdrs, AdrsTypeWotsPk);
            SetKeyPairAddress(wotsPkAdrs, GetKeyPairAddress(adrs));
            ComputeTl(in ctx, wotsPkAdrs, tmpSlice, output[..n]);
        }
        finally
        {
            lengths.Clear();
        }
    }

    private static void ComputeWotsChainLengths(ReadOnlySpan<byte> msg, int len1, Span<int> output)
    {
        var csum = 0;
        for (var i = 0; i < msg.Length; i++)
        {
            var hi = msg[i] >> 4;
            var lo = msg[i] & 0x0F;
            output[2 * i] = hi;
            output[(2 * i) + 1] = lo;
            csum += (W - 1 - hi) + (W - 1 - lo);
        }

        // For w = 16, lg_w = 4, len2 = 3: csum fits in 12 bits (max 64 * 15 = 960 = 0x3C0).
        // FIPS 205 Algorithm 7: csum <<= ((8 - ((len2 * lg_w) % 8)) % 8) = 4, then base_2b(..., 4, 3).
        output[len1] = (csum >> 8) & 0x0F;
        output[len1 + 1] = (csum >> 4) & 0x0F;
        output[len1 + 2] = csum & 0x0F;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Algorithms 9-13: XMSS & Hypertree
    // ═══════════════════════════════════════════════════════════════════════════

    private static void XmssNode(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        uint nodeIndex,
        int height,
        Span<byte> adrs,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        if (height == 0)
        {
            SetTypeAndClear(adrs, AdrsTypeWotsHash);
            SetKeyPairAddress(adrs, nodeIndex);
            WotsPkGen(in ctx, skSeed, adrs, output[..n]);
            return;
        }

        Span<byte> children = stackalloc byte[2 * MaxN];
        var childrenSlice = children[..(2 * n)];
        try
        {
            XmssNode(in ctx, skSeed, nodeIndex << 1, height - 1, adrs, childrenSlice[..n]);
            XmssNode(in ctx, skSeed, (nodeIndex << 1) + 1U, height - 1, adrs, childrenSlice.Slice(n, n));

            SetTypeAndClear(adrs, AdrsTypeTree);
            SetTreeHeight(adrs, (uint)height);
            SetTreeIndex(adrs, nodeIndex);
            ComputeH(in ctx, adrs, childrenSlice, output[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(childrenSlice);
        }
    }

    private static void XmssSign(
        in HashContext ctx,
        ReadOnlySpan<byte> msg,
        ReadOnlySpan<byte> skSeed,
        uint idx,
        Span<byte> adrs,
        Span<byte> signature)
    {
        var p = ctx.Params;
        var n = p.N;
        var wotsSigBytes = p.WotsLen * n;

        // Build authentication path
        for (var j = 0; j < p.HPrime; j++)
        {
            var k = (idx >> j) ^ 1U;
            XmssNode(in ctx, skSeed, k, j, adrs, signature.Slice(wotsSigBytes + (j * n), n));
        }

        SetTypeAndClear(adrs, AdrsTypeWotsHash);
        SetKeyPairAddress(adrs, idx);
        WotsSign(in ctx, msg, skSeed, adrs, signature[..wotsSigBytes]);
    }

    private static void XmssPkFromSig(
        in HashContext ctx,
        uint idx,
        ReadOnlySpan<byte> sigXmss,
        ReadOnlySpan<byte> msg,
        Span<byte> adrs,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        var wotsSigBytes = p.WotsLen * n;

        SetTypeAndClear(adrs, AdrsTypeWotsHash);
        SetKeyPairAddress(adrs, idx);

        Span<byte> pair = stackalloc byte[2 * MaxN];
        var pairSlice = pair[..(2 * n)];
        Span<byte> node = stackalloc byte[MaxN];
        var nodeSlice = node[..n];

        try
        {
            WotsPkFromSig(in ctx, sigXmss[..wotsSigBytes], msg, adrs, nodeSlice);

            SetTypeAndClear(adrs, AdrsTypeTree);
            var treeIdx = idx;
            for (var k = 0; k < p.HPrime; k++)
            {
                SetTreeHeight(adrs, (uint)(k + 1));
                var auth = sigXmss.Slice(wotsSigBytes + (k * n), n);
                if (((idx >> k) & 1U) == 0)
                {
                    treeIdx >>= 1;
                    SetTreeIndex(adrs, treeIdx);
                    nodeSlice.CopyTo(pairSlice[..n]);
                    auth.CopyTo(pairSlice.Slice(n, n));
                }
                else
                {
                    treeIdx = (treeIdx - 1U) >> 1;
                    SetTreeIndex(adrs, treeIdx);
                    auth.CopyTo(pairSlice[..n]);
                    nodeSlice.CopyTo(pairSlice.Slice(n, n));
                }

                ComputeH(in ctx, adrs, pairSlice, nodeSlice);
            }

            nodeSlice.CopyTo(output[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(pairSlice);
            SecureMemoryOperations.SecureClear(nodeSlice);
        }
    }

    private static void HtSign(
        in HashContext ctx,
        ReadOnlySpan<byte> msg,
        ReadOnlySpan<byte> skSeed,
        ulong idxTree,
        uint idxLeaf,
        Span<byte> sigHt)
    {
        var p = ctx.Params;
        var n = p.N;
        var xmssSize = p.XmssSignatureSize;

        Span<byte> adrs = stackalloc byte[AdrsSize];
        Span<byte> root = stackalloc byte[MaxN];
        var rootSlice = root[..n];

        try
        {
            adrs.Clear();
            SetLayerAddress(adrs, 0);
            SetTreeAddress(adrs, idxTree);

            var sigLayer0 = sigHt[..xmssSize];
            XmssSign(in ctx, msg, skSeed, idxLeaf, adrs, sigLayer0);
            XmssPkFromSig(in ctx, idxLeaf, sigLayer0, msg, adrs, rootSlice);

            for (var j = 1; j < p.D; j++)
            {
                idxLeaf = (uint)(idxTree & p.LeafIndexMask);
                idxTree >>= p.HPrime;
                SetLayerAddress(adrs, (uint)j);
                SetTreeAddress(adrs, idxTree);

                var sigLayer = sigHt.Slice(j * xmssSize, xmssSize);
                XmssSign(in ctx, rootSlice, skSeed, idxLeaf, adrs, sigLayer);
                if (j < p.D - 1)
                {
                    XmssPkFromSig(in ctx, idxLeaf, sigLayer, rootSlice, adrs, rootSlice);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(adrs);
            SecureMemoryOperations.SecureClear(rootSlice);
        }
    }

    private static bool HtVerify(
        in HashContext ctx,
        ReadOnlySpan<byte> msg,
        ReadOnlySpan<byte> sigHt,
        ulong idxTree,
        uint idxLeaf,
        ReadOnlySpan<byte> pkRoot)
    {
        var p = ctx.Params;
        var n = p.N;
        var xmssSize = p.XmssSignatureSize;

        Span<byte> adrs = stackalloc byte[AdrsSize];
        Span<byte> node = stackalloc byte[MaxN];
        var nodeSlice = node[..n];

        try
        {
            adrs.Clear();
            SetLayerAddress(adrs, 0);
            SetTreeAddress(adrs, idxTree);

            XmssPkFromSig(in ctx, idxLeaf, sigHt[..xmssSize], msg, adrs, nodeSlice);

            for (var j = 1; j < p.D; j++)
            {
                idxLeaf = (uint)(idxTree & p.LeafIndexMask);
                idxTree >>= p.HPrime;
                SetLayerAddress(adrs, (uint)j);
                SetTreeAddress(adrs, idxTree);

                XmssPkFromSig(in ctx, idxLeaf, sigHt.Slice(j * xmssSize, xmssSize), nodeSlice, adrs, nodeSlice);
            }

            return SecureMemoryOperations.ConstantTimeEquals(nodeSlice, pkRoot[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(adrs);
            SecureMemoryOperations.SecureClear(nodeSlice);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Algorithms 14-17: FORS
    // ═══════════════════════════════════════════════════════════════════════════

    private static void ForsSkGen(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        uint idx,
        Span<byte> output)
    {
        Span<byte> skAdrs = stackalloc byte[AdrsSize];
        try
        {
            adrs.CopyTo(skAdrs);
            SetTypeAndClear(skAdrs, AdrsTypeForsPrf);
            SetKeyPairAddress(skAdrs, GetKeyPairAddress(adrs));
            SetTreeIndex(skAdrs, idx);
            ComputePrf(in ctx, skSeed, skAdrs, output[..ctx.Params.N]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(skAdrs);
        }
    }

    private static void ForsNode(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        uint nodeIndex,
        int height,
        Span<byte> adrs,
        Span<byte> output)
    {
        var n = ctx.Params.N;
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            if (!ctx.Params.IsShake && height == 3)
            {
                ForsNodeHeight3Avx2(in ctx, skSeed, nodeIndex, adrs, output[..n]);
                return;
            }

            if (ctx.Params.IsShake && height == 2)
            {
                ForsNodeHeight2ShakeAvx2(in ctx, skSeed, nodeIndex, adrs, output[..n]);
                return;
            }
        }
#endif
        if (height == 0)
        {
            Span<byte> sk = stackalloc byte[MaxN];
            var skSlice = sk[..n];
            try
            {
                ForsSkGen(in ctx, skSeed, adrs, nodeIndex, skSlice);
                SetTreeHeight(adrs, 0);
                SetTreeIndex(adrs, nodeIndex);
                ComputeF(in ctx, adrs, skSlice, output[..n]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(skSlice);
            }

            return;
        }

        Span<byte> children = stackalloc byte[2 * MaxN];
        var childrenSlice = children[..(2 * n)];
        try
        {
            ForsNode(in ctx, skSeed, nodeIndex << 1, height - 1, adrs, childrenSlice[..n]);
            ForsNode(in ctx, skSeed, (nodeIndex << 1) + 1U, height - 1, adrs, childrenSlice.Slice(n, n));

            SetTreeHeight(adrs, (uint)height);
            SetTreeIndex(adrs, nodeIndex);
            ComputeH(in ctx, adrs, childrenSlice, output[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(childrenSlice);
        }
    }

    private static void ForsSign(
        in HashContext ctx,
        ReadOnlySpan<byte> md,
        ReadOnlySpan<byte> skSeed,
        Span<byte> adrs,
        Span<byte> sigFors)
    {
        var p = ctx.Params;
        var n = p.N;
        var a = p.A;
        var k = p.K;

        Span<uint> indices = stackalloc uint[MaxForsK];
        Base2B(md, a, indices[..k]);

        var offset = 0;
        try
        {
            for (var i = 0; i < k; i++)
            {
                var leafIdx = ((uint)i << a) + indices[i];
                ForsSkGen(in ctx, skSeed, adrs, leafIdx, sigFors.Slice(offset, n));
                offset += n;

                for (var j = 0; j < a; j++)
                {
                    var s = (indices[i] >> j) ^ 1U;
                    var authNodeIdx = ((uint)i << (a - j)) + s;
                    ForsNode(in ctx, skSeed, authNodeIdx, j, adrs, sigFors.Slice(offset, n));
                    offset += n;
                }
            }
        }
        finally
        {
            indices.Clear();
        }
    }

    private static void ForsPkFromSig(
        in HashContext ctx,
        ReadOnlySpan<byte> sigFors,
        ReadOnlySpan<byte> md,
        Span<byte> adrs,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        var a = p.A;
        var k = p.K;

        Span<uint> indices = stackalloc uint[MaxForsK];
        Base2B(md, a, indices[..k]);

        var rootsSlice = ctx.WotsScratch[..(k * n)];
        Span<byte> pair = stackalloc byte[2 * MaxN];
        var pairSlice = pair[..(2 * n)];
        Span<byte> node = stackalloc byte[MaxN];
        var nodeSlice = node[..n];

        var offset = 0;
        try
        {
            for (var i = 0; i < k; i++)
            {
                var sk = sigFors.Slice(offset, n);
                offset += n;

                var treeIdx = ((uint)i << a) + indices[i];
                SetTreeHeight(adrs, 0);
                SetTreeIndex(adrs, treeIdx);
                ComputeF(in ctx, adrs, sk, nodeSlice);

                for (var j = 0; j < a; j++)
                {
                    var auth = sigFors.Slice(offset, n);
                    offset += n;

                    SetTreeHeight(adrs, (uint)(j + 1));
                    if (((indices[i] >> j) & 1U) == 0)
                    {
                        treeIdx >>= 1;
                        SetTreeIndex(adrs, treeIdx);
                        nodeSlice.CopyTo(pairSlice[..n]);
                        auth.CopyTo(pairSlice.Slice(n, n));
                    }
                    else
                    {
                        treeIdx = (treeIdx - 1U) >> 1;
                        SetTreeIndex(adrs, treeIdx);
                        auth.CopyTo(pairSlice[..n]);
                        nodeSlice.CopyTo(pairSlice.Slice(n, n));
                    }

                    ComputeH(in ctx, adrs, pairSlice, nodeSlice);
                }

                nodeSlice.CopyTo(rootsSlice.Slice(i * n, n));
            }

            Span<byte> forsPkAdrs = stackalloc byte[AdrsSize];
            adrs.CopyTo(forsPkAdrs);
            SetTypeAndClear(forsPkAdrs, AdrsTypeForsRoots);
            SetKeyPairAddress(forsPkAdrs, GetKeyPairAddress(adrs));
            ComputeTl(in ctx, forsPkAdrs, rootsSlice, output[..n]);
        }
        finally
        {
            indices.Clear();
            SecureMemoryOperations.SecureClear(pairSlice);
            SecureMemoryOperations.SecureClear(nodeSlice);
        }
    }

    // FIPS 205 Algorithm 4: base_2b(X, b, out_len)
    private static void Base2B(ReadOnlySpan<byte> input, int bitsPerValue, Span<uint> output)
    {
        var inIdx = 0;
        var bits = 0;
        var total = 0U;
        var mask = (1U << bitsPerValue) - 1U;

        for (var i = 0; i < output.Length; i++)
        {
            while (bits < bitsPerValue)
            {
                total = (total << 8) | input[inIdx++];
                bits += 8;
            }

            bits -= bitsPerValue;
            output[i] = (total >> bits) & mask;
            total &= (1U << bits) - 1U;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Section 4.2 & 11.2: ADRS Helpers
    // ═══════════════════════════════════════════════════════════════════════════

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetLayerAddress(Span<byte> adrs, uint layer)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs[..4], layer);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeAddress(Span<byte> adrs, ulong tree)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(4, 4), 0U);
        BinaryPrimitives.WriteUInt64BigEndian(adrs.Slice(8, 8), tree);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTypeAndClear(Span<byte> adrs, uint type)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(16, 4), type);
        adrs.Slice(20, 12).Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetKeyPairAddress(Span<byte> adrs, uint keyPair)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(20, 4), keyPair);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint GetKeyPairAddress(ReadOnlySpan<byte> adrs)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(adrs.Slice(20, 4));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetChainAddress(Span<byte> adrs, uint chain)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(24, 4), chain);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeHeight(Span<byte> adrs, uint height)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(24, 4), height);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeIndex(Span<byte> adrs, uint index)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(28, 4), index);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CompressAdrs(ReadOnlySpan<byte> adrs, Span<byte> compressed)
    {
        // ADRS^c = ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32]
        compressed[0] = adrs[3];
        adrs.Slice(8, 8).CopyTo(compressed.Slice(1, 8));
        compressed[9] = adrs[19];
        adrs.Slice(20, 12).CopyTo(compressed.Slice(10, 12));
    }

    private static ulong ReadBigEndianUInt64(ReadOnlySpan<byte> bytes)
    {
        var value = 0UL;
        for (var i = 0; i < bytes.Length; i++)
        {
            value = (value << 8) | bytes[i];
        }

        return value;
    }

    private static uint ReadBigEndianUInt32(ReadOnlySpan<byte> bytes)
    {
        var value = 0U;
        for (var i = 0; i < bytes.Length; i++)
        {
            value = (value << 8) | bytes[i];
        }

        return value;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIPS 205 Section 11: Tweakable Hash Functions (SHAKE & SHA2 with Midstate)
    // ═══════════════════════════════════════════════════════════════════════════

    private ref struct HashContext
    {
        internal Parameters Params;
        internal ReadOnlySpan<byte> PkSeed;
        internal Sha256State PkSeedSha256;
        internal Sha512State PkSeedSha512;
        internal byte[]? ScratchPool;
        internal int WotsScratchLen;

        internal readonly Span<byte> WotsScratch => ScratchPool.AsSpan(0, WotsScratchLen);

        internal static HashContext Create(Parameters p, ReadOnlySpan<byte> pkSeed)
        {
            var wotsLen = p.WotsLen * p.N;
            var scratch = ArrayPool<byte>.Shared.Rent(wotsLen);

            var ctx = new HashContext
            {
                Params = p,
                PkSeed = pkSeed,
                ScratchPool = scratch,
                WotsScratchLen = wotsLen
            };

            if (!p.IsShake)
            {
                // Precompute 64-byte SHA-256 midstate for PK.seed || toByte(0, 64 - n)
                Span<byte> block64 = stackalloc byte[64];
                block64.Clear();
                pkSeed.CopyTo(block64);
                ctx.PkSeedSha256 = Sha256State.Initial;
                Sha256CompressBlock(ref ctx.PkSeedSha256, block64);
                SecureMemoryOperations.SecureClear(block64);

                if (p.UseSha512)
                {
                    // Precompute 128-byte SHA-512 midstate for PK.seed || toByte(0, 128 - n)
                    Span<byte> block128 = stackalloc byte[128];
                    block128.Clear();
                    pkSeed.CopyTo(block128);
                    ctx.PkSeedSha512 = Sha512State.Initial;
                    Sha512CompressBlock(ref ctx.PkSeedSha512, block128);
                    SecureMemoryOperations.SecureClear(block128);
                }
            }

            return ctx;
        }

        internal void Clear()
        {
            PkSeedSha256 = default;
            PkSeedSha512 = default;

            if (ScratchPool != null)
            {
                SecureMemoryOperations.SecureClear(ScratchPool.AsSpan(0, WotsScratchLen));
                ArrayPool<byte>.Shared.Return(ScratchPool);
                ScratchPool = null;
            }
        }
    }

    private static void ComputePrf(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        Span<byte> output)
    {
        var p = ctx.Params;
        if (p.IsShake)
        {
            ShakeTweak(ctx.PkSeed, adrs, skSeed, output[..p.N]);
            return;
        }

        // FIPS 205 §11.2: PRF ALWAYS uses SHA-256 for all SHA2 parameter sets
        Sha256MidstateShort(in ctx, adrs, skSeed, output[..p.N], clearBlock: true);
    }

    private static void ComputeF(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        var p = ctx.Params;
        if (p.IsShake)
        {
            ShakeTweak(ctx.PkSeed, adrs, input, output[..p.N]);
            return;
        }

        // FIPS 205 §11.2: F ALWAYS uses SHA-256 for all SHA2 parameter sets
        Sha256MidstateShort(in ctx, adrs, input, output[..p.N], clearBlock: false);
    }

    private static void ComputeH(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        var p = ctx.Params;
        if (p.IsShake)
        {
            ShakeTweak(ctx.PkSeed, adrs, input, output[..p.N]);
            return;
        }

        if (p.UseSha512)
        {
            Sha512MidstateShort(in ctx, adrs, input, output[..p.N]);
        }
        else
        {
            Sha256MidstateShort(in ctx, adrs, input, output[..p.N], clearBlock: false);
        }
    }

    private static void ComputeTl(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        var p = ctx.Params;
        if (p.IsShake)
        {
            ShakeTweak(ctx.PkSeed, adrs, input, output[..p.N]);
            return;
        }

        if (p.UseSha512)
        {
            Sha512MidstateLong(in ctx, adrs, input, output[..p.N]);
        }
        else
        {
            Sha256MidstateLong(in ctx, adrs, input, output[..p.N]);
        }
    }

    private static void ComputePrfMsg(
        in HashContext ctx,
        ReadOnlySpan<byte> skPrf,
        ReadOnlySpan<byte> optRand,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> message,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        Span<byte> domainPrefix = [0x00, (byte)context.Length];

        if (p.IsShake)
        {
            Span<ulong> state = stackalloc ulong[KeccakCore.StateLanes];
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(state);
            try
            {
                sponge.Absorb(skPrf);
                sponge.Absorb(optRand);
                sponge.Absorb(domainPrefix);
                sponge.Absorb(context);
                sponge.Absorb(message);
                sponge.Squeeze(output[..n]);
            }
            finally
            {
                sponge.Clear();
            }

            return;
        }

        if (p.UseSha512)
        {
            // Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || M'))
            Span<byte> keyPad = stackalloc byte[128];
            Span<byte> innerHash = stackalloc byte[64];
            Span<byte> outerHash = stackalloc byte[64];
            try
            {
                keyPad.Clear();
                skPrf.CopyTo(keyPad);
                for (var i = 0; i < 128; i++)
                {
                    keyPad[i] ^= 0x36;
                }

                var inner = Sha512Stream.Create();
                try
                {
                    inner.Update(keyPad);
                    inner.Update(optRand);
                    inner.Update(domainPrefix);
                    inner.Update(context);
                    inner.Update(message);
                    inner.Final(innerHash);
                }
                finally
                {
                    inner.Clear();
                }

                for (var i = 0; i < 128; i++)
                {
                    keyPad[i] ^= 0x36 ^ 0x5C;
                }

                var outer = Sha512Stream.Create();
                try
                {
                    outer.Update(keyPad);
                    outer.Update(innerHash);
                    outer.Final(outerHash);
                }
                finally
                {
                    outer.Clear();
                }

                outerHash[..n].CopyTo(output[..n]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(keyPad);
                SecureMemoryOperations.SecureClear(innerHash);
                SecureMemoryOperations.SecureClear(outerHash);
            }
        }
        else
        {
            // Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M'))
            Span<byte> keyPad = stackalloc byte[64];
            Span<byte> innerHash = stackalloc byte[32];
            Span<byte> outerHash = stackalloc byte[32];
            try
            {
                keyPad.Clear();
                skPrf.CopyTo(keyPad);
                for (var i = 0; i < 64; i++)
                {
                    keyPad[i] ^= 0x36;
                }

                var inner = Sha256Stream.Create();
                try
                {
                    inner.Update(keyPad);
                    inner.Update(optRand);
                    inner.Update(domainPrefix);
                    inner.Update(context);
                    inner.Update(message);
                    inner.Final(innerHash);
                }
                finally
                {
                    inner.Clear();
                }

                for (var i = 0; i < 64; i++)
                {
                    keyPad[i] ^= 0x36 ^ 0x5C;
                }

                var outer = Sha256Stream.Create();
                try
                {
                    outer.Update(keyPad);
                    outer.Update(innerHash);
                    outer.Final(outerHash);
                }
                finally
                {
                    outer.Clear();
                }

                outerHash[..n].CopyTo(output[..n]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(keyPad);
                SecureMemoryOperations.SecureClear(innerHash);
                SecureMemoryOperations.SecureClear(outerHash);
            }
        }
    }

    private static void ComputeHMsg(
        in HashContext ctx,
        ReadOnlySpan<byte> r,
        ReadOnlySpan<byte> pkRoot,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> message,
        Span<byte> output)
    {
        var p = ctx.Params;
        var n = p.N;
        Span<byte> domainPrefix = [0x00, (byte)context.Length];

        if (p.IsShake)
        {
            Span<ulong> state = stackalloc ulong[KeccakCore.StateLanes];
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(state);
            try
            {
                sponge.Absorb(r);
                sponge.Absorb(ctx.PkSeed);
                sponge.Absorb(pkRoot);
                sponge.Absorb(domainPrefix);
                sponge.Absorb(context);
                sponge.Absorb(message);
                sponge.Squeeze(output[..p.M]);
            }
            finally
            {
                sponge.Clear();
            }

            return;
        }

        if (p.UseSha512)
        {
            // MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M'), m)
            Span<byte> innerDigest = stackalloc byte[64];
            Span<byte> mgfSeed = stackalloc byte[(2 * MaxN) + 64];
            var seedLen = (2 * n) + 64;
            var seedSlice = mgfSeed[..seedLen];
            try
            {
                var sha = Sha512Stream.Create();
                try
                {
                    sha.Update(r);
                    sha.Update(ctx.PkSeed);
                    sha.Update(pkRoot);
                    sha.Update(domainPrefix);
                    sha.Update(context);
                    sha.Update(message);
                    sha.Final(innerDigest);
                }
                finally
                {
                    sha.Clear();
                }

                r.CopyTo(seedSlice[..n]);
                ctx.PkSeed.CopyTo(seedSlice.Slice(n, n));
                innerDigest.CopyTo(seedSlice.Slice(2 * n, 64));
                Mgf1Sha512(seedSlice, output[..p.M]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(innerDigest);
                SecureMemoryOperations.SecureClear(seedSlice);
            }
        }
        else
        {
            // MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m)
            Span<byte> innerDigest = stackalloc byte[32];
            Span<byte> mgfSeed = stackalloc byte[(2 * MaxN) + 32];
            var seedLen = (2 * n) + 32;
            var seedSlice = mgfSeed[..seedLen];
            try
            {
                var sha = Sha256Stream.Create();
                try
                {
                    sha.Update(r);
                    sha.Update(ctx.PkSeed);
                    sha.Update(pkRoot);
                    sha.Update(domainPrefix);
                    sha.Update(context);
                    sha.Update(message);
                    sha.Final(innerDigest);
                }
                finally
                {
                    sha.Clear();
                }

                r.CopyTo(seedSlice[..n]);
                ctx.PkSeed.CopyTo(seedSlice.Slice(n, n));
                innerDigest.CopyTo(seedSlice.Slice(2 * n, 32));
                Mgf1Sha256(seedSlice, output[..p.M]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(innerDigest);
                SecureMemoryOperations.SecureClear(seedSlice);
            }
        }
    }

    private static void ShakeChain(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        int start,
        int steps,
        Span<byte> output)
    {
        var nLanes = pkSeed.Length >> 3; // 2, 3, or 4
        var adrsBase = nLanes;
        var inputBase = nLanes + 4;
        var padLane = inputBase + nLanes; // 8, 10, or 12 (always < 16)

        Span<ulong> prefix = stackalloc ulong[8]; // max nLanes(4) + 4 = 8
        Span<ulong> state = stackalloc ulong[KeccakCore.StateLanes];
        Span<ulong> cur = stackalloc ulong[4];

        try
        {
            for (var i = 0; i < nLanes; i++)
            {
                prefix[i] = BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(i << 3, 8));
                cur[i] = BinaryPrimitives.ReadUInt64LittleEndian(input.Slice(i << 3, 8));
            }

            prefix[adrsBase] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8));
            prefix[adrsBase + 1] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8));
            prefix[adrsBase + 2] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8));
            ulong adrsChainLow = BinaryPrimitives.ReadUInt32LittleEndian(adrs.Slice(24, 4));

            var end = start + steps;
            for (var j = start; j < end; j++)
            {
                state.Clear();
                for (var i = 0; i < adrsBase + 3; i++)
                {
                    state[i] = prefix[i];
                }

                state[adrsBase + 3] = adrsChainLow | ((ulong)BinaryPrimitives.ReverseEndianness((uint)j) << 32);
                for (var i = 0; i < nLanes; i++)
                {
                    state[inputBase + i] = cur[i];
                }

                state[padLane] = KeccakCore.ShakeDomainSuffix;
                state[16] = 0x8000_0000_0000_0000UL;

                KeccakCore.Permute(state);

                for (var i = 0; i < nLanes; i++)
                {
                    cur[i] = state[i];
                }
            }

            for (var i = 0; i < nLanes; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(output.Slice(i << 3, 8), cur[i]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(state);
            SecureMemoryOperations.SecureClear(cur);
            SecureMemoryOperations.SecureClear(prefix);
        }
    }

    private static void Sha256Chain(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        int start,
        int steps,
        Span<byte> output)
    {
        var n = input.Length;
        Span<byte> block = stackalloc byte[64];
        try
        {
            block.Clear();
            CompressAdrs(adrs, block[..CompressedAdrsSize]);
            input.CopyTo(block.Slice(CompressedAdrsSize, n));
            var len = CompressedAdrsSize + n;
            block[len] = 0x80;
            BinaryPrimitives.WriteUInt64BigEndian(block.Slice(56, 8), (ulong)(64 + len) << 3);

            var end = start + steps;
            for (var j = start; j < end; j++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(block.Slice(18, 4), (uint)j);
                var state = ctx.PkSeedSha256;
                Sha256CompressBlock(ref state, block);
                WriteSha256Prefix(in state, block.Slice(CompressedAdrsSize, n));
            }

            block.Slice(CompressedAdrsSize, n).CopyTo(output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(block);
        }
    }

    private static void ShakeTweak(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (input.Length <= 64 && (input.Length & 7) == 0)
        {
            // Fast single-permutation path for F, H, and PRF (pkSeed + 32B ADRS + input <= 128B < 136B rate)
            var nLanes = pkSeed.Length >> 3;
            var inLanes = input.Length >> 3;
            var inputBase = nLanes + 4;
            var padLane = inputBase + inLanes; // <= 16

            Span<ulong> state = stackalloc ulong[KeccakCore.StateLanes];
            try
            {
                for (var i = 0; i < nLanes; i++)
                {
                    state[i] = BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(i << 3, 8));
                }

                state[nLanes] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8));
                state[nLanes + 1] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8));
                state[nLanes + 2] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8));
                state[nLanes + 3] = BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(24, 8));

                for (var i = 0; i < inLanes; i++)
                {
                    state[inputBase + i] = BinaryPrimitives.ReadUInt64LittleEndian(input.Slice(i << 3, 8));
                }

                state[padLane] ^= KeccakCore.ShakeDomainSuffix;
                state[16] ^= 0x8000_0000_0000_0000UL;

                KeccakCore.Permute(state);

                var outLanes = output.Length >> 3;
                for (var i = 0; i < outLanes; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(output.Slice(i << 3, 8), state[i]);
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(state);
            }

            return;
        }

        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        try
        {
            sponge.Absorb(pkSeed);
            sponge.Absorb(adrs);
            sponge.Absorb(input);
            sponge.Squeeze(output);
        }
        finally
        {
            sponge.Clear();
        }
    }

    // Single-block fast path for SHA-256(PK.seed || 0^{64-n} || ADRS^c || input) where 22 + input.Length <= 55.
    private static void Sha256MidstateShort(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        bool clearBlock)
    {
        Span<byte> block = stackalloc byte[64];
        try
        {
            block.Clear();
            CompressAdrs(adrs, block[..CompressedAdrsSize]);
            input.CopyTo(block.Slice(CompressedAdrsSize, input.Length));
            var len = CompressedAdrsSize + input.Length;
            block[len] = 0x80;
            BinaryPrimitives.WriteUInt64BigEndian(block.Slice(56, 8), (ulong)(64 + len) << 3);

            var state = ctx.PkSeedSha256;
            Sha256CompressBlock(ref state, block);
            WriteSha256Prefix(in state, output);
            state = default;
        }
        finally
        {
            if (clearBlock)
            {
                SecureMemoryOperations.SecureClear(block);
            }
        }
    }

    private static void Sha256MidstateLong(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> compressedAdrs = stackalloc byte[CompressedAdrsSize];
        Span<byte> digest = stackalloc byte[32];
        var stream = Sha256Stream.FromMidstate(in ctx.PkSeedSha256, 64UL);
        try
        {
            CompressAdrs(adrs, compressedAdrs);
            stream.Update(compressedAdrs);
            stream.Update(input);
            stream.Final(digest);
            digest[..output.Length].CopyTo(output);
        }
        finally
        {
            stream.Clear();
            SecureMemoryOperations.SecureClear(compressedAdrs);
            SecureMemoryOperations.SecureClear(digest);
        }
    }

    // Single-block fast path for SHA-512(PK.seed || 0^{128-n} || ADRS^c || input) where 22 + input.Length <= 111.
    private static void Sha512MidstateShort(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> block = stackalloc byte[128];
        Span<byte> digest = stackalloc byte[64];
        try
        {
            block.Clear();
            CompressAdrs(adrs, block[..CompressedAdrsSize]);
            input.CopyTo(block.Slice(CompressedAdrsSize, input.Length));
            var len = CompressedAdrsSize + input.Length;
            block[len] = 0x80;
            BinaryPrimitives.WriteUInt64BigEndian(block.Slice(120, 8), (ulong)(128 + len) << 3);

            var state = ctx.PkSeedSha512;
            Sha512CompressBlock(ref state, block);

            WriteSha512Digest(in state, digest);
            digest[..output.Length].CopyTo(output);
            state = default;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(block);
            SecureMemoryOperations.SecureClear(digest);
        }
    }

    private static void Sha512MidstateLong(
        in HashContext ctx,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> compressedAdrs = stackalloc byte[CompressedAdrsSize];
        Span<byte> digest = stackalloc byte[64];
        var stream = Sha512Stream.FromMidstate(in ctx.PkSeedSha512, 128UL);
        try
        {
            CompressAdrs(adrs, compressedAdrs);
            stream.Update(compressedAdrs);
            stream.Update(input);
            stream.Final(digest);
            digest[..output.Length].CopyTo(output);
        }
        finally
        {
            stream.Clear();
            SecureMemoryOperations.SecureClear(compressedAdrs);
            SecureMemoryOperations.SecureClear(digest);
        }
    }

    private static void Mgf1Sha256(ReadOnlySpan<byte> seed, Span<byte> output)
    {
        Span<byte> counterBytes = stackalloc byte[4];
        Span<byte> digest = stackalloc byte[32];
        var offset = 0;
        var counter = 0U;
        try
        {
            while (offset < output.Length)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counterBytes, counter++);
                var sha = Sha256Stream.Create();
                try
                {
                    sha.Update(seed);
                    sha.Update(counterBytes);
                    sha.Final(digest);
                }
                finally
                {
                    sha.Clear();
                }

                var toCopy = Math.Min(32, output.Length - offset);
                digest[..toCopy].CopyTo(output.Slice(offset, toCopy));
                offset += toCopy;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(digest);
        }
    }

    private static void Mgf1Sha512(ReadOnlySpan<byte> seed, Span<byte> output)
    {
        Span<byte> counterBytes = stackalloc byte[4];
        Span<byte> digest = stackalloc byte[64];
        var offset = 0;
        var counter = 0U;
        try
        {
            while (offset < output.Length)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counterBytes, counter++);
                var sha = Sha512Stream.Create();
                try
                {
                    sha.Update(seed);
                    sha.Update(counterBytes);
                    sha.Final(digest);
                }
                finally
                {
                    sha.Clear();
                }

                var toCopy = Math.Min(64, output.Length - offset);
                digest[..toCopy].CopyTo(output.Slice(offset, toCopy));
                offset += toCopy;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(digest);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Zero-Allocation Stack SHA-256 & SHA-512 with Midstate Support (FIPS 180-4)
    // ═══════════════════════════════════════════════════════════════════════════

    private struct Sha256State
    {
        internal uint H0, H1, H2, H3, H4, H5, H6, H7;

        internal static Sha256State Initial => new()
        {
            H0 = 0x6a09e667u,
            H1 = 0xbb67ae85u,
            H2 = 0x3c6ef372u,
            H3 = 0xa54ff53au,
            H4 = 0x510e527fu,
            H5 = 0x9b05688cu,
            H6 = 0x1f83d9abu,
            H7 = 0x5be0cd19u
        };
    }

    private unsafe struct Sha256Stream
    {
        private Sha256State state;
        private ulong totalBytes;
        private int bufferPos;
        private fixed byte buffer[64];

        internal static Sha256Stream Create()
        {
            return new Sha256Stream
            {
                state = Sha256State.Initial
            };
        }

        internal static Sha256Stream FromMidstate(in Sha256State midstate, ulong initialBytes)
        {
            return new Sha256Stream
            {
                state = midstate,
                totalBytes = initialBytes
            };
        }

        internal void Update(ReadOnlySpan<byte> data)
        {
            totalBytes += (ulong)data.Length;
            var offset = 0;

            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, 64);
                if (bufferPos > 0)
                {
                    var take = Math.Min(64 - bufferPos, data.Length);
                    data[..take].CopyTo(bufSpan.Slice(bufferPos, take));
                    bufferPos += take;
                    offset += take;
                    if (bufferPos == 64)
                    {
                        Sha256CompressBlock(ref state, bufSpan);
                        bufferPos = 0;
                    }
                }

                while (data.Length - offset >= 64)
                {
                    Sha256CompressBlock(ref state, data.Slice(offset, 64));
                    offset += 64;
                }

                var remaining = data.Length - offset;
                if (remaining > 0)
                {
                    data.Slice(offset, remaining).CopyTo(bufSpan[..remaining]);
                    bufferPos = remaining;
                }
            }
        }

        internal void Final(Span<byte> destination)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, 64);
                bufSpan[bufferPos++] = 0x80;
                if (bufferPos > 56)
                {
                    bufSpan[bufferPos..].Clear();
                    Sha256CompressBlock(ref state, bufSpan);
                    bufferPos = 0;
                }

                bufSpan[bufferPos..56].Clear();
                BinaryPrimitives.WriteUInt64BigEndian(bufSpan.Slice(56, 8), totalBytes << 3);
                Sha256CompressBlock(ref state, bufSpan);
                WriteSha256Digest(in state, destination);
            }
        }

        internal void Clear()
        {
            state = default;
            totalBytes = 0;
            bufferPos = 0;
            fixed (byte* bufPtr = buffer)
            {
                SecureMemoryOperations.SecureClear(new Span<byte>(bufPtr, 64));
            }
        }
    }

    private static void Sha256CompressBlock(ref Sha256State state, ReadOnlySpan<byte> block)
    {
#if NET8_0_OR_GREATER
        if (ArmSha256.IsSupported)
        {
            Sha256CompressBlockArm(ref state, block);
            return;
        }

        ref var blockRef = ref MemoryMarshal.GetReference(block);
        var w0 = ReadUInt32BigEndianFast(ref blockRef, 0);
        var w1 = ReadUInt32BigEndianFast(ref blockRef, 4);
        var w2 = ReadUInt32BigEndianFast(ref blockRef, 8);
        var w3 = ReadUInt32BigEndianFast(ref blockRef, 12);
        var w4 = ReadUInt32BigEndianFast(ref blockRef, 16);
        var w5 = ReadUInt32BigEndianFast(ref blockRef, 20);
        var w6 = ReadUInt32BigEndianFast(ref blockRef, 24);
        var w7 = ReadUInt32BigEndianFast(ref blockRef, 28);
        var w8 = ReadUInt32BigEndianFast(ref blockRef, 32);
        var w9 = ReadUInt32BigEndianFast(ref blockRef, 36);
        var w10 = ReadUInt32BigEndianFast(ref blockRef, 40);
        var w11 = ReadUInt32BigEndianFast(ref blockRef, 44);
        var w12 = ReadUInt32BigEndianFast(ref blockRef, 48);
        var w13 = ReadUInt32BigEndianFast(ref blockRef, 52);
        var w14 = ReadUInt32BigEndianFast(ref blockRef, 56);
        var w15 = ReadUInt32BigEndianFast(ref blockRef, 60);
#else
        var w0 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(0, 4));
        var w1 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(4, 4));
        var w2 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(8, 4));
        var w3 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(12, 4));
        var w4 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(16, 4));
        var w5 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(20, 4));
        var w6 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(24, 4));
        var w7 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(28, 4));
        var w8 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(32, 4));
        var w9 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(36, 4));
        var w10 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(40, 4));
        var w11 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(44, 4));
        var w12 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(48, 4));
        var w13 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(52, 4));
        var w14 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(56, 4));
        var w15 = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(60, 4));
#endif

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        // Rounds 0..7
        Sha256Step(a, b, c, ref d, e, f, g, ref h, 0x428a2f98u, w0);
        Sha256Step(h, a, b, ref c, d, e, f, ref g, 0x71374491u, w1);
        Sha256Step(g, h, a, ref b, c, d, e, ref f, 0xb5c0fbcfu, w2);
        Sha256Step(f, g, h, ref a, b, c, d, ref e, 0xe9b5dba5u, w3);
        Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x3956c25bu, w4);
        Sha256Step(d, e, f, ref g, h, a, b, ref c, 0x59f111f1u, w5);
        Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x923f82a4u, w6);
        Sha256Step(b, c, d, ref e, f, g, h, ref a, 0xab1c5ed5u, w7);

        // Rounds 8..15
        Sha256Step(a, b, c, ref d, e, f, g, ref h, 0xd807aa98u, w8);
        Sha256Step(h, a, b, ref c, d, e, f, ref g, 0x12835b01u, w9);
        Sha256Step(g, h, a, ref b, c, d, e, ref f, 0x243185beu, w10);
        Sha256Step(f, g, h, ref a, b, c, d, ref e, 0x550c7dc3u, w11);
        Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x72be5d74u, w12);
        Sha256Step(d, e, f, ref g, h, a, b, ref c, 0x80deb1feu, w13);
        Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x9bdc06a7u, w14);
        Sha256Step(b, c, d, ref e, f, g, h, ref a, 0xc19bf174u, w15);

        // Rounds 16..23
        w0 = Sha256Schedule(w0, w1, w9, w14); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0xe49b69c1u, w0);
        w1 = Sha256Schedule(w1, w2, w10, w15); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0xefbe4786u, w1);
        w2 = Sha256Schedule(w2, w3, w11, w0); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0x0fc19dc6u, w2);
        w3 = Sha256Schedule(w3, w4, w12, w1); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0x240ca1ccu, w3);
        w4 = Sha256Schedule(w4, w5, w13, w2); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x2de92c6fu, w4);
        w5 = Sha256Schedule(w5, w6, w14, w3); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0x4a7484aau, w5);
        w6 = Sha256Schedule(w6, w7, w15, w4); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x5cb0a9dcu, w6);
        w7 = Sha256Schedule(w7, w8, w0, w5); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0x76f988dau, w7);

        // Rounds 24..31
        w8 = Sha256Schedule(w8, w9, w1, w6); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0x983e5152u, w8);
        w9 = Sha256Schedule(w9, w10, w2, w7); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0xa831c66du, w9);
        w10 = Sha256Schedule(w10, w11, w3, w8); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0xb00327c8u, w10);
        w11 = Sha256Schedule(w11, w12, w4, w9); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0xbf597fc7u, w11);
        w12 = Sha256Schedule(w12, w13, w5, w10); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0xc6e00bf3u, w12);
        w13 = Sha256Schedule(w13, w14, w6, w11); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0xd5a79147u, w13);
        w14 = Sha256Schedule(w14, w15, w7, w12); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x06ca6351u, w14);
        w15 = Sha256Schedule(w15, w0, w8, w13); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0x14292967u, w15);

        // Rounds 32..39
        w0 = Sha256Schedule(w0, w1, w9, w14); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0x27b70a85u, w0);
        w1 = Sha256Schedule(w1, w2, w10, w15); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0x2e1b2138u, w1);
        w2 = Sha256Schedule(w2, w3, w11, w0); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0x4d2c6dfcu, w2);
        w3 = Sha256Schedule(w3, w4, w12, w1); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0x53380d13u, w3);
        w4 = Sha256Schedule(w4, w5, w13, w2); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x650a7354u, w4);
        w5 = Sha256Schedule(w5, w6, w14, w3); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0x766a0abbu, w5);
        w6 = Sha256Schedule(w6, w7, w15, w4); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x81c2c92eu, w6);
        w7 = Sha256Schedule(w7, w8, w0, w5); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0x92722c85u, w7);

        // Rounds 40..47
        w8 = Sha256Schedule(w8, w9, w1, w6); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0xa2bfe8a1u, w8);
        w9 = Sha256Schedule(w9, w10, w2, w7); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0xa81a664bu, w9);
        w10 = Sha256Schedule(w10, w11, w3, w8); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0xc24b8b70u, w10);
        w11 = Sha256Schedule(w11, w12, w4, w9); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0xc76c51a3u, w11);
        w12 = Sha256Schedule(w12, w13, w5, w10); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0xd192e819u, w12);
        w13 = Sha256Schedule(w13, w14, w6, w11); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0xd6990624u, w13);
        w14 = Sha256Schedule(w14, w15, w7, w12); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0xf40e3585u, w14);
        w15 = Sha256Schedule(w15, w0, w8, w13); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0x106aa070u, w15);

        // Rounds 48..55
        w0 = Sha256Schedule(w0, w1, w9, w14); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0x19a4c116u, w0);
        w1 = Sha256Schedule(w1, w2, w10, w15); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0x1e376c08u, w1);
        w2 = Sha256Schedule(w2, w3, w11, w0); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0x2748774cu, w2);
        w3 = Sha256Schedule(w3, w4, w12, w1); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0x34b0bcb5u, w3);
        w4 = Sha256Schedule(w4, w5, w13, w2); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x391c0cb3u, w4);
        w5 = Sha256Schedule(w5, w6, w14, w3); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0x4ed8aa4au, w5);
        w6 = Sha256Schedule(w6, w7, w15, w4); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0x5b9cca4fu, w6);
        w7 = Sha256Schedule(w7, w8, w0, w5); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0x682e6ff3u, w7);

        // Rounds 56..63
        w8 = Sha256Schedule(w8, w9, w1, w6); Sha256Step(a, b, c, ref d, e, f, g, ref h, 0x748f82eeu, w8);
        w9 = Sha256Schedule(w9, w10, w2, w7); Sha256Step(h, a, b, ref c, d, e, f, ref g, 0x78a5636fu, w9);
        w10 = Sha256Schedule(w10, w11, w3, w8); Sha256Step(g, h, a, ref b, c, d, e, ref f, 0x84c87814u, w10);
        w11 = Sha256Schedule(w11, w12, w4, w9); Sha256Step(f, g, h, ref a, b, c, d, ref e, 0x8cc70208u, w11);
        w12 = Sha256Schedule(w12, w13, w5, w10); Sha256Step(e, f, g, ref h, a, b, c, ref d, 0x90befffau, w12);
        w13 = Sha256Schedule(w13, w14, w6, w11); Sha256Step(d, e, f, ref g, h, a, b, ref c, 0xa4506cebu, w13);
        w14 = Sha256Schedule(w14, w15, w7, w12); Sha256Step(c, d, e, ref f, g, h, a, ref b, 0xbef9a3f7u, w14);
        w15 = Sha256Schedule(w15, w0, w8, w13); Sha256Step(b, c, d, ref e, f, g, h, ref a, 0xc67178f2u, w15);

        state.H0 += a;
        state.H1 += b;
        state.H2 += c;
        state.H3 += d;
        state.H4 += e;
        state.H5 += f;
        state.H6 += g;
        state.H7 += h;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sha256Step(
        uint a, uint b, uint c, ref uint d, uint e, uint f, uint g, ref uint h,
        uint k, uint w)
    {
        var s1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = h + s1 + ch + k + w;
        var s0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        d += temp1;
        h = temp1 + s0 + maj;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Sha256Schedule(uint w0, uint w1, uint w9, uint w14)
    {
        var s0 = RotR32(w1, 7) ^ RotR32(w1, 18) ^ (w1 >> 3);
        var s1 = RotR32(w14, 17) ^ RotR32(w14, 19) ^ (w14 >> 10);
        return w0 + s0 + w9 + s1;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ReadUInt32BigEndianFast(ref byte source, nuint offset)
    {
        var value = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref source, offset));
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(value) : value;
    }

    private static void Sha256CompressBlockArm(ref Sha256State state, ReadOnlySpan<byte> block)
    {
        ref var blockRef = ref MemoryMarshal.GetReference(block);
        var abcdInit = Vector128.Create(state.H0, state.H1, state.H2, state.H3);
        var efghInit = Vector128.Create(state.H4, state.H5, state.H6, state.H7);
        var abcd = abcdInit;
        var efgh = efghInit;

        var msg0 = Vector128.Create(
            ReadUInt32BigEndianFast(ref blockRef, 0),
            ReadUInt32BigEndianFast(ref blockRef, 4),
            ReadUInt32BigEndianFast(ref blockRef, 8),
            ReadUInt32BigEndianFast(ref blockRef, 12));
        var msg1 = Vector128.Create(
            ReadUInt32BigEndianFast(ref blockRef, 16),
            ReadUInt32BigEndianFast(ref blockRef, 20),
            ReadUInt32BigEndianFast(ref blockRef, 24),
            ReadUInt32BigEndianFast(ref blockRef, 28));
        var msg2 = Vector128.Create(
            ReadUInt32BigEndianFast(ref blockRef, 32),
            ReadUInt32BigEndianFast(ref blockRef, 36),
            ReadUInt32BigEndianFast(ref blockRef, 40),
            ReadUInt32BigEndianFast(ref blockRef, 44));
        var msg3 = Vector128.Create(
            ReadUInt32BigEndianFast(ref blockRef, 48),
            ReadUInt32BigEndianFast(ref blockRef, 52),
            ReadUInt32BigEndianFast(ref blockRef, 56),
            ReadUInt32BigEndianFast(ref blockRef, 60));

        // Rounds 0..15
        ArmSha256Group(ref abcd, ref efgh, msg0 + Vector128.Create(0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u));
        ArmSha256Group(ref abcd, ref efgh, msg1 + Vector128.Create(0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u));
        ArmSha256Group(ref abcd, ref efgh, msg2 + Vector128.Create(0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u));
        ArmSha256Group(ref abcd, ref efgh, msg3 + Vector128.Create(0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u));

        // Rounds 16..31
        msg0 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg0, msg1), msg2, msg3);
        ArmSha256Group(ref abcd, ref efgh, msg0 + Vector128.Create(0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu));
        msg1 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg1, msg2), msg3, msg0);
        ArmSha256Group(ref abcd, ref efgh, msg1 + Vector128.Create(0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau));
        msg2 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg2, msg3), msg0, msg1);
        ArmSha256Group(ref abcd, ref efgh, msg2 + Vector128.Create(0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u));
        msg3 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg3, msg0), msg1, msg2);
        ArmSha256Group(ref abcd, ref efgh, msg3 + Vector128.Create(0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u));

        // Rounds 32..47
        msg0 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg0, msg1), msg2, msg3);
        ArmSha256Group(ref abcd, ref efgh, msg0 + Vector128.Create(0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u));
        msg1 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg1, msg2), msg3, msg0);
        ArmSha256Group(ref abcd, ref efgh, msg1 + Vector128.Create(0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u));
        msg2 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg2, msg3), msg0, msg1);
        ArmSha256Group(ref abcd, ref efgh, msg2 + Vector128.Create(0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u));
        msg3 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg3, msg0), msg1, msg2);
        ArmSha256Group(ref abcd, ref efgh, msg3 + Vector128.Create(0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u));

        // Rounds 48..63
        msg0 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg0, msg1), msg2, msg3);
        ArmSha256Group(ref abcd, ref efgh, msg0 + Vector128.Create(0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u));
        msg1 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg1, msg2), msg3, msg0);
        ArmSha256Group(ref abcd, ref efgh, msg1 + Vector128.Create(0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u));
        msg2 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg2, msg3), msg0, msg1);
        ArmSha256Group(ref abcd, ref efgh, msg2 + Vector128.Create(0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u));
        msg3 = ArmSha256.ScheduleUpdate1(ArmSha256.ScheduleUpdate0(msg3, msg0), msg1, msg2);
        ArmSha256Group(ref abcd, ref efgh, msg3 + Vector128.Create(0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u));

        abcd += abcdInit;
        efgh += efghInit;

        state.H0 = abcd.GetElement(0);
        state.H1 = abcd.GetElement(1);
        state.H2 = abcd.GetElement(2);
        state.H3 = abcd.GetElement(3);
        state.H4 = efgh.GetElement(0);
        state.H5 = efgh.GetElement(1);
        state.H6 = efgh.GetElement(2);
        state.H7 = efgh.GetElement(3);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ArmSha256Group(ref Vector128<uint> abcd, ref Vector128<uint> efgh, Vector128<uint> wk)
    {
        var prev = abcd;
        abcd = ArmSha256.HashUpdate1(abcd, efgh, wk);
        efgh = ArmSha256.HashUpdate2(efgh, prev, wk);
    }

    private static void WotsPkGenBatch8Avx2(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> skAdrs,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        var words = n >> 2; // 4, 6, or 8

        Span<byte> cPrf = stackalloc byte[CompressedAdrsSize];
        Span<byte> cHash = stackalloc byte[CompressedAdrsSize];
        Span<Vector256<uint>> w = stackalloc Vector256<uint>[16];
        CompressAdrs(skAdrs, cPrf);
        CompressAdrs(adrs, cHash);

        var w0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(0, 4)));
        var w1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(4, 4)));
        var w2Prf = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(8, 4)));
        var w2Hash = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(8, 4)));
        var w3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(12, 4)));
        var w4 = Vector256.Create(
            (uint)startChain << 16,
            (uint)(startChain + 1) << 16,
            (uint)(startChain + 2) << 16,
            (uint)(startChain + 3) << 16,
            (uint)(startChain + 4) << 16,
            (uint)(startChain + 5) << 16,
            (uint)(startChain + 6) << 16,
            (uint)(startChain + 7) << 16);
        var w15 = Vector256.Create((uint)((64 + CompressedAdrsSize + n) << 3));

        // Broadcast skSeed words
        var s0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(0, 4)));
        var s1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(4, 4)));
        var s2 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(8, 4)));
        var s3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(12, 4)));
        var s4 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(16, 4))) : Vector256<uint>.Zero;
        var s5 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(20, 4))) : Vector256<uint>.Zero;
        var s6 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(24, 4))) : Vector256<uint>.Zero;
        var s7 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(28, 4))) : Vector256<uint>.Zero;

        // PRF for all chains in parallel
        PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Prf, w3, w4, Vector256<uint>.Zero,
            s0, s1, s2, s3, s4, s5, s6, s7, words, w15,
            out var h0, out var h1, out var h2, out var h3, out var h4, out var h5, out var h6, out var h7);

        // 15 chain steps for all chains in parallel
        for (uint j = 0; j < W - 1; j++)
        {
            var lo16 = Vector256.Create(j << 16);
            PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Hash, w3, w4, lo16,
                h0, h1, h2, h3, h4, h5, h6, h7, words, w15,
                out h0, out h1, out h2, out h3, out h4, out h5, out h6, out h7);
        }

        ExtractBatch8Output(h0, h1, h2, h3, h4, h5, h6, h7, n, count, output);
    }

    private static void WotsSignBatch8Avx2(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> skAdrs,
        ReadOnlySpan<int> lengths,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        var words = n >> 2;

        Span<byte> cPrf = stackalloc byte[CompressedAdrsSize];
        Span<byte> cHash = stackalloc byte[CompressedAdrsSize];
        Span<Vector256<uint>> w = stackalloc Vector256<uint>[16];
        CompressAdrs(skAdrs, cPrf);
        CompressAdrs(adrs, cHash);

        var l0 = count > 0 ? (uint)lengths[startChain + 0] : 0U;
        var l1 = count > 1 ? (uint)lengths[startChain + 1] : 0U;
        var l2 = count > 2 ? (uint)lengths[startChain + 2] : 0U;
        var l3 = count > 3 ? (uint)lengths[startChain + 3] : 0U;
        var l4 = count > 4 ? (uint)lengths[startChain + 4] : 0U;
        var l5 = count > 5 ? (uint)lengths[startChain + 5] : 0U;
        var l6 = count > 6 ? (uint)lengths[startChain + 6] : 0U;
        var l7 = count > 7 ? (uint)lengths[startChain + 7] : 0U;
        var lenVec = Vector256.Create(l0, l1, l2, l3, l4, l5, l6, l7);
        var maxSteps = Math.Max(Math.Max(Math.Max(l0, l1), Math.Max(l2, l3)), Math.Max(Math.Max(l4, l5), Math.Max(l6, l7)));

        var w0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(0, 4)));
        var w1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(4, 4)));
        var w2Prf = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(8, 4)));
        var w2Hash = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(8, 4)));
        var w3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(12, 4)));
        var w4 = Vector256.Create(
            (uint)startChain << 16,
            (uint)(startChain + 1) << 16,
            (uint)(startChain + 2) << 16,
            (uint)(startChain + 3) << 16,
            (uint)(startChain + 4) << 16,
            (uint)(startChain + 5) << 16,
            (uint)(startChain + 6) << 16,
            (uint)(startChain + 7) << 16);
        var w15 = Vector256.Create((uint)((64 + CompressedAdrsSize + n) << 3));

        var s0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(0, 4)));
        var s1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(4, 4)));
        var s2 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(8, 4)));
        var s3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(12, 4)));
        var s4 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(16, 4))) : Vector256<uint>.Zero;
        var s5 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(20, 4))) : Vector256<uint>.Zero;
        var s6 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(24, 4))) : Vector256<uint>.Zero;
        var s7 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(28, 4))) : Vector256<uint>.Zero;

        PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Prf, w3, w4, Vector256<uint>.Zero,
            s0, s1, s2, s3, s4, s5, s6, s7, words, w15,
            out var h0, out var h1, out var h2, out var h3, out var h4, out var h5, out var h6, out var h7);

        for (uint j = 0; j < maxSteps; j++)
        {
            var lo16 = Vector256.Create(j << 16);
            PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Hash, w3, w4, lo16,
                h0, h1, h2, h3, h4, h5, h6, h7, words, w15,
                out var n0, out var n1, out var n2, out var n3, out var n4, out var n5, out var n6, out var n7);

            var active = Vector256.LessThan(Vector256.Create(j), lenVec);
            h0 = Vector256.ConditionalSelect(active, n0, h0);
            h1 = Vector256.ConditionalSelect(active, n1, h1);
            h2 = Vector256.ConditionalSelect(active, n2, h2);
            h3 = Vector256.ConditionalSelect(active, n3, h3);
            if (words >= 6)
            {
                h4 = Vector256.ConditionalSelect(active, n4, h4);
                h5 = Vector256.ConditionalSelect(active, n5, h5);
                if (words == 8)
                {
                    h6 = Vector256.ConditionalSelect(active, n6, h6);
                    h7 = Vector256.ConditionalSelect(active, n7, h7);
                }
            }
        }

        ExtractBatch8Output(h0, h1, h2, h3, h4, h5, h6, h7, n, count, output);
    }

    private static void WotsPkFromSigBatch8Avx2(
        in HashContext ctx,
        ReadOnlySpan<byte> sigSlice,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<int> lengths,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        var words = n >> 2;

        Span<byte> cHash = stackalloc byte[CompressedAdrsSize];
        Span<Vector256<uint>> w = stackalloc Vector256<uint>[16];
        CompressAdrs(adrs, cHash);

        var st0 = count > 0 ? (uint)lengths[startChain + 0] : W - 1;
        var st1 = count > 1 ? (uint)lengths[startChain + 1] : W - 1;
        var st2 = count > 2 ? (uint)lengths[startChain + 2] : W - 1;
        var st3 = count > 3 ? (uint)lengths[startChain + 3] : W - 1;
        var st4 = count > 4 ? (uint)lengths[startChain + 4] : W - 1;
        var st5 = count > 5 ? (uint)lengths[startChain + 5] : W - 1;
        var st6 = count > 6 ? (uint)lengths[startChain + 6] : W - 1;
        var st7 = count > 7 ? (uint)lengths[startChain + 7] : W - 1;
        var startVec = Vector256.Create(st0, st1, st2, st3, st4, st5, st6, st7);
        var stepsVec = Vector256.Create((uint)(W - 1)) - startVec;
        var maxSteps = (W - 1) - Math.Min(Math.Min(Math.Min(st0, st1), Math.Min(st2, st3)), Math.Min(Math.Min(st4, st5), Math.Min(st6, st7)));

        var w0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(0, 4)));
        var w1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(4, 4)));
        var w2Hash = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(8, 4)));
        var w3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cHash.Slice(12, 4)));
        var w4 = Vector256.Create(
            (uint)startChain << 16,
            (uint)(startChain + 1) << 16,
            (uint)(startChain + 2) << 16,
            (uint)(startChain + 3) << 16,
            (uint)(startChain + 4) << 16,
            (uint)(startChain + 5) << 16,
            (uint)(startChain + 6) << 16,
            (uint)(startChain + 7) << 16);
        var w15 = Vector256.Create((uint)((64 + CompressedAdrsSize + n) << 3));

        var h0 = LoadBatch8Word(sigSlice, n, count, 0);
        var h1 = LoadBatch8Word(sigSlice, n, count, 4);
        var h2 = LoadBatch8Word(sigSlice, n, count, 8);
        var h3 = LoadBatch8Word(sigSlice, n, count, 12);
        var h4 = words >= 6 ? LoadBatch8Word(sigSlice, n, count, 16) : Vector256<uint>.Zero;
        var h5 = words >= 6 ? LoadBatch8Word(sigSlice, n, count, 20) : Vector256<uint>.Zero;
        var h6 = words == 8 ? LoadBatch8Word(sigSlice, n, count, 24) : Vector256<uint>.Zero;
        var h7 = words == 8 ? LoadBatch8Word(sigSlice, n, count, 28) : Vector256<uint>.Zero;

        for (uint step = 0; step < maxSteps; step++)
        {
            var stepVec = Vector256.Create(step);
            var lo16 = Vector256.ShiftLeft(startVec + stepVec, 16);
            PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Hash, w3, w4, lo16,
                h0, h1, h2, h3, h4, h5, h6, h7, words, w15,
                out var n0, out var n1, out var n2, out var n3, out var n4, out var n5, out var n6, out var n7);

            var active = Vector256.LessThan(stepVec, stepsVec);
            h0 = Vector256.ConditionalSelect(active, n0, h0);
            h1 = Vector256.ConditionalSelect(active, n1, h1);
            h2 = Vector256.ConditionalSelect(active, n2, h2);
            h3 = Vector256.ConditionalSelect(active, n3, h3);
            if (words >= 6)
            {
                h4 = Vector256.ConditionalSelect(active, n4, h4);
                h5 = Vector256.ConditionalSelect(active, n5, h5);
                if (words == 8)
                {
                    h6 = Vector256.ConditionalSelect(active, n6, h6);
                    h7 = Vector256.ConditionalSelect(active, n7, h7);
                }
            }
        }

        ExtractBatch8Output(h0, h1, h2, h3, h4, h5, h6, h7, n, count, output);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> LoadBatch8Word(ReadOnlySpan<byte> input, int n, int count, int wordByteOffset) =>
        Vector256.Create(
            count > 0 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice(wordByteOffset, 4)) : 0U,
            count > 1 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice(n + wordByteOffset, 4)) : 0U,
            count > 2 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((2 * n) + wordByteOffset, 4)) : 0U,
            count > 3 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((3 * n) + wordByteOffset, 4)) : 0U,
            count > 4 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((4 * n) + wordByteOffset, 4)) : 0U,
            count > 5 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((5 * n) + wordByteOffset, 4)) : 0U,
            count > 6 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((6 * n) + wordByteOffset, 4)) : 0U,
            count > 7 ? BinaryPrimitives.ReadUInt32BigEndian(input.Slice((7 * n) + wordByteOffset, 4)) : 0U);

    private static void ForsNodeHeight3Avx2(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        uint nodeIndex,
        Span<byte> adrs,
        Span<byte> output)
    {
        var n = ctx.Params.N;
        var words = n >> 2;
        var baseLeaf = nodeIndex << 3;

        Span<byte> skAdrs = stackalloc byte[AdrsSize];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsTypeForsPrf);
        SetKeyPairAddress(skAdrs, GetKeyPairAddress(adrs));
        SetTreeHeight(adrs, 0);

        Span<byte> cPrf = stackalloc byte[CompressedAdrsSize];
        Span<byte> cTree = stackalloc byte[CompressedAdrsSize];
        Span<Vector256<uint>> w = stackalloc Vector256<uint>[16];
        CompressAdrs(skAdrs, cPrf);
        CompressAdrs(adrs, cTree);

        var w0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(0, 4)));
        var w1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(4, 4)));
        var w2Prf = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(8, 4)));
        var w2Tree = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cTree.Slice(8, 4)));
        var w3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(cPrf.Slice(12, 4)));
        var w4 = Vector256.Create(
            (baseLeaf + 0U) >> 16,
            (baseLeaf + 1U) >> 16,
            (baseLeaf + 2U) >> 16,
            (baseLeaf + 3U) >> 16,
            (baseLeaf + 4U) >> 16,
            (baseLeaf + 5U) >> 16,
            (baseLeaf + 6U) >> 16,
            (baseLeaf + 7U) >> 16);
        var lo16 = Vector256.Create(
            (baseLeaf + 0U) << 16,
            (baseLeaf + 1U) << 16,
            (baseLeaf + 2U) << 16,
            (baseLeaf + 3U) << 16,
            (baseLeaf + 4U) << 16,
            (baseLeaf + 5U) << 16,
            (baseLeaf + 6U) << 16,
            (baseLeaf + 7U) << 16);
        var w15 = Vector256.Create((uint)((64 + CompressedAdrsSize + n) << 3));

        var s0 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(0, 4)));
        var s1 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(4, 4)));
        var s2 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(8, 4)));
        var s3 = Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(12, 4)));
        var s4 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(16, 4))) : Vector256<uint>.Zero;
        var s5 = words >= 6 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(20, 4))) : Vector256<uint>.Zero;
        var s6 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(24, 4))) : Vector256<uint>.Zero;
        var s7 = words == 8 ? Vector256.Create(BinaryPrimitives.ReadUInt32BigEndian(skSeed.Slice(28, 4))) : Vector256<uint>.Zero;

        // 8 FORS PRF secret values in parallel
        PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Prf, w3, w4, lo16,
            s0, s1, s2, s3, s4, s5, s6, s7, words, w15,
            out var h0, out var h1, out var h2, out var h3, out var h4, out var h5, out var h6, out var h7);

        // 8 FORS leaf hashes F in parallel
        PackAndCompress8(in ctx.PkSeedSha256, w, w0, w1, w2Tree, w3, w4, lo16,
            h0, h1, h2, h3, h4, h5, h6, h7, words, w15,
            out h0, out h1, out h2, out h3, out h4, out h5, out h6, out h7);

        Span<byte> leaves = stackalloc byte[8 * MaxN];
        var leavesSlice = leaves[..(8 * n)];
        ExtractBatch8Output(h0, h1, h2, h3, h4, h5, h6, h7, n, 8, leavesSlice);

        Span<byte> level1 = stackalloc byte[4 * MaxN];
        var level1Slice = level1[..(4 * n)];
        Span<byte> level2 = stackalloc byte[2 * MaxN];
        var level2Slice = level2[..(2 * n)];

        // 4 height-1 nodes
        SetTreeHeight(adrs, 1);
        for (uint i = 0; i < 4; i++)
        {
            SetTreeIndex(adrs, (nodeIndex << 2) + i);
            ComputeH(in ctx, adrs, leavesSlice.Slice((int)i * 2 * n, 2 * n), level1Slice.Slice((int)i * n, n));
        }

        // 2 height-2 nodes
        SetTreeHeight(adrs, 2);
        for (uint i = 0; i < 2; i++)
        {
            SetTreeIndex(adrs, (nodeIndex << 1) + i);
            ComputeH(in ctx, adrs, level1Slice.Slice((int)i * 2 * n, 2 * n), level2Slice.Slice((int)i * n, n));
        }

        // 1 height-3 root
        SetTreeHeight(adrs, 3);
        SetTreeIndex(adrs, nodeIndex);
        ComputeH(in ctx, adrs, level2Slice, output[..n]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PackAndCompress8(
        in Sha256State midstate,
        Span<Vector256<uint>> w,
        Vector256<uint> w0,
        Vector256<uint> w1,
        Vector256<uint> w2,
        Vector256<uint> w3,
        Vector256<uint> w4,
        Vector256<uint> lo16,
        Vector256<uint> in0,
        Vector256<uint> in1,
        Vector256<uint> in2,
        Vector256<uint> in3,
        Vector256<uint> in4,
        Vector256<uint> in5,
        Vector256<uint> in6,
        Vector256<uint> in7,
        int words,
        Vector256<uint> w15,
        out Vector256<uint> h0,
        out Vector256<uint> h1,
        out Vector256<uint> h2,
        out Vector256<uint> h3,
        out Vector256<uint> h4,
        out Vector256<uint> h5,
        out Vector256<uint> h6,
        out Vector256<uint> h7)
    {
        var pad = Vector256.Create(0x8000u);
        ref var wRef = ref MemoryMarshal.GetReference(w);
        Unsafe.Add(ref wRef, 0) = w0;
        Unsafe.Add(ref wRef, 1) = w1;
        Unsafe.Add(ref wRef, 2) = w2;
        Unsafe.Add(ref wRef, 3) = w3;
        Unsafe.Add(ref wRef, 4) = w4;
        Unsafe.Add(ref wRef, 5) = lo16 | Vector256.ShiftRightLogical(in0, 16);
        Unsafe.Add(ref wRef, 6) = Vector256.ShiftLeft(in0, 16) | Vector256.ShiftRightLogical(in1, 16);
        Unsafe.Add(ref wRef, 7) = Vector256.ShiftLeft(in1, 16) | Vector256.ShiftRightLogical(in2, 16);
        Unsafe.Add(ref wRef, 8) = Vector256.ShiftLeft(in2, 16) | Vector256.ShiftRightLogical(in3, 16);
        if (words == 4)
        {
            Unsafe.Add(ref wRef, 9) = Vector256.ShiftLeft(in3, 16) | pad;
            Unsafe.Add(ref wRef, 10) = Vector256<uint>.Zero;
            Unsafe.Add(ref wRef, 11) = Vector256<uint>.Zero;
            Unsafe.Add(ref wRef, 12) = Vector256<uint>.Zero;
            Unsafe.Add(ref wRef, 13) = Vector256<uint>.Zero;
        }
        else if (words == 6)
        {
            Unsafe.Add(ref wRef, 9) = Vector256.ShiftLeft(in3, 16) | Vector256.ShiftRightLogical(in4, 16);
            Unsafe.Add(ref wRef, 10) = Vector256.ShiftLeft(in4, 16) | Vector256.ShiftRightLogical(in5, 16);
            Unsafe.Add(ref wRef, 11) = Vector256.ShiftLeft(in5, 16) | pad;
            Unsafe.Add(ref wRef, 12) = Vector256<uint>.Zero;
            Unsafe.Add(ref wRef, 13) = Vector256<uint>.Zero;
        }
        else
        {
            Unsafe.Add(ref wRef, 9) = Vector256.ShiftLeft(in3, 16) | Vector256.ShiftRightLogical(in4, 16);
            Unsafe.Add(ref wRef, 10) = Vector256.ShiftLeft(in4, 16) | Vector256.ShiftRightLogical(in5, 16);
            Unsafe.Add(ref wRef, 11) = Vector256.ShiftLeft(in5, 16) | Vector256.ShiftRightLogical(in6, 16);
            Unsafe.Add(ref wRef, 12) = Vector256.ShiftLeft(in6, 16) | Vector256.ShiftRightLogical(in7, 16);
            Unsafe.Add(ref wRef, 13) = Vector256.ShiftLeft(in7, 16) | pad;
        }

        Unsafe.Add(ref wRef, 14) = Vector256<uint>.Zero;
        Unsafe.Add(ref wRef, 15) = w15;

        Sha256CompressBlock8(in midstate, w, out h0, out h1, out h2, out h3, out h4, out h5, out h6, out h7);
    }

    private static void ExtractBatch8Output(
        Vector256<uint> h0, Vector256<uint> h1, Vector256<uint> h2, Vector256<uint> h3,
        Vector256<uint> h4, Vector256<uint> h5, Vector256<uint> h6, Vector256<uint> h7,
        int n,
        int count,
        Span<byte> output)
    {
        for (var lane = 0; lane < count; lane++)
        {
            var dest = output.Slice(lane * n, n);
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(0, 4), h0.GetElement(lane));
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(4, 4), h1.GetElement(lane));
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(8, 4), h2.GetElement(lane));
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(12, 4), h3.GetElement(lane));
            if (n >= 24)
            {
                BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(16, 4), h4.GetElement(lane));
                BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(20, 4), h5.GetElement(lane));
                if (n >= 32)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(24, 4), h6.GetElement(lane));
                    BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(28, 4), h7.GetElement(lane));
                }
            }
        }
    }

    private static void Sha256CompressBlock8(
        in Sha256State midstate,
        Span<Vector256<uint>> w,
        out Vector256<uint> h0, out Vector256<uint> h1, out Vector256<uint> h2, out Vector256<uint> h3,
        out Vector256<uint> h4, out Vector256<uint> h5, out Vector256<uint> h6, out Vector256<uint> h7)
    {
        ref var wRef = ref MemoryMarshal.GetReference(w);

        var a = Vector256.Create(midstate.H0);
        var b = Vector256.Create(midstate.H1);
        var c = Vector256.Create(midstate.H2);
        var d = Vector256.Create(midstate.H3);
        var e = Vector256.Create(midstate.H4);
        var f = Vector256.Create(midstate.H5);
        var g = Vector256.Create(midstate.H6);
        var h = Vector256.Create(midstate.H7);

        // Rounds 0..15
        Sha256Step8(a, b, c, ref d, e, f, g, ref h, 0x428a2f98u, Unsafe.Add(ref wRef, 0));
        Sha256Step8(h, a, b, ref c, d, e, f, ref g, 0x71374491u, Unsafe.Add(ref wRef, 1));
        Sha256Step8(g, h, a, ref b, c, d, e, ref f, 0xb5c0fbcfu, Unsafe.Add(ref wRef, 2));
        Sha256Step8(f, g, h, ref a, b, c, d, ref e, 0xe9b5dba5u, Unsafe.Add(ref wRef, 3));
        Sha256Step8(e, f, g, ref h, a, b, c, ref d, 0x3956c25bu, Unsafe.Add(ref wRef, 4));
        Sha256Step8(d, e, f, ref g, h, a, b, ref c, 0x59f111f1u, Unsafe.Add(ref wRef, 5));
        Sha256Step8(c, d, e, ref f, g, h, a, ref b, 0x923f82a4u, Unsafe.Add(ref wRef, 6));
        Sha256Step8(b, c, d, ref e, f, g, h, ref a, 0xab1c5ed5u, Unsafe.Add(ref wRef, 7));
        Sha256Step8(a, b, c, ref d, e, f, g, ref h, 0xd807aa98u, Unsafe.Add(ref wRef, 8));
        Sha256Step8(h, a, b, ref c, d, e, f, ref g, 0x12835b01u, Unsafe.Add(ref wRef, 9));
        Sha256Step8(g, h, a, ref b, c, d, e, ref f, 0x243185beu, Unsafe.Add(ref wRef, 10));
        Sha256Step8(f, g, h, ref a, b, c, d, ref e, 0x550c7dc3u, Unsafe.Add(ref wRef, 11));
        Sha256Step8(e, f, g, ref h, a, b, c, ref d, 0x72be5d74u, Unsafe.Add(ref wRef, 12));
        Sha256Step8(d, e, f, ref g, h, a, b, ref c, 0x80deb1feu, Unsafe.Add(ref wRef, 13));
        Sha256Step8(c, d, e, ref f, g, h, a, ref b, 0x9bdc06a7u, Unsafe.Add(ref wRef, 14));
        Sha256Step8(b, c, d, ref e, f, g, h, ref a, 0xc19bf174u, Unsafe.Add(ref wRef, 15));

        // Rounds 16..31
        Sha256SchedStep8(ref wRef, 0, 1, 9, 14, a, b, c, ref d, e, f, g, ref h, 0xe49b69c1u);
        Sha256SchedStep8(ref wRef, 1, 2, 10, 15, h, a, b, ref c, d, e, f, ref g, 0xefbe4786u);
        Sha256SchedStep8(ref wRef, 2, 3, 11, 0, g, h, a, ref b, c, d, e, ref f, 0x0fc19dc6u);
        Sha256SchedStep8(ref wRef, 3, 4, 12, 1, f, g, h, ref a, b, c, d, ref e, 0x240ca1ccu);
        Sha256SchedStep8(ref wRef, 4, 5, 13, 2, e, f, g, ref h, a, b, c, ref d, 0x2de92c6fu);
        Sha256SchedStep8(ref wRef, 5, 6, 14, 3, d, e, f, ref g, h, a, b, ref c, 0x4a7484aau);
        Sha256SchedStep8(ref wRef, 6, 7, 15, 4, c, d, e, ref f, g, h, a, ref b, 0x5cb0a9dcu);
        Sha256SchedStep8(ref wRef, 7, 8, 0, 5, b, c, d, ref e, f, g, h, ref a, 0x76f988dau);
        Sha256SchedStep8(ref wRef, 8, 9, 1, 6, a, b, c, ref d, e, f, g, ref h, 0x983e5152u);
        Sha256SchedStep8(ref wRef, 9, 10, 2, 7, h, a, b, ref c, d, e, f, ref g, 0xa831c66du);
        Sha256SchedStep8(ref wRef, 10, 11, 3, 8, g, h, a, ref b, c, d, e, ref f, 0xb00327c8u);
        Sha256SchedStep8(ref wRef, 11, 12, 4, 9, f, g, h, ref a, b, c, d, ref e, 0xbf597fc7u);
        Sha256SchedStep8(ref wRef, 12, 13, 5, 10, e, f, g, ref h, a, b, c, ref d, 0xc6e00bf3u);
        Sha256SchedStep8(ref wRef, 13, 14, 6, 11, d, e, f, ref g, h, a, b, ref c, 0xd5a79147u);
        Sha256SchedStep8(ref wRef, 14, 15, 7, 12, c, d, e, ref f, g, h, a, ref b, 0x06ca6351u);
        Sha256SchedStep8(ref wRef, 15, 0, 8, 13, b, c, d, ref e, f, g, h, ref a, 0x14292967u);

        // Rounds 32..47
        Sha256SchedStep8(ref wRef, 0, 1, 9, 14, a, b, c, ref d, e, f, g, ref h, 0x27b70a85u);
        Sha256SchedStep8(ref wRef, 1, 2, 10, 15, h, a, b, ref c, d, e, f, ref g, 0x2e1b2138u);
        Sha256SchedStep8(ref wRef, 2, 3, 11, 0, g, h, a, ref b, c, d, e, ref f, 0x4d2c6dfcu);
        Sha256SchedStep8(ref wRef, 3, 4, 12, 1, f, g, h, ref a, b, c, d, ref e, 0x53380d13u);
        Sha256SchedStep8(ref wRef, 4, 5, 13, 2, e, f, g, ref h, a, b, c, ref d, 0x650a7354u);
        Sha256SchedStep8(ref wRef, 5, 6, 14, 3, d, e, f, ref g, h, a, b, ref c, 0x766a0abbu);
        Sha256SchedStep8(ref wRef, 6, 7, 15, 4, c, d, e, ref f, g, h, a, ref b, 0x81c2c92eu);
        Sha256SchedStep8(ref wRef, 7, 8, 0, 5, b, c, d, ref e, f, g, h, ref a, 0x92722c85u);
        Sha256SchedStep8(ref wRef, 8, 9, 1, 6, a, b, c, ref d, e, f, g, ref h, 0xa2bfe8a1u);
        Sha256SchedStep8(ref wRef, 9, 10, 2, 7, h, a, b, ref c, d, e, f, ref g, 0xa81a664bu);
        Sha256SchedStep8(ref wRef, 10, 11, 3, 8, g, h, a, ref b, c, d, e, ref f, 0xc24b8b70u);
        Sha256SchedStep8(ref wRef, 11, 12, 4, 9, f, g, h, ref a, b, c, d, ref e, 0xc76c51a3u);
        Sha256SchedStep8(ref wRef, 12, 13, 5, 10, e, f, g, ref h, a, b, c, ref d, 0xd192e819u);
        Sha256SchedStep8(ref wRef, 13, 14, 6, 11, d, e, f, ref g, h, a, b, ref c, 0xd6990624u);
        Sha256SchedStep8(ref wRef, 14, 15, 7, 12, c, d, e, ref f, g, h, a, ref b, 0xf40e3585u);
        Sha256SchedStep8(ref wRef, 15, 0, 8, 13, b, c, d, ref e, f, g, h, ref a, 0x106aa070u);

        // Rounds 48..63
        Sha256SchedStep8(ref wRef, 0, 1, 9, 14, a, b, c, ref d, e, f, g, ref h, 0x19a4c116u);
        Sha256SchedStep8(ref wRef, 1, 2, 10, 15, h, a, b, ref c, d, e, f, ref g, 0x1e376c08u);
        Sha256SchedStep8(ref wRef, 2, 3, 11, 0, g, h, a, ref b, c, d, e, ref f, 0x2748774cu);
        Sha256SchedStep8(ref wRef, 3, 4, 12, 1, f, g, h, ref a, b, c, d, ref e, 0x34b0bcb5u);
        Sha256SchedStep8(ref wRef, 4, 5, 13, 2, e, f, g, ref h, a, b, c, ref d, 0x391c0cb3u);
        Sha256SchedStep8(ref wRef, 5, 6, 14, 3, d, e, f, ref g, h, a, b, ref c, 0x4ed8aa4au);
        Sha256SchedStep8(ref wRef, 6, 7, 15, 4, c, d, e, ref f, g, h, a, ref b, 0x5b9cca4fu);
        Sha256SchedStep8(ref wRef, 7, 8, 0, 5, b, c, d, ref e, f, g, h, ref a, 0x682e6ff3u);
        Sha256SchedStep8(ref wRef, 8, 9, 1, 6, a, b, c, ref d, e, f, g, ref h, 0x748f82eeu);
        Sha256SchedStep8(ref wRef, 9, 10, 2, 7, h, a, b, ref c, d, e, f, ref g, 0x78a5636fu);
        Sha256SchedStep8(ref wRef, 10, 11, 3, 8, g, h, a, ref b, c, d, e, ref f, 0x84c87814u);
        Sha256SchedStep8(ref wRef, 11, 12, 4, 9, f, g, h, ref a, b, c, d, ref e, 0x8cc70208u);
        Sha256SchedStep8(ref wRef, 12, 13, 5, 10, e, f, g, ref h, a, b, c, ref d, 0x90befffau);
        Sha256SchedStep8(ref wRef, 13, 14, 6, 11, d, e, f, ref g, h, a, b, ref c, 0xa4506cebu);
        Sha256SchedStep8(ref wRef, 14, 15, 7, 12, c, d, e, ref f, g, h, a, ref b, 0xbef9a3f7u);
        Sha256SchedStep8(ref wRef, 15, 0, 8, 13, b, c, d, ref e, f, g, h, ref a, 0xc67178f2u);

        h0 = Vector256.Create(midstate.H0) + a;
        h1 = Vector256.Create(midstate.H1) + b;
        h2 = Vector256.Create(midstate.H2) + c;
        h3 = Vector256.Create(midstate.H3) + d;
        h4 = Vector256.Create(midstate.H4) + e;
        h5 = Vector256.Create(midstate.H5) + f;
        h6 = Vector256.Create(midstate.H6) + g;
        h7 = Vector256.Create(midstate.H7) + h;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sha256SchedStep8(
        ref Vector256<uint> wRef, int i0, int i1, int i9, int i14,
        Vector256<uint> a, Vector256<uint> b, Vector256<uint> c, ref Vector256<uint> d,
        Vector256<uint> e, Vector256<uint> f, Vector256<uint> g, ref Vector256<uint> h,
        uint k)
    {
        var wt = Sha256Schedule8(
            Unsafe.Add(ref wRef, i0),
            Unsafe.Add(ref wRef, i1),
            Unsafe.Add(ref wRef, i9),
            Unsafe.Add(ref wRef, i14));
        Unsafe.Add(ref wRef, i0) = wt;
        Sha256Step8(a, b, c, ref d, e, f, g, ref h, k, wt);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sha256Step8(
        Vector256<uint> a, Vector256<uint> b, Vector256<uint> c, ref Vector256<uint> d,
        Vector256<uint> e, Vector256<uint> f, Vector256<uint> g, ref Vector256<uint> h,
        uint k, Vector256<uint> w)
    {
        var s1 = RotR32Vec256(e, 6) ^ RotR32Vec256(e, 11) ^ RotR32Vec256(e, 25);
        var ch = (e & f) ^ Avx2.AndNot(e, g);
        var temp1 = h + s1 + ch + Vector256.Create(k) + w;
        var s0 = RotR32Vec256(a, 2) ^ RotR32Vec256(a, 13) ^ RotR32Vec256(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        d += temp1;
        h = temp1 + s0 + maj;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> Sha256Schedule8(
        Vector256<uint> w0, Vector256<uint> w1, Vector256<uint> w9, Vector256<uint> w14)
    {
        var s0 = RotR32Vec256(w1, 7) ^ RotR32Vec256(w1, 18) ^ Vector256.ShiftRightLogical(w1, 3);
        var s1 = RotR32Vec256(w14, 17) ^ RotR32Vec256(w14, 19) ^ Vector256.ShiftRightLogical(w14, 10);
        return w0 + s0 + w9 + s1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> RotR32Vec256(Vector256<uint> value, int bits) =>
        Vector256.ShiftRightLogical(value, bits) | Vector256.ShiftLeft(value, 32 - bits);

    private static void WotsPkGenBatch4ShakeAvx2(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> skAdrs,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = pkSeed.Length;
        var nLanes = n >> 3; // 2, 3, or 4
        var adrsBase = nLanes;
        var inputBase = nLanes + 4;
        var padLane = inputBase + nLanes;

        Span<Vector256<ulong>> state = stackalloc Vector256<ulong>[KeccakCore.StateLanes];
        var adrs0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8)));
        var adrs1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8)));
        var adrs2Prf = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skAdrs.Slice(16, 8)));
        var adrs2Hash = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8)));
        ulong ch0 = BinaryPrimitives.ReverseEndianness((uint)startChain);
        ulong ch1 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 1));
        ulong ch2 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 2));
        ulong ch3 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 3));
        var chainLow = Vector256.Create(ch0, ch1, ch2, ch3);

        var p0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(0, 8)));
        var p1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(8, 8)));
        var p2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var p3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var h0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(0, 8)));
        var h1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(8, 8)));
        var h2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var h3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var suffix = Vector256.Create((ulong)KeccakCore.ShakeDomainSuffix);
        var endBit = Vector256.Create(0x8000_0000_0000_0000UL);

        try
        {
            // 4x PRF in parallel
            PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                p0, p1, p2, p3, adrs0, adrs1, adrs2Prf, chainLow,
                h0, h1, h2, h3, suffix, endBit);
            h0 = state[0];
            h1 = state[1];
            h2 = nLanes >= 3 ? state[2] : Vector256<ulong>.Zero;
            h3 = nLanes == 4 ? state[3] : Vector256<ulong>.Zero;

            // 15 chain steps for all 4 chains in parallel
            for (uint j = 0; j < W - 1; j++)
            {
                var adrs3 = chainLow | Vector256.Create((ulong)BinaryPrimitives.ReverseEndianness(j) << 32);
                PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                    p0, p1, p2, p3, adrs0, adrs1, adrs2Hash, adrs3,
                    h0, h1, h2, h3, suffix, endBit);
                h0 = state[0];
                h1 = state[1];
                h2 = nLanes >= 3 ? state[2] : Vector256<ulong>.Zero;
                h3 = nLanes == 4 ? state[3] : Vector256<ulong>.Zero;
            }

            ExtractBatch4ShakeOutput(h0, h1, h2, h3, nLanes, n, count, output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(state));
        }
    }

    private static void WotsSignBatch4ShakeAvx2(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<byte> skAdrs,
        ReadOnlySpan<int> lengths,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = pkSeed.Length;
        var nLanes = n >> 3;
        var adrsBase = nLanes;
        var inputBase = nLanes + 4;
        var padLane = inputBase + nLanes;

        var l0 = count > 0 ? (ulong)lengths[startChain] : 0UL;
        var l1 = count > 1 ? (ulong)lengths[startChain + 1] : 0UL;
        var l2 = count > 2 ? (ulong)lengths[startChain + 2] : 0UL;
        var l3 = count > 3 ? (ulong)lengths[startChain + 3] : 0UL;
        var lenVec = Vector256.Create((long)l0, (long)l1, (long)l2, (long)l3);
        var maxSteps = Math.Max(Math.Max(l0, l1), Math.Max(l2, l3));

        Span<Vector256<ulong>> state = stackalloc Vector256<ulong>[KeccakCore.StateLanes];
        var adrs0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8)));
        var adrs1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8)));
        var adrs2Prf = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skAdrs.Slice(16, 8)));
        var adrs2Hash = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8)));
        ulong ch0 = BinaryPrimitives.ReverseEndianness((uint)startChain);
        ulong ch1 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 1));
        ulong ch2 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 2));
        ulong ch3 = BinaryPrimitives.ReverseEndianness((uint)(startChain + 3));
        var chainLow = Vector256.Create(ch0, ch1, ch2, ch3);

        var p0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(0, 8)));
        var p1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(8, 8)));
        var p2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var p3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var h0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(0, 8)));
        var h1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(8, 8)));
        var h2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var h3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var suffix = Vector256.Create((ulong)KeccakCore.ShakeDomainSuffix);
        var endBit = Vector256.Create(0x8000_0000_0000_0000UL);

        try
        {
            PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                p0, p1, p2, p3, adrs0, adrs1, adrs2Prf, chainLow,
                h0, h1, h2, h3, suffix, endBit);
            h0 = state[0];
            h1 = state[1];
            h2 = nLanes >= 3 ? state[2] : Vector256<ulong>.Zero;
            h3 = nLanes == 4 ? state[3] : Vector256<ulong>.Zero;

            for (uint j = 0; j < maxSteps; j++)
            {
                var adrs3 = chainLow | Vector256.Create((ulong)BinaryPrimitives.ReverseEndianness(j) << 32);
                PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                    p0, p1, p2, p3, adrs0, adrs1, adrs2Hash, adrs3,
                    h0, h1, h2, h3, suffix, endBit);

                var active = Vector256.LessThan(Vector256.Create((long)j), lenVec).AsUInt64();
                h0 = Vector256.ConditionalSelect(active, state[0], h0);
                h1 = Vector256.ConditionalSelect(active, state[1], h1);
                if (nLanes >= 3)
                {
                    h2 = Vector256.ConditionalSelect(active, state[2], h2);
                    if (nLanes == 4)
                    {
                        h3 = Vector256.ConditionalSelect(active, state[3], h3);
                    }
                }
            }

            ExtractBatch4ShakeOutput(h0, h1, h2, h3, nLanes, n, count, output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(state));
        }
    }

    private static void WotsPkFromSigBatch4ShakeAvx2(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> sigSlice,
        ReadOnlySpan<byte> adrs,
        ReadOnlySpan<int> lengths,
        int startChain,
        int count,
        Span<byte> output)
    {
        var n = pkSeed.Length;
        var nLanes = n >> 3;
        var adrsBase = nLanes;
        var inputBase = nLanes + 4;
        var padLane = inputBase + nLanes;

        var st0 = count > 0 ? (uint)lengths[startChain] : W - 1;
        var st1 = count > 1 ? (uint)lengths[startChain + 1] : W - 1;
        var st2 = count > 2 ? (uint)lengths[startChain + 2] : W - 1;
        var st3 = count > 3 ? (uint)lengths[startChain + 3] : W - 1;
        var stepsVec = Vector256.Create(W - 1L - st0, W - 1L - st1, W - 1L - st2, W - 1L - st3);
        var maxSteps = (W - 1) - Math.Min(Math.Min(st0, st1), Math.Min(st2, st3));

        Span<Vector256<ulong>> state = stackalloc Vector256<ulong>[KeccakCore.StateLanes];
        var adrs0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8)));
        var adrs1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8)));
        var adrs2Hash = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8)));
        var c0 = (ulong)BinaryPrimitives.ReverseEndianness((uint)startChain);
        var c1 = (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 1));
        var c2 = (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 2));
        var c3 = (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 3));

        var p0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(0, 8)));
        var p1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(8, 8)));
        var p2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var p3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var h0 = LoadBatch4ShakeLane(sigSlice, n, count, 0);
        var h1 = LoadBatch4ShakeLane(sigSlice, n, count, 8);
        var h2 = nLanes >= 3 ? LoadBatch4ShakeLane(sigSlice, n, count, 16) : Vector256<ulong>.Zero;
        var h3 = nLanes == 4 ? LoadBatch4ShakeLane(sigSlice, n, count, 24) : Vector256<ulong>.Zero;

        var suffix = Vector256.Create((ulong)KeccakCore.ShakeDomainSuffix);
        var endBit = Vector256.Create(0x8000_0000_0000_0000UL);

        try
        {
            for (uint step = 0; step < maxSteps; step++)
            {
                var adrs3 = Vector256.Create(
                    c0 | ((ulong)BinaryPrimitives.ReverseEndianness(st0 + step) << 32),
                    c1 | ((ulong)BinaryPrimitives.ReverseEndianness(st1 + step) << 32),
                    c2 | ((ulong)BinaryPrimitives.ReverseEndianness(st2 + step) << 32),
                    c3 | ((ulong)BinaryPrimitives.ReverseEndianness(st3 + step) << 32));
                PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                    p0, p1, p2, p3, adrs0, adrs1, adrs2Hash, adrs3,
                    h0, h1, h2, h3, suffix, endBit);

                var active = Vector256.LessThan(Vector256.Create((long)step), stepsVec).AsUInt64();
                h0 = Vector256.ConditionalSelect(active, state[0], h0);
                h1 = Vector256.ConditionalSelect(active, state[1], h1);
                if (nLanes >= 3)
                {
                    h2 = Vector256.ConditionalSelect(active, state[2], h2);
                    if (nLanes == 4)
                    {
                        h3 = Vector256.ConditionalSelect(active, state[3], h3);
                    }
                }
            }

            ExtractBatch4ShakeOutput(h0, h1, h2, h3, nLanes, n, count, output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(state));
        }
    }

    private static void ForsNodeHeight2ShakeAvx2(
        in HashContext ctx,
        ReadOnlySpan<byte> skSeed,
        uint nodeIndex,
        Span<byte> adrs,
        Span<byte> output)
    {
        var pkSeed = ctx.PkSeed;
        var n = pkSeed.Length;
        var nLanes = n >> 3;
        var adrsBase = nLanes;
        var inputBase = nLanes + 4;
        var padLane = inputBase + nLanes;
        var baseLeaf = nodeIndex << 2;

        Span<byte> skAdrs = stackalloc byte[AdrsSize];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsTypeForsPrf);
        SetKeyPairAddress(skAdrs, GetKeyPairAddress(adrs));
        SetTreeHeight(adrs, 0);

        Span<Vector256<ulong>> state = stackalloc Vector256<ulong>[KeccakCore.StateLanes];
        var adrs0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(0, 8)));
        var adrs1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(8, 8)));
        var adrs2Prf = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skAdrs.Slice(16, 8)));
        var adrs2Tree = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(adrs.Slice(16, 8)));
        var adrs3 = Vector256.Create(
            (ulong)BinaryPrimitives.ReverseEndianness(baseLeaf + 0U) << 32,
            (ulong)BinaryPrimitives.ReverseEndianness(baseLeaf + 1U) << 32,
            (ulong)BinaryPrimitives.ReverseEndianness(baseLeaf + 2U) << 32,
            (ulong)BinaryPrimitives.ReverseEndianness(baseLeaf + 3U) << 32);

        var p0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(0, 8)));
        var p1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(8, 8)));
        var p2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var p3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(pkSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var s0 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(0, 8)));
        var s1 = Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(8, 8)));
        var s2 = nLanes >= 3 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(16, 8))) : Vector256<ulong>.Zero;
        var s3 = nLanes == 4 ? Vector256.Create(BinaryPrimitives.ReadUInt64LittleEndian(skSeed.Slice(24, 8))) : Vector256<ulong>.Zero;

        var suffix = Vector256.Create((ulong)KeccakCore.ShakeDomainSuffix);
        var endBit = Vector256.Create(0x8000_0000_0000_0000UL);

        Span<byte> leaves = stackalloc byte[4 * MaxN];
        var leavesSlice = leaves[..(4 * n)];
        Span<byte> level1 = stackalloc byte[2 * MaxN];
        var level1Slice = level1[..(2 * n)];

        try
        {
            // 4x FORS PRF in parallel
            PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                p0, p1, p2, p3, adrs0, adrs1, adrs2Prf, adrs3,
                s0, s1, s2, s3, suffix, endBit);
            var h0 = state[0];
            var h1 = state[1];
            var h2 = nLanes >= 3 ? state[2] : Vector256<ulong>.Zero;
            var h3 = nLanes == 4 ? state[3] : Vector256<ulong>.Zero;

            // 4x FORS leaf F in parallel
            PackAndPermute4Shake(state, nLanes, adrsBase, inputBase, padLane,
                p0, p1, p2, p3, adrs0, adrs1, adrs2Tree, adrs3,
                h0, h1, h2, h3, suffix, endBit);
            ExtractBatch4ShakeOutput(
                state[0],
                state[1],
                nLanes >= 3 ? state[2] : Vector256<ulong>.Zero,
                nLanes == 4 ? state[3] : Vector256<ulong>.Zero,
                nLanes, n, 4, leavesSlice);

            SetTreeHeight(adrs, 1);
            SetTreeIndex(adrs, nodeIndex << 1);
            ComputeH(in ctx, adrs, leavesSlice[..(2 * n)], level1Slice[..n]);
            SetTreeIndex(adrs, (nodeIndex << 1) + 1U);
            ComputeH(in ctx, adrs, leavesSlice.Slice(2 * n, 2 * n), level1Slice.Slice(n, n));

            SetTreeHeight(adrs, 2);
            SetTreeIndex(adrs, nodeIndex);
            ComputeH(in ctx, adrs, level1Slice, output[..n]);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(state));
            SecureMemoryOperations.SecureClear(leavesSlice);
            SecureMemoryOperations.SecureClear(level1Slice);
            SecureMemoryOperations.SecureClear(skAdrs);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PackAndPermute4Shake(
        Span<Vector256<ulong>> state,
        int nLanes, int adrsBase, int inputBase, int padLane,
        Vector256<ulong> p0, Vector256<ulong> p1, Vector256<ulong> p2, Vector256<ulong> p3,
        Vector256<ulong> adrs0, Vector256<ulong> adrs1, Vector256<ulong> adrs2, Vector256<ulong> adrs3,
        Vector256<ulong> h0, Vector256<ulong> h1, Vector256<ulong> h2, Vector256<ulong> h3,
        Vector256<ulong> suffix, Vector256<ulong> endBit)
    {
        state.Clear();
        state[0] = p0;
        state[1] = p1;
        if (nLanes >= 3)
        {
            state[2] = p2;
            if (nLanes == 4)
            {
                state[3] = p3;
            }
        }

        state[adrsBase] = adrs0;
        state[adrsBase + 1] = adrs1;
        state[adrsBase + 2] = adrs2;
        state[adrsBase + 3] = adrs3;

        state[inputBase] = h0;
        state[inputBase + 1] = h1;
        if (nLanes >= 3)
        {
            state[inputBase + 2] = h2;
            if (nLanes == 4)
            {
                state[inputBase + 3] = h3;
            }
        }

        state[padLane] = suffix;
        state[16] = endBit;

        KeccakCore.Permute4Avx2(state);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> LoadBatch4ShakeLane(ReadOnlySpan<byte> input, int n, int count, int laneByteOffset) =>
        Vector256.Create(
            count > 0 ? BinaryPrimitives.ReadUInt64LittleEndian(input.Slice(laneByteOffset, 8)) : 0UL,
            count > 1 ? BinaryPrimitives.ReadUInt64LittleEndian(input.Slice(n + laneByteOffset, 8)) : 0UL,
            count > 2 ? BinaryPrimitives.ReadUInt64LittleEndian(input.Slice((2 * n) + laneByteOffset, 8)) : 0UL,
            count > 3 ? BinaryPrimitives.ReadUInt64LittleEndian(input.Slice((3 * n) + laneByteOffset, 8)) : 0UL);

    private static void ExtractBatch4ShakeOutput(
        Vector256<ulong> h0, Vector256<ulong> h1, Vector256<ulong> h2, Vector256<ulong> h3,
        int nLanes, int n, int count, Span<byte> output)
    {
        for (var lane = 0; lane < count; lane++)
        {
            var dest = output.Slice(lane * n, n);
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(0, 8), h0.GetElement(lane));
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(8, 8), h1.GetElement(lane));
            if (nLanes >= 3)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(16, 8), h2.GetElement(lane));
                if (nLanes == 4)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(24, 8), h3.GetElement(lane));
                }
            }
        }
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteSha256Prefix(in Sha256State state, Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(0, 4), state.H0);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), state.H1);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8, 4), state.H2);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(12, 4), state.H3);
        if (destination.Length >= 24)
        {
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(16, 4), state.H4);
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(20, 4), state.H5);
            if (destination.Length >= 32)
            {
                BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(24, 4), state.H6);
                BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(28, 4), state.H7);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteSha256Digest(in Sha256State state, Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(0, 4), state.H0);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), state.H1);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8, 4), state.H2);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(12, 4), state.H3);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(16, 4), state.H4);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(20, 4), state.H5);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(24, 4), state.H6);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(28, 4), state.H7);
    }

    private struct Sha512State
    {
        internal ulong H0, H1, H2, H3, H4, H5, H6, H7;

        internal static Sha512State Initial => new()
        {
            H0 = 0x6a09e667f3bcc908UL,
            H1 = 0xbb67ae8584caa73bUL,
            H2 = 0x3c6ef372fe94f82bUL,
            H3 = 0xa54ff53a5f1d36f1UL,
            H4 = 0x510e527fade682d1UL,
            H5 = 0x9b05688c2b3e6c1fUL,
            H6 = 0x1f83d9abfb41bd6bUL,
            H7 = 0x5be0cd19137e2179UL
        };
    }

    private unsafe struct Sha512Stream
    {
        private Sha512State state;
        private ulong totalBytes;
        private int bufferPos;
        private fixed byte buffer[128];

        internal static Sha512Stream Create()
        {
            return new Sha512Stream
            {
                state = Sha512State.Initial
            };
        }

        internal static Sha512Stream FromMidstate(in Sha512State midstate, ulong initialBytes)
        {
            return new Sha512Stream
            {
                state = midstate,
                totalBytes = initialBytes
            };
        }

        internal void Update(ReadOnlySpan<byte> data)
        {
            totalBytes += (ulong)data.Length;
            var offset = 0;

            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, 128);
                if (bufferPos > 0)
                {
                    var take = Math.Min(128 - bufferPos, data.Length);
                    data[..take].CopyTo(bufSpan.Slice(bufferPos, take));
                    bufferPos += take;
                    offset += take;
                    if (bufferPos == 128)
                    {
                        Sha512CompressBlock(ref state, bufSpan);
                        bufferPos = 0;
                    }
                }

                while (data.Length - offset >= 128)
                {
                    Sha512CompressBlock(ref state, data.Slice(offset, 128));
                    offset += 128;
                }

                var remaining = data.Length - offset;
                if (remaining > 0)
                {
                    data.Slice(offset, remaining).CopyTo(bufSpan[..remaining]);
                    bufferPos = remaining;
                }
            }
        }

        internal void Final(Span<byte> destination)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, 128);
                bufSpan[bufferPos++] = 0x80;
                if (bufferPos > 112)
                {
                    bufSpan[bufferPos..].Clear();
                    Sha512CompressBlock(ref state, bufSpan);
                    bufferPos = 0;
                }

                bufSpan[bufferPos..112].Clear();
                BinaryPrimitives.WriteUInt64BigEndian(bufSpan.Slice(112, 8), totalBytes >> 61);
                BinaryPrimitives.WriteUInt64BigEndian(bufSpan.Slice(120, 8), totalBytes << 3);
                Sha512CompressBlock(ref state, bufSpan);
                WriteSha512Digest(in state, destination);
            }
        }

        internal void Clear()
        {
            state = default;
            totalBytes = 0;
            bufferPos = 0;
            fixed (byte* bufPtr = buffer)
            {
                SecureMemoryOperations.SecureClear(new Span<byte>(bufPtr, 128));
            }
        }
    }

    private static void Sha512CompressBlock(ref Sha512State state, ReadOnlySpan<byte> block)
    {
#if NET8_0_OR_GREATER
        ref var blockRef = ref MemoryMarshal.GetReference(block);
        var w0 = ReadUInt64BigEndianFast(ref blockRef, 0);
        var w1 = ReadUInt64BigEndianFast(ref blockRef, 8);
        var w2 = ReadUInt64BigEndianFast(ref blockRef, 16);
        var w3 = ReadUInt64BigEndianFast(ref blockRef, 24);
        var w4 = ReadUInt64BigEndianFast(ref blockRef, 32);
        var w5 = ReadUInt64BigEndianFast(ref blockRef, 40);
        var w6 = ReadUInt64BigEndianFast(ref blockRef, 48);
        var w7 = ReadUInt64BigEndianFast(ref blockRef, 56);
        var w8 = ReadUInt64BigEndianFast(ref blockRef, 64);
        var w9 = ReadUInt64BigEndianFast(ref blockRef, 72);
        var w10 = ReadUInt64BigEndianFast(ref blockRef, 80);
        var w11 = ReadUInt64BigEndianFast(ref blockRef, 88);
        var w12 = ReadUInt64BigEndianFast(ref blockRef, 96);
        var w13 = ReadUInt64BigEndianFast(ref blockRef, 104);
        var w14 = ReadUInt64BigEndianFast(ref blockRef, 112);
        var w15 = ReadUInt64BigEndianFast(ref blockRef, 120);
#else
        var w0 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(0, 8));
        var w1 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(8, 8));
        var w2 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(16, 8));
        var w3 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(24, 8));
        var w4 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(32, 8));
        var w5 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(40, 8));
        var w6 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(48, 8));
        var w7 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(56, 8));
        var w8 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(64, 8));
        var w9 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(72, 8));
        var w10 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(80, 8));
        var w11 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(88, 8));
        var w12 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(96, 8));
        var w13 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(104, 8));
        var w14 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(112, 8));
        var w15 = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(120, 8));
#endif

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        // Rounds 0..15
        Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x428a2f98d728ae22UL, w0);
        Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x7137449123ef65cdUL, w1);
        Sha512Step(g, h, a, ref b, c, d, e, ref f, 0xb5c0fbcfec4d3b2fUL, w2);
        Sha512Step(f, g, h, ref a, b, c, d, ref e, 0xe9b5dba58189dbbcUL, w3);
        Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x3956c25bf348b538UL, w4);
        Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x59f111f1b605d019UL, w5);
        Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x923f82a4af194f9bUL, w6);
        Sha512Step(b, c, d, ref e, f, g, h, ref a, 0xab1c5ed5da6d8118UL, w7);
        Sha512Step(a, b, c, ref d, e, f, g, ref h, 0xd807aa98a3030242UL, w8);
        Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x12835b0145706fbeUL, w9);
        Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x243185be4ee4b28cUL, w10);
        Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x550c7dc3d5ffb4e2UL, w11);
        Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x72be5d74f27b896fUL, w12);
        Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x80deb1fe3b1696b1UL, w13);
        Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x9bdc06a725c71235UL, w14);
        Sha512Step(b, c, d, ref e, f, g, h, ref a, 0xc19bf174cf692694UL, w15);

        // Rounds 16..31
        w0 = Sha512Schedule(w0, w1, w9, w14); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0xe49b69c19ef14ad2UL, w0);
        w1 = Sha512Schedule(w1, w2, w10, w15); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0xefbe4786384f25e3UL, w1);
        w2 = Sha512Schedule(w2, w3, w11, w0); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x0fc19dc68b8cd5b5UL, w2);
        w3 = Sha512Schedule(w3, w4, w12, w1); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x240ca1cc77ac9c65UL, w3);
        w4 = Sha512Schedule(w4, w5, w13, w2); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x2de92c6f592b0275UL, w4);
        w5 = Sha512Schedule(w5, w6, w14, w3); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x4a7484aa6ea6e483UL, w5);
        w6 = Sha512Schedule(w6, w7, w15, w4); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x5cb0a9dcbd41fbd4UL, w6);
        w7 = Sha512Schedule(w7, w8, w0, w5); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x76f988da831153b5UL, w7);
        w8 = Sha512Schedule(w8, w9, w1, w6); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x983e5152ee66dfabUL, w8);
        w9 = Sha512Schedule(w9, w10, w2, w7); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0xa831c66d2db43210UL, w9);
        w10 = Sha512Schedule(w10, w11, w3, w8); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0xb00327c898fb213fUL, w10);
        w11 = Sha512Schedule(w11, w12, w4, w9); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0xbf597fc7beef0ee4UL, w11);
        w12 = Sha512Schedule(w12, w13, w5, w10); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0xc6e00bf33da88fc2UL, w12);
        w13 = Sha512Schedule(w13, w14, w6, w11); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0xd5a79147930aa725UL, w13);
        w14 = Sha512Schedule(w14, w15, w7, w12); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x06ca6351e003826fUL, w14);
        w15 = Sha512Schedule(w15, w0, w8, w13); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x142929670a0e6e70UL, w15);

        // Rounds 32..47
        w0 = Sha512Schedule(w0, w1, w9, w14); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x27b70a8546d22ffcUL, w0);
        w1 = Sha512Schedule(w1, w2, w10, w15); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x2e1b21385c26c926UL, w1);
        w2 = Sha512Schedule(w2, w3, w11, w0); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x4d2c6dfc5ac42aedUL, w2);
        w3 = Sha512Schedule(w3, w4, w12, w1); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x53380d139d95b3dfUL, w3);
        w4 = Sha512Schedule(w4, w5, w13, w2); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x650a73548baf63deUL, w4);
        w5 = Sha512Schedule(w5, w6, w14, w3); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x766a0abb3c77b2a8UL, w5);
        w6 = Sha512Schedule(w6, w7, w15, w4); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x81c2c92e47edaee6UL, w6);
        w7 = Sha512Schedule(w7, w8, w0, w5); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x92722c851482353bUL, w7);
        w8 = Sha512Schedule(w8, w9, w1, w6); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0xa2bfe8a14cf10364UL, w8);
        w9 = Sha512Schedule(w9, w10, w2, w7); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0xa81a664bbc423001UL, w9);
        w10 = Sha512Schedule(w10, w11, w3, w8); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0xc24b8b70d0f89791UL, w10);
        w11 = Sha512Schedule(w11, w12, w4, w9); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0xc76c51a30654be30UL, w11);
        w12 = Sha512Schedule(w12, w13, w5, w10); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0xd192e819d6ef5218UL, w12);
        w13 = Sha512Schedule(w13, w14, w6, w11); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0xd69906245565a910UL, w13);
        w14 = Sha512Schedule(w14, w15, w7, w12); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0xf40e35855771202aUL, w14);
        w15 = Sha512Schedule(w15, w0, w8, w13); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x106aa07032bbd1b8UL, w15);

        // Rounds 48..63
        w0 = Sha512Schedule(w0, w1, w9, w14); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x19a4c116b8d2d0c8UL, w0);
        w1 = Sha512Schedule(w1, w2, w10, w15); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x1e376c085141ab53UL, w1);
        w2 = Sha512Schedule(w2, w3, w11, w0); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x2748774cdf8eeb99UL, w2);
        w3 = Sha512Schedule(w3, w4, w12, w1); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x34b0bcb5e19b48a8UL, w3);
        w4 = Sha512Schedule(w4, w5, w13, w2); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x391c0cb3c5c95a63UL, w4);
        w5 = Sha512Schedule(w5, w6, w14, w3); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x4ed8aa4ae3418acbUL, w5);
        w6 = Sha512Schedule(w6, w7, w15, w4); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x5b9cca4f7763e373UL, w6);
        w7 = Sha512Schedule(w7, w8, w0, w5); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x682e6ff3d6b2b8a3UL, w7);
        w8 = Sha512Schedule(w8, w9, w1, w6); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x748f82ee5defb2fcUL, w8);
        w9 = Sha512Schedule(w9, w10, w2, w7); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x78a5636f43172f60UL, w9);
        w10 = Sha512Schedule(w10, w11, w3, w8); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x84c87814a1f0ab72UL, w10);
        w11 = Sha512Schedule(w11, w12, w4, w9); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x8cc702081a6439ecUL, w11);
        w12 = Sha512Schedule(w12, w13, w5, w10); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x90befffa23631e28UL, w12);
        w13 = Sha512Schedule(w13, w14, w6, w11); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0xa4506cebde82bde9UL, w13);
        w14 = Sha512Schedule(w14, w15, w7, w12); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0xbef9a3f7b2c67915UL, w14);
        w15 = Sha512Schedule(w15, w0, w8, w13); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0xc67178f2e372532bUL, w15);

        // Rounds 64..79
        w0 = Sha512Schedule(w0, w1, w9, w14); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0xca273eceea26619cUL, w0);
        w1 = Sha512Schedule(w1, w2, w10, w15); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0xd186b8c721c0c207UL, w1);
        w2 = Sha512Schedule(w2, w3, w11, w0); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0xeada7dd6cde0eb1eUL, w2);
        w3 = Sha512Schedule(w3, w4, w12, w1); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0xf57d4f7fee6ed178UL, w3);
        w4 = Sha512Schedule(w4, w5, w13, w2); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x06f067aa72176fbaUL, w4);
        w5 = Sha512Schedule(w5, w6, w14, w3); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x0a637dc5a2c898a6UL, w5);
        w6 = Sha512Schedule(w6, w7, w15, w4); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x113f9804bef90daeUL, w6);
        w7 = Sha512Schedule(w7, w8, w0, w5); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x1b710b35131c471bUL, w7);
        w8 = Sha512Schedule(w8, w9, w1, w6); Sha512Step(a, b, c, ref d, e, f, g, ref h, 0x28db77f523047d84UL, w8);
        w9 = Sha512Schedule(w9, w10, w2, w7); Sha512Step(h, a, b, ref c, d, e, f, ref g, 0x32caab7b40c72493UL, w9);
        w10 = Sha512Schedule(w10, w11, w3, w8); Sha512Step(g, h, a, ref b, c, d, e, ref f, 0x3c9ebe0a15c9bebcUL, w10);
        w11 = Sha512Schedule(w11, w12, w4, w9); Sha512Step(f, g, h, ref a, b, c, d, ref e, 0x431d67c49c100d4cUL, w11);
        w12 = Sha512Schedule(w12, w13, w5, w10); Sha512Step(e, f, g, ref h, a, b, c, ref d, 0x4cc5d4becb3e42b6UL, w12);
        w13 = Sha512Schedule(w13, w14, w6, w11); Sha512Step(d, e, f, ref g, h, a, b, ref c, 0x597f299cfc657e2aUL, w13);
        w14 = Sha512Schedule(w14, w15, w7, w12); Sha512Step(c, d, e, ref f, g, h, a, ref b, 0x5fcb6fab3ad6faecUL, w14);
        w15 = Sha512Schedule(w15, w0, w8, w13); Sha512Step(b, c, d, ref e, f, g, h, ref a, 0x6c44198c4a475817UL, w15);

        state.H0 += a;
        state.H1 += b;
        state.H2 += c;
        state.H3 += d;
        state.H4 += e;
        state.H5 += f;
        state.H6 += g;
        state.H7 += h;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sha512Step(
        ulong a, ulong b, ulong c, ref ulong d, ulong e, ulong f, ulong g, ref ulong h,
        ulong k, ulong w)
    {
        var s1 = RotR64(e, 14) ^ RotR64(e, 18) ^ RotR64(e, 41);
        var ch = (e & f) ^ (~e & g);
        var temp1 = h + s1 + ch + k + w;
        var s0 = RotR64(a, 28) ^ RotR64(a, 34) ^ RotR64(a, 39);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        d += temp1;
        h = temp1 + s0 + maj;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Sha512Schedule(ulong w0, ulong w1, ulong w9, ulong w14)
    {
        var s0 = RotR64(w1, 1) ^ RotR64(w1, 8) ^ (w1 >> 7);
        var s1 = RotR64(w14, 19) ^ RotR64(w14, 61) ^ (w14 >> 6);
        return w0 + s0 + w9 + s1;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64BigEndianFast(ref byte source, nuint offset)
    {
        var value = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref source, offset));
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(value) : value;
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteSha512Digest(in Sha512State state, Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(0, 8), state.H0);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(8, 8), state.H1);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(16, 8), state.H2);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(24, 8), state.H3);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(32, 8), state.H4);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(40, 8), state.H5);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(48, 8), state.H6);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(56, 8), state.H7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotR32(uint value, int bits) =>
#if NET8_0_OR_GREATER
        System.Numerics.BitOperations.RotateRight(value, bits);
#else
        (value >> bits) | (value << (32 - bits));
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong RotR64(ulong value, int bits) =>
#if NET8_0_OR_GREATER
        System.Numerics.BitOperations.RotateRight(value, bits);
#else
        (value >> bits) | (value << (64 - bits));
#endif
}
