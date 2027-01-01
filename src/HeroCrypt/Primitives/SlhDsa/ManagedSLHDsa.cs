using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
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

    // SHA-256 round constants (FIPS 180-4)
    private static readonly uint[] Sha256K =
    [
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    ];

    // SHA-512 round constants (FIPS 180-4)
    private static readonly ulong[] Sha512K =
    [
        0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
        0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
        0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
        0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
        0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
        0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
        0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
        0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
        0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
        0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
        0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
        0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
        0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
        0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
        0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
        0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
        0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
        0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
        0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
        0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
    ];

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
            for (var i = 0; i < len; i++)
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
            for (var i = 0; i < len; i++)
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
            for (var i = 0; i < len; i++)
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
        internal int PrefixBlockLen;
        internal uint[]? Sha256W;
        internal ulong[]? Sha512W;
#if NET8_0_OR_GREATER
        internal IncrementalHash? ReusableHash;
#endif

        internal readonly Span<byte> WotsScratch => ScratchPool.AsSpan(0, WotsScratchLen);

        internal readonly ReadOnlySpan<byte> PrefixBlock => ScratchPool.AsSpan(WotsScratchLen, PrefixBlockLen);

        internal static HashContext Create(Parameters p, ReadOnlySpan<byte> pkSeed)
        {
            var wotsLen = p.WotsLen * p.N;
            var prefixLen = p.IsShake ? 0 : (p.UseSha512 ? 128 : 64);
            var totalScratch = wotsLen + prefixLen;
            var scratch = ArrayPool<byte>.Shared.Rent(totalScratch);

            var ctx = new HashContext
            {
                Params = p,
                PkSeed = pkSeed,
                ScratchPool = scratch,
                WotsScratchLen = wotsLen,
                PrefixBlockLen = prefixLen
            };

            if (!p.IsShake)
            {
                ctx.Sha256W = ArrayPool<uint>.Shared.Rent(64);

                // Precompute 64-byte SHA-256 midstate for PK.seed || toByte(0, 64 - n)
                Span<byte> block64 = stackalloc byte[64];
                block64.Clear();
                pkSeed.CopyTo(block64);
                ctx.PkSeedSha256 = Sha256State.Initial;
                Sha256CompressBlock(ref ctx.PkSeedSha256, block64, ctx.Sha256W.AsSpan(0, 64));

                if (p.UseSha512)
                {
                    ctx.Sha512W = ArrayPool<ulong>.Shared.Rent(80);

                    // Precompute 128-byte SHA-512 midstate for PK.seed || toByte(0, 128 - n)
                    var prefixSpan = scratch.AsSpan(wotsLen, 128);
                    prefixSpan.Clear();
                    pkSeed.CopyTo(prefixSpan);
                    ctx.PkSeedSha512 = Sha512State.Initial;
                    Sha512CompressBlock(ref ctx.PkSeedSha512, prefixSpan, ctx.Sha512W.AsSpan(0, 80));
                }
                else
                {
                    block64.CopyTo(scratch.AsSpan(wotsLen, 64));
                }

                SecureMemoryOperations.SecureClear(block64);

#if NET8_0_OR_GREATER
                ctx.ReusableHash = IncrementalHash.CreateHash(
                    p.UseSha512 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256);
#endif
            }

            return ctx;
        }

        internal void Clear()
        {
            PkSeedSha256 = default;
            PkSeedSha512 = default;

#if NET8_0_OR_GREATER
            ReusableHash?.Dispose();
            ReusableHash = null;
#endif

            if (ScratchPool != null)
            {
                SecureMemoryOperations.SecureClear(ScratchPool.AsSpan(0, WotsScratchLen + PrefixBlockLen));
                ArrayPool<byte>.Shared.Return(ScratchPool);
                ScratchPool = null;
            }

            if (Sha256W != null)
            {
                SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(Sha256W.AsSpan(0, 64)));
                ArrayPool<uint>.Shared.Return(Sha256W);
                Sha256W = null;
            }

            if (Sha512W != null)
            {
                SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(Sha512W.AsSpan(0, 80)));
                ArrayPool<ulong>.Shared.Return(Sha512W);
                Sha512W = null;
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
        Sha256MidstateShort(in ctx, adrs, skSeed, output[..p.N]);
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
        Sha256MidstateShort(in ctx, adrs, input, output[..p.N]);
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
            Sha256MidstateShort(in ctx, adrs, input, output[..p.N]);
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

#if NET8_0_OR_GREATER
        if (ctx.ReusableHash != null)
        {
            var blockSize = p.UseSha512 ? 128 : 64;
            var hashSize = p.UseSha512 ? 64 : 32;
            Span<byte> keyPad = stackalloc byte[blockSize];
            Span<byte> innerHash = stackalloc byte[hashSize];
            Span<byte> outerHash = stackalloc byte[hashSize];
            try
            {
                keyPad.Clear();
                skPrf.CopyTo(keyPad);
                for (var i = 0; i < blockSize; i++)
                {
                    keyPad[i] ^= 0x36;
                }

                var hasher = ctx.ReusableHash;
                hasher.AppendData(keyPad);
                hasher.AppendData(optRand);
                hasher.AppendData(domainPrefix);
                hasher.AppendData(context);
                hasher.AppendData(message);
                hasher.TryGetHashAndReset(innerHash, out _);

                for (var i = 0; i < blockSize; i++)
                {
                    keyPad[i] ^= 0x36 ^ 0x5C;
                }

                hasher.AppendData(keyPad);
                hasher.AppendData(innerHash);
                hasher.TryGetHashAndReset(outerHash, out _);

                outerHash[..n].CopyTo(output[..n]);
                return;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(keyPad);
                SecureMemoryOperations.SecureClear(innerHash);
                SecureMemoryOperations.SecureClear(outerHash);
            }
        }
#endif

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

#if NET8_0_OR_GREATER
        if (ctx.ReusableHash != null)
        {
            var hashSize = p.UseSha512 ? 64 : 32;
            Span<byte> innerDigest = stackalloc byte[hashSize];
            Span<byte> mgfSeed = stackalloc byte[(2 * MaxN) + 64];
            var seedLen = (2 * n) + hashSize;
            var seedSlice = mgfSeed[..seedLen];
            try
            {
                var hasher = ctx.ReusableHash;
                hasher.AppendData(r);
                hasher.AppendData(ctx.PkSeed);
                hasher.AppendData(pkRoot);
                hasher.AppendData(domainPrefix);
                hasher.AppendData(context);
                hasher.AppendData(message);
                hasher.TryGetHashAndReset(innerDigest, out _);

                r.CopyTo(seedSlice[..n]);
                ctx.PkSeed.CopyTo(seedSlice.Slice(n, n));
                innerDigest.CopyTo(seedSlice.Slice(2 * n, hashSize));
                Mgf1Incremental(hasher, hashSize, seedSlice, output[..p.M]);
                return;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(innerDigest);
                SecureMemoryOperations.SecureClear(seedSlice);
            }
        }
#endif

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
        var w = ctx.Sha256W.AsSpan(0, 64);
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
                Sha256CompressBlock(ref state, block, w);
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
        Span<byte> output)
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
            Sha256CompressBlock(ref state, block, ctx.Sha256W.AsSpan(0, 64));
            WriteSha256Prefix(in state, output);
            state = default;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(block);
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
#if NET8_0_OR_GREATER
        if (ctx.ReusableHash != null)
        {
            try
            {
                CompressAdrs(adrs, compressedAdrs);
                var hasher = ctx.ReusableHash;
                hasher.AppendData(ctx.PrefixBlock);
                hasher.AppendData(compressedAdrs);
                hasher.AppendData(input);
                hasher.TryGetHashAndReset(digest, out _);
                digest[..output.Length].CopyTo(output);
                return;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(compressedAdrs);
                SecureMemoryOperations.SecureClear(digest);
            }
        }
#endif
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
            Sha512CompressBlock(ref state, block, ctx.Sha512W.AsSpan(0, 80));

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
#if NET8_0_OR_GREATER
        if (ctx.ReusableHash != null)
        {
            try
            {
                CompressAdrs(adrs, compressedAdrs);
                var hasher = ctx.ReusableHash;
                hasher.AppendData(ctx.PrefixBlock);
                hasher.AppendData(compressedAdrs);
                hasher.AppendData(input);
                hasher.TryGetHashAndReset(digest, out _);
                digest[..output.Length].CopyTo(output);
                return;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(compressedAdrs);
                SecureMemoryOperations.SecureClear(digest);
            }
        }
#endif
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

#if NET8_0_OR_GREATER
    private static void Mgf1Incremental(IncrementalHash hasher, int hashSize, ReadOnlySpan<byte> seed, Span<byte> output)
    {
        Span<byte> counterBytes = stackalloc byte[4];
        Span<byte> digest = stackalloc byte[hashSize];
        var offset = 0;
        var counter = 0U;
        try
        {
            while (offset < output.Length)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counterBytes, counter++);
                hasher.AppendData(seed);
                hasher.AppendData(counterBytes);
                hasher.TryGetHashAndReset(digest, out _);

                var toCopy = Math.Min(hashSize, output.Length - offset);
                digest[..toCopy].CopyTo(output.Slice(offset, toCopy));
                offset += toCopy;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(digest);
        }
    }
#endif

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
        Span<uint> w = stackalloc uint[64];
        try
        {
            Sha256CompressBlock(ref state, block, w);
        }
        finally
        {
            w.Clear();
        }
    }

    private static void Sha256CompressBlock(ref Sha256State state, ReadOnlySpan<byte> block, Span<uint> w)
    {
#if NET8_0_OR_GREATER
        ref var wRef = ref MemoryMarshal.GetReference(w);
        for (var i = 0; i < 16; i++)
        {
            Unsafe.Add(ref wRef, i) = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i << 2, 4));
        }

        for (var i = 16; i < 64; i++)
        {
            var w15 = Unsafe.Add(ref wRef, i - 15);
            var w2 = Unsafe.Add(ref wRef, i - 2);
            var s0 = RotR32(w15, 7) ^ RotR32(w15, 18) ^ (w15 >> 3);
            var s1 = RotR32(w2, 17) ^ RotR32(w2, 19) ^ (w2 >> 10);
            Unsafe.Add(ref wRef, i) = Unsafe.Add(ref wRef, i - 16) + s0 + Unsafe.Add(ref wRef, i - 7) + s1;
        }

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        ref var kRef = ref MemoryMarshal.GetReference(Sha256K.AsSpan());
        for (var i = 0; i < 64; i++)
        {
            var s1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
            var ch = (e & f) ^ (~e & g);
            var temp1 = h + s1 + ch + Unsafe.Add(ref kRef, i) + Unsafe.Add(ref wRef, i);
            var s0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
            var maj = (a & b) ^ (a & c) ^ (b & c);
            var temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
#else
        for (var i = 0; i < 16; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i << 2, 4));
        }

        for (var i = 16; i < 64; i++)
        {
            var w15 = w[i - 15];
            var w2 = w[i - 2];
            var s0 = RotR32(w15, 7) ^ RotR32(w15, 18) ^ (w15 >> 3);
            var s1 = RotR32(w2, 17) ^ RotR32(w2, 19) ^ (w2 >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        var k = Sha256K;
        for (var i = 0; i < 64; i++)
        {
            var s1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
            var ch = (e & f) ^ (~e & g);
            var temp1 = h + s1 + ch + k[i] + w[i];
            var s0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
            var maj = (a & b) ^ (a & c) ^ (b & c);
            var temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
#endif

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
        Span<ulong> w = stackalloc ulong[80];
        try
        {
            Sha512CompressBlock(ref state, block, w);
        }
        finally
        {
            w.Clear();
        }
    }

    private static void Sha512CompressBlock(ref Sha512State state, ReadOnlySpan<byte> block, Span<ulong> w)
    {
#if NET8_0_OR_GREATER
        ref var wRef = ref MemoryMarshal.GetReference(w);
        for (var i = 0; i < 16; i++)
        {
            Unsafe.Add(ref wRef, i) = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(i << 3, 8));
        }

        for (var i = 16; i < 80; i++)
        {
            var w15 = Unsafe.Add(ref wRef, i - 15);
            var w2 = Unsafe.Add(ref wRef, i - 2);
            var s0 = RotR64(w15, 1) ^ RotR64(w15, 8) ^ (w15 >> 7);
            var s1 = RotR64(w2, 19) ^ RotR64(w2, 61) ^ (w2 >> 6);
            Unsafe.Add(ref wRef, i) = Unsafe.Add(ref wRef, i - 16) + s0 + Unsafe.Add(ref wRef, i - 7) + s1;
        }

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        ref var kRef = ref MemoryMarshal.GetReference(Sha512K.AsSpan());
        for (var i = 0; i < 80; i++)
        {
            var s1 = RotR64(e, 14) ^ RotR64(e, 18) ^ RotR64(e, 41);
            var ch = (e & f) ^ (~e & g);
            var temp1 = h + s1 + ch + Unsafe.Add(ref kRef, i) + Unsafe.Add(ref wRef, i);
            var s0 = RotR64(a, 28) ^ RotR64(a, 34) ^ RotR64(a, 39);
            var maj = (a & b) ^ (a & c) ^ (b & c);
            var temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
#else
        for (var i = 0; i < 16; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(i << 3, 8));
        }

        for (var i = 16; i < 80; i++)
        {
            var w15 = w[i - 15];
            var w2 = w[i - 2];
            var s0 = RotR64(w15, 1) ^ RotR64(w15, 8) ^ (w15 >> 7);
            var s1 = RotR64(w2, 19) ^ RotR64(w2, 61) ^ (w2 >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        var a = state.H0;
        var b = state.H1;
        var c = state.H2;
        var d = state.H3;
        var e = state.H4;
        var f = state.H5;
        var g = state.H6;
        var h = state.H7;

        var k = Sha512K;
        for (var i = 0; i < 80; i++)
        {
            var s1 = RotR64(e, 14) ^ RotR64(e, 18) ^ RotR64(e, 41);
            var ch = (e & f) ^ (~e & g);
            var temp1 = h + s1 + ch + k[i] + w[i];
            var s0 = RotR64(a, 28) ^ RotR64(a, 34) ^ RotR64(a, 39);
            var maj = (a & b) ^ (a & c) ^ (b & c);
            var temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
#endif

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
