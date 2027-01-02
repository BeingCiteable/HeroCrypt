using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;
#endif
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.MLDsa;

/// <summary>
/// Pure-managed NIST FIPS 204 ML-DSA implementation (ML-DSA-44, ML-DSA-65, ML-DSA-87).
/// Provides portable post-quantum digital signatures across all target frameworks and operating systems.
/// </summary>
internal static class ManagedMLDsa
{
    private const int N = 256;
    private const int Q = 8380417; // 2^23 - 2^13 + 1
    private const int HalfQ = (Q - 1) / 2; // 4190208
    private const int D = 13;
    private const int Inv256ModQ = 8347681; // 256^-1 mod 8380417
    private const ulong BarrettQMul = 537395648UL; // floor(2^52 / 8380417)
#if NET8_0_OR_GREATER
    private const int QInv = 58728449; // 8380417 * 58728449 == 1 (mod 2^32)
#endif

    // Constant-time fixed-point reciprocals for Decompose(r)
    private const ulong RecipGamma2_44 = 5772806UL; // ceil(2^40 / (2 * 95232))
    private const int ShiftGamma2_44 = 40;
    private const ulong RecipGamma2_65_87 = 16793617UL; // ceil(2^43 / (2 * 261888))
    private const int ShiftGamma2_65_87 = 43;

    internal const int SeedSize = 32;
    internal const int MuSize = 64;
    internal const int MaxContextSize = 255;

    private static readonly int[] Zetas = new int[N];
#if NET8_0_OR_GREATER
    private static readonly int[] ZetasMont = new int[N];
    private static readonly int[] NegZetasMont = new int[N];
    private static readonly int Inv256Mont = (int)(((long)Inv256ModQ << 32) % Q);
    private static readonly int R2ModQ = (int)((((1L << 32) % Q) * ((1L << 32) % Q)) % Q);
#endif

    static ManagedMLDsa()
    {
        for (var i = 0; i < N; i++)
        {
            var zeta = ModPow(1753, BitRev8(i), Q);
            Zetas[i] = zeta;
#if NET8_0_OR_GREATER
            ZetasMont[i] = (int)(((long)zeta << 32) % Q);
            NegZetasMont[i] = (int)(((long)(Q - zeta) << 32) % Q);
#endif
        }
    }

    internal readonly struct Parameters
    {
        internal readonly MLDsaCore.SecurityLevel Level;
        internal readonly int K;
        internal readonly int L;
        internal readonly int Eta;
        internal readonly int Tau;
        internal readonly int Beta;
        internal readonly int Gamma1;
        internal readonly int Gamma1Bits;
        internal readonly int Gamma2;
        internal readonly int Omega;
        internal readonly int CTildeSize;
        internal readonly int W1Bits;
        internal readonly int W1PolyBytes;
        internal readonly int EtaBits;
        internal readonly int EtaPolyBytes;
        internal readonly int ZPolyBytes;
        internal readonly int PublicKeySize;
        internal readonly int PrivateKeySize;
        internal readonly int SignatureSize;
        internal readonly string Oid;

        private Parameters(
            MLDsaCore.SecurityLevel level,
            int k,
            int l,
            int eta,
            int tau,
            int gamma1Bits,
            int gamma2,
            int omega,
            int lambda,
            string oid)
        {
            Level = level;
            K = k;
            L = l;
            Eta = eta;
            Tau = tau;
            Beta = tau * eta;
            Gamma1Bits = gamma1Bits;
            Gamma1 = 1 << gamma1Bits;
            Gamma2 = gamma2;
            Omega = omega;
            CTildeSize = lambda / 4;
            W1Bits = gamma2 == (Q - 1) / 88 ? 6 : 4;
            W1PolyBytes = 32 * W1Bits;
            EtaBits = eta == 2 ? 3 : 4;
            EtaPolyBytes = 32 * EtaBits;
            ZPolyBytes = 32 * (gamma1Bits + 1);
            PublicKeySize = 32 + (320 * k);
            PrivateKeySize = 128 + ((l + k) * EtaPolyBytes) + (416 * k);
            SignatureSize = CTildeSize + (l * ZPolyBytes) + omega + k;
            Oid = oid;
        }

        internal static readonly Parameters MLDsa44 = new(
            MLDsaCore.SecurityLevel.MLDsa44,
            k: 4, l: 4, eta: 2, tau: 39, gamma1Bits: 17, gamma2: (Q - 1) / 88, omega: 80, lambda: 128,
            PqcPemHelper.MlDsa44Oid);

        internal static readonly Parameters MLDsa65 = new(
            MLDsaCore.SecurityLevel.MLDsa65,
            k: 6, l: 5, eta: 4, tau: 49, gamma1Bits: 19, gamma2: (Q - 1) / 32, omega: 55, lambda: 192,
            PqcPemHelper.MlDsa65Oid);

        internal static readonly Parameters MLDsa87 = new(
            MLDsaCore.SecurityLevel.MLDsa87,
            k: 8, l: 7, eta: 2, tau: 60, gamma1Bits: 19, gamma2: (Q - 1) / 32, omega: 75, lambda: 256,
            PqcPemHelper.MlDsa87Oid);

        internal static Parameters FromLevel(MLDsaCore.SecurityLevel level)
        {
            return level switch
            {
                MLDsaCore.SecurityLevel.MLDsa44 => MLDsa44,
                MLDsaCore.SecurityLevel.MLDsa65 => MLDsa65,
                MLDsaCore.SecurityLevel.MLDsa87 => MLDsa87,
                _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
            };
        }

        internal static Parameters FromOid(string oid)
        {
            return oid switch
            {
                PqcPemHelper.MlDsa44Oid => MLDsa44,
                PqcPemHelper.MlDsa65Oid => MLDsa65,
                PqcPemHelper.MlDsa87Oid => MLDsa87,
                _ => throw new CryptographicException($"Unsupported ML-DSA OID '{oid}'.")
            };
        }
    }

    internal sealed class KeyState : IDisposable
    {
        private byte[]? privateKey;
        private byte[]? seed;
        private readonly byte[] publicKey;
        private readonly SyncLock cacheLock = SyncLock.Create();
        private HandleRefCount refCount = HandleRefCount.Create();
        private int[]? cachedAHat;
        private int[]? cachedS1Hat;
        private int[]? cachedS2Hat;
        private int[]? cachedT0Hat;
        private int[]? cachedT1Hat;
        private byte[]? cachedTr;
        private volatile bool disposed;

        internal Parameters Params { get; }

        internal bool HasPrivateKey => privateKey != null;

        internal bool HasSeed => seed != null;

        internal KeyState(Parameters parameters, byte[] publicKey, byte[]? privateKey, byte[]? seed)
        {
            Params = parameters;
            this.publicKey = publicKey;
            this.privateKey = privateKey;
            this.seed = seed;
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

        internal byte[] ExportPrivateSeed()
        {
            ThrowIfDisposed();
            if (seed == null)
            {
                throw new CryptographicException("Private seed is not available for this ML-DSA key.");
            }

            return (byte[])seed.Clone();
        }

        internal void ExportPrivateSeed(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (seed == null)
            {
                throw new CryptographicException("Private seed is not available for this ML-DSA key.");
            }

            if (destination.Length != SeedSize)
            {
                throw new ArgumentException($"Destination buffer must be exactly {SeedSize} bytes.", nameof(destination));
            }

            seed.AsSpan().CopyTo(destination);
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
            return seed != null
                ? PqcPemHelper.EncodePkcs8PrivateKey(Params.Oid, seed, isSeed: true)
                : PqcPemHelper.EncodePkcs8PrivateKey(Params.Oid, privateKey!, isSeed: false);
        }

        internal bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return seed != null
                ? PqcPemHelper.TryEncodePkcs8PrivateKey(Params.Oid, seed, isSeed: true, destination, out bytesWritten)
                : PqcPemHelper.TryEncodePkcs8PrivateKey(Params.Oid, privateKey!, isSeed: false, destination, out bytesWritten);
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
            if (context.Length > MaxContextSize)
            {
                throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
            }

            if (destination.Length != Params.SignatureSize)
            {
                throw new ArgumentException($"Signature buffer must be exactly {Params.SignatureSize} bytes.", nameof(destination));
            }

            if (!refCount.TryAddRef())
            {
                ThrowIfDisposed();
                throw new ObjectDisposedException(nameof(KeyState));
            }

            try
            {
                EnsurePrivateKey();
                EnsureSigningCache(out var aHat, out var s1Hat, out var s2Hat, out var t0Hat);

                Span<byte> rnd = stackalloc byte[32];
                Span<byte> mu = stackalloc byte[MuSize];
                try
                {
                    if (!deterministic)
                    {
                        PqcPemHelper.FillRandom(rnd);
                    }

                    ComputeMu(privateKey!.AsSpan(64, 64), data, context, mu);
                    SignInternalMuCore(Params, privateKey!, mu, rnd, destination, aHat, s1Hat, s2Hat, t0Hat);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(rnd);
                    SecureMemoryOperations.SecureClear(mu);
                }
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }

        internal void SignMu(ReadOnlySpan<byte> mu, Span<byte> destination, bool deterministic = false)
        {
            if (mu.Length != MuSize)
            {
                throw new ArgumentException($"mu must be exactly {MuSize} bytes.", nameof(mu));
            }

            if (destination.Length != Params.SignatureSize)
            {
                throw new ArgumentException($"Signature buffer must be exactly {Params.SignatureSize} bytes.", nameof(destination));
            }

            if (!refCount.TryAddRef())
            {
                ThrowIfDisposed();
                throw new ObjectDisposedException(nameof(KeyState));
            }

            try
            {
                EnsurePrivateKey();
                EnsureSigningCache(out var aHat, out var s1Hat, out var s2Hat, out var t0Hat);

                Span<byte> rnd = stackalloc byte[32];
                try
                {
                    if (!deterministic)
                    {
                        PqcPemHelper.FillRandom(rnd);
                    }

                    SignInternalMuCore(Params, privateKey!, mu, rnd, destination, aHat, s1Hat, s2Hat, t0Hat);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(rnd);
                }
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }

        internal bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
        {
            if (context.Length > MaxContextSize)
            {
                throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
            }

            if (!refCount.TryAddRef())
            {
                ThrowIfDisposed();
                throw new ObjectDisposedException(nameof(KeyState));
            }

            try
            {
                if (signature.Length != Params.SignatureSize)
                {
                    return false;
                }

                EnsureVerifyCache(out var aHat, out var t1Hat, out var tr);
                Span<byte> mu = stackalloc byte[MuSize];
                ComputeMu(tr, data, context, mu);
                return VerifyMuCore(Params, publicKey, mu, signature, aHat, t1Hat);
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }

        internal bool VerifyMu(ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature)
        {
            if (mu.Length != MuSize)
            {
                throw new ArgumentException($"mu must be exactly {MuSize} bytes.", nameof(mu));
            }

            if (!refCount.TryAddRef())
            {
                ThrowIfDisposed();
                throw new ObjectDisposedException(nameof(KeyState));
            }

            try
            {
                if (signature.Length != Params.SignatureSize)
                {
                    return false;
                }

                EnsureVerifyCache(out var aHat, out var t1Hat, out _);
                return VerifyMuCore(Params, publicKey, mu, signature, aHat, t1Hat);
            }
            finally
            {
                if (refCount.Release())
                {
                    ReleaseResources();
                }
            }
        }

        /// <summary>Disposes this key state and securely clears private material.</summary>

        public void Dispose()
        {
            disposed = true;
            if (refCount.RequestDispose())
            {
                ReleaseResources();
            }
        }

        private void EnsureSigningCache(out int[] aHat, out int[] s1Hat, out int[] s2Hat, out int[] t0Hat)
        {
            if (Volatile.Read(ref cachedT0Hat) is { } existingT0
                && Volatile.Read(ref cachedAHat) is { } existingA
                && Volatile.Read(ref cachedS1Hat) is { } existingS1
                && Volatile.Read(ref cachedS2Hat) is { } existingS2)
            {
                aHat = existingA;
                s1Hat = existingS1;
                s2Hat = existingS2;
                t0Hat = existingT0;
                return;
            }

            using var scope = cacheLock.EnterScope();
            ThrowIfDisposed();

            if (cachedT0Hat != null && cachedAHat != null && cachedS1Hat != null && cachedS2Hat != null)
            {
                aHat = cachedAHat;
                s1Hat = cachedS1Hat;
                s2Hat = cachedS2Hat;
                t0Hat = cachedT0Hat;
                return;
            }

            var p = Params;
            var k = p.K;
            var l = p.L;
            var sk = privateKey!;

            var newAHat = cachedAHat ?? new int[k * l * N];
            var newS1Hat = new int[l * N];
            var newS2Hat = new int[k * N];
            var newT0Hat = new int[k * N];

            try
            {
                UnpackPrivateKeyNtt(p, sk, newS1Hat, newS2Hat, newT0Hat);
                if (cachedAHat == null)
                {
                    ExpandAMatrix(sk.AsSpan(0, 32), k, l, newAHat);
                    Volatile.Write(ref cachedAHat, newAHat);
                }

                Volatile.Write(ref cachedS1Hat, newS1Hat);
                Volatile.Write(ref cachedS2Hat, newS2Hat);
                Volatile.Write(ref cachedT0Hat, newT0Hat);
            }
            catch
            {
                ClearIntSpan(newS1Hat);
                ClearIntSpan(newS2Hat);
                ClearIntSpan(newT0Hat);
                throw;
            }

            aHat = newAHat;
            s1Hat = newS1Hat;
            s2Hat = newS2Hat;
            t0Hat = newT0Hat;
        }

        private void EnsureVerifyCache(out int[] aHat, out int[] t1Hat, out byte[] tr)
        {
            if (Volatile.Read(ref cachedT1Hat) is { } existingT1
                && Volatile.Read(ref cachedAHat) is { } existingA
                && Volatile.Read(ref cachedTr) is { } existingTr)
            {
                aHat = existingA;
                t1Hat = existingT1;
                tr = existingTr;
                return;
            }

            using var scope = cacheLock.EnterScope();
            ThrowIfDisposed();

            if (cachedT1Hat != null && cachedAHat != null && cachedTr != null)
            {
                aHat = cachedAHat;
                t1Hat = cachedT1Hat;
                tr = cachedTr;
                return;
            }

            var p = Params;
            var k = p.K;
            var l = p.L;

            var newAHat = cachedAHat ?? new int[k * l * N];
            if (cachedAHat == null)
            {
                ExpandAMatrix(publicKey.AsSpan(0, 32), k, l, newAHat);
                Volatile.Write(ref cachedAHat, newAHat);
            }

            var newT1Hat = cachedT1Hat;
            if (newT1Hat == null)
            {
                newT1Hat = new int[k * N];
                for (var i = 0; i < k; i++)
                {
                    var slice = newT1Hat.AsSpan(i * N, N);
                    BitUnpack10(publicKey.AsSpan(32 + (i * 320), 320), slice);
                    for (var idx = 0; idx < N; idx++)
                    {
                        slice[idx] <<= D;
                    }

                    Ntt(slice);
                }

                Volatile.Write(ref cachedT1Hat, newT1Hat);
            }

            var newTr = cachedTr;
            if (newTr == null)
            {
                newTr = new byte[64];
                KeccakCore.Shake256(publicKey, newTr);
                Volatile.Write(ref cachedTr, newTr);
            }

            aHat = newAHat;
            t1Hat = newT1Hat;
            tr = newTr;
        }

        private void ReleaseResources()
        {
            using var scope = cacheLock.EnterScope();

            if (privateKey != null)
            {
                SecureMemoryOperations.SecureClear(privateKey);
                privateKey = null;
            }

            if (seed != null)
            {
                SecureMemoryOperations.SecureClear(seed);
                seed = null;
            }

            if (cachedS1Hat != null)
            {
                ClearIntSpan(cachedS1Hat);
                cachedS1Hat = null;
            }

            if (cachedS2Hat != null)
            {
                ClearIntSpan(cachedS2Hat);
                cachedS2Hat = null;
            }

            if (cachedT0Hat != null)
            {
                ClearIntSpan(cachedT0Hat);
                cachedT0Hat = null;
            }

            cachedAHat = null;
            cachedT1Hat = null;
            cachedTr = null;
        }

        private void EnsurePrivateKey()
        {
            if (privateKey == null)
            {
                throw new CryptographicException("This ML-DSA key instance contains only a public key.");
            }
        }

        private void ThrowIfDisposed()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
        }
    }

    internal static KeyState GenerateKey(MLDsaCore.SecurityLevel level)
    {
        var p = Parameters.FromLevel(level);
        Span<byte> seed = stackalloc byte[SeedSize];
        try
        {
            PqcPemHelper.FillRandom(seed);
            return ImportPrivateSeed(p, seed);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    internal static KeyState ImportPrivateSeed(MLDsaCore.SecurityLevel level, ReadOnlySpan<byte> seed)
    {
        return ImportPrivateSeed(Parameters.FromLevel(level), seed);
    }

    internal static KeyState ImportPrivateSeed(Parameters p, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedSize)
        {
            throw new ArgumentException($"ML-DSA private seed must be exactly {SeedSize} bytes.", nameof(seed));
        }

        var pk = new byte[p.PublicKeySize];
        var sk = new byte[p.PrivateKeySize];
        var seedCopy = seed.ToArray();
        try
        {
            KeyGenInternal(p, seed, pk, sk);
            var result = new KeyState(p, pk, sk, seedCopy);
            sk = null!;
            seedCopy = null!;
            return result;
        }
        finally
        {
            if (sk != null)
            {
                SecureMemoryOperations.SecureClear(sk);
            }

            if (seedCopy != null)
            {
                SecureMemoryOperations.SecureClear(seedCopy);
            }
        }
    }

    internal static KeyState ImportRawPrivateKey(MLDsaCore.SecurityLevel level, ReadOnlySpan<byte> privateKey)
    {
        return ImportRawPrivateKey(Parameters.FromLevel(level), privateKey);
    }

    internal static KeyState ImportRawPrivateKey(Parameters p, ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != p.PrivateKeySize)
        {
            throw new ArgumentException(
                $"ML-DSA private key must be exactly {p.PrivateKeySize} bytes.",
                nameof(privateKey));
        }

        var pk = DeriveAndValidatePublicKeyFromSk(p, privateKey);
        var sk = privateKey.ToArray();
        return new KeyState(p, pk, sk, seed: null);
    }

    internal static KeyState ImportRawPublicKey(MLDsaCore.SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        return ImportRawPublicKey(Parameters.FromLevel(level), publicKey);
    }

    internal static KeyState ImportRawPublicKey(Parameters p, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != p.PublicKeySize)
        {
            throw new ArgumentException(
                $"ML-DSA public key must be exactly {p.PublicKeySize} bytes.",
                nameof(publicKey));
        }

        return new KeyState(p, publicKey.ToArray(), privateKey: null, seed: null);
    }

    internal static KeyState ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> spkiDer)
    {
        var (oid, rawPublicKey) = PqcPemHelper.DecodeSubjectPublicKeyInfo(spkiDer);
        var p = Parameters.FromOid(oid);
        if (rawPublicKey.Length != p.PublicKeySize)
        {
            throw new CryptographicException(
                $"Invalid ML-DSA SubjectPublicKeyInfo: expected {p.PublicKeySize}-byte public key, found {rawPublicKey.Length} bytes.");
        }

        return new KeyState(p, rawPublicKey, privateKey: null, seed: null);
    }

    internal static KeyState ImportPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8Der)
    {
        var (oid, seed, expanded) = PqcPemHelper.DecodePkcs8PrivateKey(pkcs8Der);
        try
        {
            var p = Parameters.FromOid(oid);
            if (seed != null && expanded != null)
            {
                if (seed.Length != SeedSize || expanded.Length != p.PrivateKeySize)
                {
                    throw new CryptographicException("Invalid ML-DSA PKCS#8 private key lengths.");
                }

                var derived = ImportPrivateSeed(p, seed);
                var derivedSk = derived.ExportPrivateKey();
                try
                {
                    if (!SecureMemoryOperations.ConstantTimeEquals(derivedSk, expanded))
                    {
                        derived.Dispose();
                        throw new CryptographicException("ML-DSA PKCS#8 private key seed and expanded key do not match.");
                    }

                    return derived;
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(derivedSk);
                }
            }

            if (seed != null)
            {
                if (seed.Length != SeedSize)
                {
                    throw new CryptographicException($"Invalid ML-DSA PKCS#8 seed length: expected {SeedSize}, found {seed.Length}.");
                }

                return ImportPrivateSeed(p, seed);
            }

            if (expanded != null)
            {
                if (expanded.Length != p.PrivateKeySize)
                {
                    throw new CryptographicException(
                        $"Invalid ML-DSA PKCS#8 expanded key length: expected {p.PrivateKeySize}, found {expanded.Length}.");
                }

                return ImportRawPrivateKey(p, expanded);
            }

            throw new CryptographicException("Invalid ML-DSA PKCS#8 private key.");
        }
        finally
        {
            if (seed != null)
            {
                SecureMemoryOperations.SecureClear(seed);
            }

            if (expanded != null)
            {
                SecureMemoryOperations.SecureClear(expanded);
            }
        }
    }

    /// <summary>
    /// FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi).
    /// </summary>
    internal static void KeyGenInternal(Parameters p, ReadOnlySpan<byte> xi, Span<byte> pk, Span<byte> sk)
    {
        var k = p.K;
        var l = p.L;
        var lLen = l * N;
        var kLen = k * N;
        var intPoolLen = (2 * lLen) + (3 * kLen) + (3 * N);

        Span<byte> hInput = stackalloc byte[34];
        Span<byte> hOutput = stackalloc byte[128];
        var intPool = ArrayPool<int>.Shared.Rent(intPoolLen);

        try
        {
            var offsetPool = 0;
            var s1 = intPool.AsSpan(offsetPool, lLen);
            offsetPool += lLen;
            var s1Hat = intPool.AsSpan(offsetPool, lLen);
            offsetPool += lLen;
            var s2 = intPool.AsSpan(offsetPool, kLen);
            offsetPool += kLen;
            var t1 = intPool.AsSpan(offsetPool, kLen);
            offsetPool += kLen;
            var t0 = intPool.AsSpan(offsetPool, kLen);
            offsetPool += kLen;
            var aPoly = intPool.AsSpan(offsetPool, N);
            offsetPool += N;
            var acc = intPool.AsSpan(offsetPool, N);
            offsetPool += N;
            var prod = intPool.AsSpan(offsetPool, N);

            // (rho, rho', K) = H(xi || k || l, 128)
            xi.CopyTo(hInput);
            hInput[32] = (byte)k;
            hInput[33] = (byte)l;
            KeccakCore.Shake256(hInput, hOutput);

            var rho = hOutput[..32];
            var rhoPrime = hOutput.Slice(32, 64);
            var keyK = hOutput.Slice(96, 32);

            // ExpandS: sample s1 (l polys) and s2 (k polys)
            for (var r = 0; r < l; r++)
            {
                RejBoundedPoly(rhoPrime, (ushort)r, p.Eta, s1.Slice(r * N, N));
                var dst = s1Hat.Slice(r * N, N);
                for (var c = 0; c < N; c++)
                {
                    dst[c] = FromSigned(s1[(r * N) + c]);
                }

                Ntt(dst);
            }

            for (var r = 0; r < k; r++)
            {
                RejBoundedPoly(rhoPrime, (ushort)(l + r), p.Eta, s2.Slice(r * N, N));
            }

            // t = NTTInv(A_hat * s1_hat) + s2; (t1, t0) = Power2Round(t)
            for (var i = 0; i < k; i++)
            {
                acc.Clear();
                for (var j = 0; j < l; j++)
                {
                    RejNttPoly(rho, (byte)j, (byte)i, aPoly);
                    PointwiseMultiply(aPoly, s1Hat.Slice(j * N, N), prod);
                    PolyAdd(acc, prod);
                }

                NttInv(acc);
                for (var c = 0; c < N; c++)
                {
                    var tVal = AddMod(acc[c], FromSigned(s2[(i * N) + c]));
                    Power2Round(tVal, out t1[(i * N) + c], out t0[(i * N) + c]);
                }
            }

            // pk = rho || SimpleBitPack(t1, 10)
            rho.CopyTo(pk[..32]);
            for (var i = 0; i < k; i++)
            {
                BitPack10(t1.Slice(i * N, N), pk.Slice(32 + (i * 320), 320));
            }

            // tr = H(pk, 64)
            Span<byte> tr = stackalloc byte[64];
            try
            {
                KeccakCore.Shake256(pk[..p.PublicKeySize], tr);

                // sk = rho || K || tr || BitPack(s1) || BitPack(s2) || BitPack(t0)
                var offset = 0;
                rho.CopyTo(sk.Slice(offset, 32));
                offset += 32;
                keyK.CopyTo(sk.Slice(offset, 32));
                offset += 32;
                tr.CopyTo(sk.Slice(offset, 64));
                offset += 64;

                for (var j = 0; j < l; j++)
                {
                    BitPackEta(s1.Slice(j * N, N), p.Eta, sk.Slice(offset, p.EtaPolyBytes));
                    offset += p.EtaPolyBytes;
                }

                for (var i = 0; i < k; i++)
                {
                    BitPackEta(s2.Slice(i * N, N), p.Eta, sk.Slice(offset, p.EtaPolyBytes));
                    offset += p.EtaPolyBytes;
                }

                for (var i = 0; i < k; i++)
                {
                    BitPackT0(t0.Slice(i * N, N), sk.Slice(offset, 416));
                    offset += 416;
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(tr);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hInput);
            SecureMemoryOperations.SecureClear(hOutput);
            ClearIntSpan(intPool.AsSpan(0, intPoolLen));
            ArrayPool<int>.Shared.Return(intPool);
        }
    }

    /// <summary>
    /// FIPS 204 Algorithm 2: ML-DSA.Sign(sk, M, ctx) with hedged (default) or deterministic mode.
    /// </summary>
    internal static void Sign(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context,
        bool deterministic = false)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (signature.Length != p.SignatureSize)
        {
            throw new ArgumentException($"Signature buffer must be exactly {p.SignatureSize} bytes.", nameof(signature));
        }

        Span<byte> rnd = stackalloc byte[32];
        Span<byte> mu = stackalloc byte[MuSize];
        try
        {
            if (!deterministic)
            {
                PqcPemHelper.FillRandom(rnd);
            }

            // mu = H(tr || 0x00 || len(ctx) || ctx || M, 64)
            ComputeMu(sk.Slice(64, 64), message, context, mu);
            SignInternalMu(p, sk, mu, rnd, signature);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rnd);
            SecureMemoryOperations.SecureClear(mu);
        }
    }

    /// <summary>
    /// FIPS 204 external-mu signing.
    /// </summary>
    internal static void SignMu(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> mu,
        Span<byte> signature,
        bool deterministic = false)
    {
        if (mu.Length != MuSize)
        {
            throw new ArgumentException($"mu must be exactly {MuSize} bytes.", nameof(mu));
        }

        if (signature.Length != p.SignatureSize)
        {
            throw new ArgumentException($"Signature buffer must be exactly {p.SignatureSize} bytes.", nameof(signature));
        }

        Span<byte> rnd = stackalloc byte[32];
        try
        {
            if (!deterministic)
            {
                PqcPemHelper.FillRandom(rnd);
            }

            SignInternalMu(p, sk, mu, rnd, signature);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rnd);
        }
    }

    /// <summary>
    /// FIPS 204 Algorithm 7: ML-DSA.Sign_internal(sk, M', rnd) given precomputed mu and explicit 32-byte rnd.
    /// </summary>
    internal static void SignInternal(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> rnd,
        Span<byte> signature)
    {
        Span<byte> mu = stackalloc byte[MuSize];
        try
        {
            ComputeMu(sk.Slice(64, 64), message, context, mu);
            SignInternalMu(p, sk, mu, rnd, signature);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mu);
        }
    }

    private static void SignInternalMu(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> mu,
        ReadOnlySpan<byte> rnd,
        Span<byte> signature)
    {
        SignInternalMuCore(p, sk, mu, rnd, signature, default, default, default, default);
    }

    private static void ExpandAMatrix(ReadOnlySpan<byte> rho, int k, int l, Span<int> aHat)
    {
        for (var i = 0; i < k; i++)
        {
            for (var j = 0; j < l; j++)
            {
                RejNttPoly(rho, (byte)j, (byte)i, aHat.Slice(((i * l) + j) * N, N));
            }
        }
    }

    private static void UnpackPrivateKeyNtt(
        Parameters p,
        ReadOnlySpan<byte> sk,
        Span<int> s1Hat,
        Span<int> s2Hat,
        Span<int> t0Hat)
    {
        var k = p.K;
        var l = p.L;
        var skOffset = 128;

        for (var j = 0; j < l; j++)
        {
            var slice = s1Hat.Slice(j * N, N);
            BitUnpackEta(sk.Slice(skOffset, p.EtaPolyBytes), p.Eta, slice);
            for (var idx = 0; idx < N; idx++)
            {
                slice[idx] = FromSigned(slice[idx]);
            }

            Ntt(slice);
            skOffset += p.EtaPolyBytes;
        }

        for (var i = 0; i < k; i++)
        {
            var slice = s2Hat.Slice(i * N, N);
            BitUnpackEta(sk.Slice(skOffset, p.EtaPolyBytes), p.Eta, slice);
            for (var idx = 0; idx < N; idx++)
            {
                slice[idx] = FromSigned(slice[idx]);
            }

            Ntt(slice);
            skOffset += p.EtaPolyBytes;
        }

        for (var i = 0; i < k; i++)
        {
            var slice = t0Hat.Slice(i * N, N);
            BitUnpackT0(sk.Slice(skOffset, 416), slice);
            for (var idx = 0; idx < N; idx++)
            {
                slice[idx] = FromSigned(slice[idx]);
            }

            Ntt(slice);
            skOffset += 416;
        }
    }

    private static void SignInternalMuCore(
        Parameters p,
        ReadOnlySpan<byte> sk,
        ReadOnlySpan<byte> mu,
        ReadOnlySpan<byte> rnd,
        Span<byte> signature,
        ReadOnlySpan<int> precomputedAHat,
        ReadOnlySpan<int> precomputedS1Hat,
        ReadOnlySpan<int> precomputedS2Hat,
        ReadOnlySpan<int> precomputedT0Hat)
    {
        var k = p.K;
        var l = p.L;
        var hasCache = !precomputedAHat.IsEmpty;

        var rho = sk[..32];
        var keyK = sk.Slice(32, 32);

        var klLen = k * l * N;
        var lLen = l * N;
        var kLen = k * N;
        var intPoolLen = (hasCache ? 0 : klLen + lLen + (2 * kLen)) + (3 * lLen) + (4 * kLen) + (3 * N);
        var w1BytesLen = k * p.W1PolyBytes;
        var bytePoolLen = w1BytesLen + p.ZPolyBytes;

        var intPool = ArrayPool<int>.Shared.Rent(intPoolLen);
        var bytePool = ArrayPool<byte>.Shared.Rent(bytePoolLen);

        Span<byte> rhoDoublePrime = stackalloc byte[64];
        Span<byte> cTilde = stackalloc byte[p.CTildeSize];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];

        try
        {
            var poolOffset = 0;
            ReadOnlySpan<int> aHat;
            ReadOnlySpan<int> s1Hat;
            ReadOnlySpan<int> s2Hat;
            ReadOnlySpan<int> t0Hat;

            if (hasCache)
            {
                aHat = precomputedAHat;
                s1Hat = precomputedS1Hat;
                s2Hat = precomputedS2Hat;
                t0Hat = precomputedT0Hat;
            }
            else
            {
                var aHatBuf = intPool.AsSpan(poolOffset, klLen);
                poolOffset += klLen;
                var s1HatBuf = intPool.AsSpan(poolOffset, lLen);
                poolOffset += lLen;
                var s2HatBuf = intPool.AsSpan(poolOffset, kLen);
                poolOffset += kLen;
                var t0HatBuf = intPool.AsSpan(poolOffset, kLen);
                poolOffset += kLen;

                UnpackPrivateKeyNtt(p, sk, s1HatBuf, s2HatBuf, t0HatBuf);
                ExpandAMatrix(rho, k, l, aHatBuf);

                aHat = aHatBuf;
                s1Hat = s1HatBuf;
                s2Hat = s2HatBuf;
                t0Hat = t0HatBuf;
            }

            var y = intPool.AsSpan(poolOffset, lLen);
            poolOffset += lLen;
            var yHat = intPool.AsSpan(poolOffset, lLen);
            poolOffset += lLen;
            var w = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var w1 = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var z = intPool.AsSpan(poolOffset, lLen);
            poolOffset += lLen;
            var cs2 = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var h = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var cPoly = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var cHat = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var prod = intPool.AsSpan(poolOffset, N);

            var w1Encoded = bytePool.AsSpan(0, w1BytesLen);
            var maskBuf = bytePool.AsSpan(w1BytesLen, p.ZPolyBytes);

            // rho'' = H(K || rnd || mu, 64)
            {
                var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
                try
                {
                    sponge.Absorb(keyK);
                    sponge.Absorb(rnd);
                    sponge.Absorb(mu);
                    sponge.Squeeze(rhoDoublePrime);
                }
                finally
                {
                    sponge.Clear();
                }
            }

            var kappa = 0;
            var zBound = p.Gamma1 - p.Beta;
            var r0Bound = p.Gamma2 - p.Beta;

            while (true)
            {
                // y = ExpandMask(rho'', kappa)
                for (var r = 0; r < l; r++)
                {
                    ExpandMaskPoly(rhoDoublePrime, (ushort)(kappa + r), p.Gamma1, p.Gamma1Bits, maskBuf, y.Slice(r * N, N));
                    var yHatSlice = yHat.Slice(r * N, N);
                    for (var idx = 0; idx < N; idx++)
                    {
                        yHatSlice[idx] = FromSigned(y[(r * N) + idx]);
                    }

                    Ntt(yHatSlice);
                }

                kappa += l;

                // w = NTTInv(A_hat * y_hat); w1 = HighBits(w)
                for (var i = 0; i < k; i++)
                {
                    var wSlice = w.Slice(i * N, N);
                    wSlice.Clear();
                    for (var j = 0; j < l; j++)
                    {
                        PointwiseMultiply(aHat.Slice(((i * l) + j) * N, N), yHat.Slice(j * N, N), prod);
                        PolyAdd(wSlice, prod);
                    }

                    NttInv(wSlice);
                    var w1Slice = w1.Slice(i * N, N);
                    for (var idx = 0; idx < N; idx++)
                    {
                        Decompose(wSlice[idx], p.Gamma2, out w1Slice[idx], out _);
                    }

                    BitPackW1(w1Slice, p.W1Bits, w1Encoded.Slice(i * p.W1PolyBytes, p.W1PolyBytes));
                }

                // c_tilde = H(mu || w1Encode(w1), lambda / 4)
                {
                    var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
                    try
                    {
                        sponge.Absorb(mu);
                        sponge.Absorb(w1Encoded);
                        sponge.Squeeze(cTilde);
                    }
                    finally
                    {
                        sponge.Clear();
                    }
                }

                // c = SampleInBall(c_tilde)
                SampleInBall(cTilde, p.Tau, cPoly);
                for (var idx = 0; idx < N; idx++)
                {
                    cHat[idx] = FromSigned(cPoly[idx]);
                }

                Ntt(cHat);

                // z = y + NTTInv(c_hat * s1_hat); check ||z||_inf < gamma1 - beta
                var rejected = false;
                for (var j = 0; j < l; j++)
                {
                    PointwiseMultiply(cHat, s1Hat.Slice(j * N, N), prod);
                    NttInv(prod);
                    var zSlice = z.Slice(j * N, N);
                    var ySlice = y.Slice(j * N, N);
                    for (var idx = 0; idx < N; idx++)
                    {
                        var val = CenterMod(AddMod(FromSigned(ySlice[idx]), prod[idx]));
                        zSlice[idx] = val;
                        if (Abs(val) >= zBound)
                        {
                            rejected = true;
                        }
                    }
                }

                if (rejected)
                {
                    continue;
                }

                // cs2 = NTTInv(c_hat * s2_hat); r0 = LowBits(w - cs2); check ||r0||_inf < gamma2 - beta
                for (var i = 0; i < k; i++)
                {
                    PointwiseMultiply(cHat, s2Hat.Slice(i * N, N), prod);
                    NttInv(prod);
                    var cs2Slice = cs2.Slice(i * N, N);
                    var wSlice = w.Slice(i * N, N);
                    for (var idx = 0; idx < N; idx++)
                    {
                        cs2Slice[idx] = prod[idx];
                        var wMinusCs2 = SubMod(wSlice[idx], prod[idx]);
                        Decompose(wMinusCs2, p.Gamma2, out _, out var r0);
                        if (Abs(r0) >= r0Bound)
                        {
                            rejected = true;
                        }
                    }
                }

                if (rejected)
                {
                    continue;
                }

                // ct0 = NTTInv(c_hat * t0_hat); check ||ct0||_inf < gamma2 and weight(h) <= omega
                var hintWeight = 0;
                for (var i = 0; i < k; i++)
                {
                    PointwiseMultiply(cHat, t0Hat.Slice(i * N, N), prod);
                    NttInv(prod);
                    var wSlice = w.Slice(i * N, N);
                    var cs2Slice = cs2.Slice(i * N, N);
                    var hSlice = h.Slice(i * N, N);

                    for (var idx = 0; idx < N; idx++)
                    {
                        var ct0Signed = CenterMod(prod[idx]);
                        if (Abs(ct0Signed) >= p.Gamma2)
                        {
                            rejected = true;
                        }

                        var negCt0 = prod[idx] == 0 ? 0 : Q - prod[idx];
                        var wMinusCs2PlusCt0 = AddMod(SubMod(wSlice[idx], cs2Slice[idx]), prod[idx]);
                        var hint = MakeHint(negCt0, wMinusCs2PlusCt0, p.Gamma2);
                        hSlice[idx] = hint;
                        hintWeight += hint;
                    }
                }

                if (rejected || hintWeight > p.Omega)
                {
                    continue;
                }

                // Encode signature: c_tilde || BitPack(z) || HintBitPack(h)
                var sigOffset = 0;
                cTilde.CopyTo(signature.Slice(sigOffset, p.CTildeSize));
                sigOffset += p.CTildeSize;

                for (var j = 0; j < l; j++)
                {
                    BitPackZ(z.Slice(j * N, N), p.Gamma1, p.Gamma1Bits, signature.Slice(sigOffset, p.ZPolyBytes));
                    sigOffset += p.ZPolyBytes;
                }

                HintBitPack(h, k, p.Omega, signature.Slice(sigOffset, p.Omega + k));
                return;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rhoDoublePrime);
            SecureMemoryOperations.SecureClear(cTilde);
            SecureMemoryOperations.SecureClear(spongeState);
            SecureMemoryOperations.SecureClear(bytePool.AsSpan(0, bytePoolLen));
            ArrayPool<byte>.Shared.Return(bytePool);
            ClearIntSpan(intPool.AsSpan(0, intPoolLen));
            ArrayPool<int>.Shared.Return(intPool);
        }
    }

    /// <summary>
    /// FIPS 204 Algorithm 3 &amp; 8: ML-DSA.Verify(pk, M, sig, ctx).
    /// </summary>
    internal static bool Verify(
        Parameters p,
        ReadOnlySpan<byte> pk,
        ReadOnlySpan<byte> message,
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

        Span<byte> tr = stackalloc byte[64];
        Span<byte> mu = stackalloc byte[MuSize];
        KeccakCore.Shake256(pk, tr);
        ComputeMu(tr, message, context, mu);
        return VerifyMu(p, pk, mu, signature);
    }

    /// <summary>
    /// FIPS 204 external-mu verification.
    /// </summary>
    internal static bool VerifyMu(
        Parameters p,
        ReadOnlySpan<byte> pk,
        ReadOnlySpan<byte> mu,
        ReadOnlySpan<byte> signature)
    {
        return VerifyMuCore(p, pk, mu, signature, default, default);
    }

    private static bool VerifyMuCore(
        Parameters p,
        ReadOnlySpan<byte> pk,
        ReadOnlySpan<byte> mu,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<int> precomputedAHat,
        ReadOnlySpan<int> precomputedT1Hat)
    {
        if (mu.Length != MuSize)
        {
            throw new ArgumentException($"mu must be exactly {MuSize} bytes.", nameof(mu));
        }

        if (signature.Length != p.SignatureSize)
        {
            return false;
        }

        var k = p.K;
        var l = p.L;
        var hasCache = !precomputedAHat.IsEmpty;

        var cTilde = signature[..p.CTildeSize];
        var zOffset = p.CTildeSize;
        var hOffset = zOffset + (l * p.ZPolyBytes);

        var kLen = k * N;
        var lLen = l * N;
        var intPoolLen = kLen + lLen + ((hasCache ? 5 : 7) * N);
        var w1BytesLen = k * p.W1PolyBytes;

        var intPool = ArrayPool<int>.Shared.Rent(intPoolLen);
        var bytePool = ArrayPool<byte>.Shared.Rent(w1BytesLen);

        try
        {
            var poolOffset = 0;
            var h = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var zHat = intPool.AsSpan(poolOffset, lLen);
            poolOffset += lLen;
            var cPoly = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var cHat = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var acc = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var prod = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var w1Poly = intPool.AsSpan(poolOffset, N);
            poolOffset += N;

            var aPoly = hasCache ? default : intPool.AsSpan(poolOffset, N);
            if (!hasCache)
            {
                poolOffset += N;
            }

            var t1Poly = hasCache ? default : intPool.AsSpan(poolOffset, N);

            var w1Encoded = bytePool.AsSpan(0, w1BytesLen);

            if (!TryHintBitUnpack(signature.Slice(hOffset, p.Omega + k), k, p.Omega, h))
            {
                return false;
            }

            var zBound = p.Gamma1 - p.Beta;
            for (var j = 0; j < l; j++)
            {
                var zSlice = zHat.Slice(j * N, N);
                BitUnpackZ(signature.Slice(zOffset + (j * p.ZPolyBytes), p.ZPolyBytes), p.Gamma1, p.Gamma1Bits, zSlice);
                for (var idx = 0; idx < N; idx++)
                {
                    if (Abs(zSlice[idx]) >= zBound)
                    {
                        return false;
                    }

                    zSlice[idx] = FromSigned(zSlice[idx]);
                }

                Ntt(zSlice);
            }

            SampleInBall(cTilde, p.Tau, cPoly);
            for (var idx = 0; idx < N; idx++)
            {
                cHat[idx] = FromSigned(cPoly[idx]);
            }

            Ntt(cHat);

            var rho = pk[..32];

            for (var i = 0; i < k; i++)
            {
                acc.Clear();
                if (hasCache)
                {
                    for (var j = 0; j < l; j++)
                    {
                        PointwiseMultiply(precomputedAHat.Slice(((i * l) + j) * N, N), zHat.Slice(j * N, N), prod);
                        PolyAdd(acc, prod);
                    }

                    PointwiseMultiply(cHat, precomputedT1Hat.Slice(i * N, N), prod);
                    PolySub(acc, prod);
                }
                else
                {
                    for (var j = 0; j < l; j++)
                    {
                        RejNttPoly(rho, (byte)j, (byte)i, aPoly);
                        PointwiseMultiply(aPoly, zHat.Slice(j * N, N), prod);
                        PolyAdd(acc, prod);
                    }

                    BitUnpack10(pk.Slice(32 + (i * 320), 320), t1Poly);
                    for (var idx = 0; idx < N; idx++)
                    {
                        t1Poly[idx] <<= D;
                    }

                    Ntt(t1Poly);
                    PointwiseMultiply(cHat, t1Poly, prod);
                    PolySub(acc, prod);
                }

                NttInv(acc);

                var hSlice = h.Slice(i * N, N);
                for (var idx = 0; idx < N; idx++)
                {
                    w1Poly[idx] = UseHint(hSlice[idx], acc[idx], p.Gamma2);
                }

                BitPackW1(w1Poly, p.W1Bits, w1Encoded.Slice(i * p.W1PolyBytes, p.W1PolyBytes));
            }

            Span<byte> cTildePrime = stackalloc byte[p.CTildeSize];
            Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
            var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
            try
            {
                sponge.Absorb(mu);
                sponge.Absorb(w1Encoded);
                sponge.Squeeze(cTildePrime);
            }
            finally
            {
                sponge.Clear();
            }

            return SecureMemoryOperations.ConstantTimeEquals(cTilde, cTildePrime);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(bytePool.AsSpan(0, w1BytesLen));
            ArrayPool<byte>.Shared.Return(bytePool);
            ClearIntSpan(intPool.AsSpan(0, intPoolLen));
            ArrayPool<int>.Shared.Return(intPool);
        }
    }

    private static byte[] DeriveAndValidatePublicKeyFromSk(Parameters p, ReadOnlySpan<byte> sk)
    {
        var k = p.K;
        var l = p.L;
        var rho = sk[..32];
        var storedTr = sk.Slice(64, 64);

        var lLen = l * N;
        var kLen = k * N;
        var intPoolLen = lLen + kLen + (5 * N);
        var intPool = ArrayPool<int>.Shared.Rent(intPoolLen);
        var pk = new byte[p.PublicKeySize];

        try
        {
            var poolOffset = 0;
            var s1Hat = intPool.AsSpan(poolOffset, lLen);
            poolOffset += lLen;
            var s2 = intPool.AsSpan(poolOffset, kLen);
            poolOffset += kLen;
            var t0Stored = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var aPoly = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var acc = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var prod = intPool.AsSpan(poolOffset, N);
            poolOffset += N;
            var t1Poly = intPool.AsSpan(poolOffset, N);

            var offset = 128;
            for (var j = 0; j < l; j++)
            {
                var slice = s1Hat.Slice(j * N, N);
                if (!TryBitUnpackEta(sk.Slice(offset, p.EtaPolyBytes), p.Eta, slice))
                {
                    throw new CryptographicException("Invalid ML-DSA private key: s1 coefficient out of range.");
                }

                for (var idx = 0; idx < N; idx++)
                {
                    slice[idx] = FromSigned(slice[idx]);
                }

                Ntt(slice);
                offset += p.EtaPolyBytes;
            }

            for (var i = 0; i < k; i++)
            {
                if (!TryBitUnpackEta(sk.Slice(offset, p.EtaPolyBytes), p.Eta, s2.Slice(i * N, N)))
                {
                    throw new CryptographicException("Invalid ML-DSA private key: s2 coefficient out of range.");
                }

                offset += p.EtaPolyBytes;
            }

            var t0Offset = offset;
            rho.CopyTo(pk.AsSpan(0, 32));

            for (var i = 0; i < k; i++)
            {
                acc.Clear();
                for (var j = 0; j < l; j++)
                {
                    RejNttPoly(rho, (byte)j, (byte)i, aPoly);
                    PointwiseMultiply(aPoly, s1Hat.Slice(j * N, N), prod);
                    PolyAdd(acc, prod);
                }

                NttInv(acc);
                BitUnpackT0(sk.Slice(t0Offset + (i * 416), 416), t0Stored);

                for (var idx = 0; idx < N; idx++)
                {
                    var tVal = AddMod(acc[idx], FromSigned(s2[(i * N) + idx]));
                    Power2Round(tVal, out t1Poly[idx], out var computedT0);
                    if (computedT0 != t0Stored[idx])
                    {
                        throw new CryptographicException("Invalid ML-DSA private key: t0 does not match derived t.");
                    }
                }

                BitPack10(t1Poly, pk.AsSpan(32 + (i * 320), 320));
            }

            Span<byte> computedTr = stackalloc byte[64];
            KeccakCore.Shake256(pk, computedTr);
            if (!SecureMemoryOperations.ConstantTimeEquals(computedTr, storedTr))
            {
                throw new CryptographicException("Invalid ML-DSA private key: tr hash mismatch.");
            }

            return pk;
        }
        finally
        {
            ClearIntSpan(intPool.AsSpan(0, intPoolLen));
            ArrayPool<int>.Shared.Return(intPool);
        }
    }

    private static void ComputeMu(ReadOnlySpan<byte> tr, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> mu)
    {
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        try
        {
            sponge.Absorb(tr);
            sponge.AbsorbByte(0x00);
            sponge.AbsorbByte((byte)context.Length);
            if (!context.IsEmpty)
            {
                sponge.Absorb(context);
            }

            if (!message.IsEmpty)
            {
                sponge.Absorb(message);
            }

            sponge.Squeeze(mu);
        }
        finally
        {
            sponge.Clear();
        }
    }

    private static void RejNttPoly(ReadOnlySpan<byte> rho, byte col, byte row, Span<int> output)
    {
        Span<byte> seed = stackalloc byte[34];
        Span<byte> buf = stackalloc byte[KeccakCore.Shake128Rate];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        var sponge = KeccakCore.KeccakStackSponge.CreateShake128(spongeState);
        try
        {
            rho.CopyTo(seed);
            seed[32] = col;
            seed[33] = row;
            sponge.Absorb(seed);

            var j = 0;
            while (j < N)
            {
                sponge.Squeeze(buf);
                for (var pos = 0; pos < KeccakCore.Shake128Rate && j < N; pos += 3)
                {
                    var val = buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7F) << 16);
                    if (val < Q)
                    {
                        output[j++] = val;
                    }
                }
            }
        }
        finally
        {
            sponge.Clear();
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(buf);
        }
    }

    private static void RejBoundedPoly(ReadOnlySpan<byte> rhoPrime, ushort counter, int eta, Span<int> output)
    {
        Span<byte> seed = stackalloc byte[66];
        Span<byte> buf = stackalloc byte[KeccakCore.Shake256Rate];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        try
        {
            rhoPrime.CopyTo(seed);
            BinaryPrimitives.WriteUInt16LittleEndian(seed.Slice(64, 2), counter);
            sponge.Absorb(seed);

            var j = 0;
            while (j < N)
            {
                sponge.Squeeze(buf);
                for (var pos = 0; pos < KeccakCore.Shake256Rate && j < N; pos++)
                {
                    var b = buf[pos];
                    var z0 = b & 0x0F;
                    var z1 = b >> 4;

                    if (eta == 2)
                    {
                        if (z0 < 15)
                        {
                            output[j++] = 2 - (z0 % 5);
                        }

                        if (z1 < 15 && j < N)
                        {
                            output[j++] = 2 - (z1 % 5);
                        }
                    }
                    else
                    {
                        if (z0 < 9)
                        {
                            output[j++] = 4 - z0;
                        }

                        if (z1 < 9 && j < N)
                        {
                            output[j++] = 4 - z1;
                        }
                    }
                }
            }
        }
        finally
        {
            sponge.Clear();
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(buf);
        }
    }

    private static void ExpandMaskPoly(
        ReadOnlySpan<byte> rhoDoublePrime,
        ushort counter,
        int gamma1,
        int gamma1Bits,
        Span<byte> buf,
        Span<int> output)
    {
        Span<byte> seed = stackalloc byte[66];
        try
        {
            rhoDoublePrime.CopyTo(seed);
            BinaryPrimitives.WriteUInt16LittleEndian(seed.Slice(64, 2), counter);
            KeccakCore.Shake256(seed, buf);
            BitUnpackZ(buf, gamma1, gamma1Bits, output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static void SampleInBall(ReadOnlySpan<byte> seed, int tau, Span<int> output)
    {
        output.Clear();
        Span<byte> buf = stackalloc byte[KeccakCore.Shake256Rate];
        Span<ulong> spongeState = stackalloc ulong[KeccakCore.StateLanes];
        var sponge = KeccakCore.KeccakStackSponge.CreateShake256(spongeState);
        try
        {
            sponge.Absorb(seed);
            sponge.Squeeze(buf);

            var signs = BinaryPrimitives.ReadUInt64LittleEndian(buf[..8]);
            var pos = 8;

            for (var i = N - tau; i < N; i++)
            {
                int j;
                while (true)
                {
                    if (pos == KeccakCore.Shake256Rate)
                    {
                        sponge.Squeeze(buf);
                        pos = 0;
                    }

                    j = buf[pos++];
                    if (j <= i)
                    {
                        break;
                    }
                }

                output[i] = output[j];
                output[j] = (signs & 1UL) == 0 ? 1 : -1;
                signs >>= 1;
            }
        }
        finally
        {
            sponge.Clear();
            SecureMemoryOperations.SecureClear(buf);
        }
    }

    internal static void Ntt(Span<int> w)
    {
        var m = 0;
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            ref var wRef = ref MemoryMarshal.GetReference(w);
            var qVec256 = Vector256.Create(Q);
            var qInvVec256 = Vector256.Create(QInv);

            for (var len = 128; len >= 8; len >>= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var zMont = Vector256.Create(ZetasMont[++m]);
                    for (var j = start; j < start + len; j += 8)
                    {
                        var a = Vector256.LoadUnsafe(ref wRef, (nuint)j);
                        var b = Vector256.LoadUnsafe(ref wRef, (nuint)(j + len));
                        var t = MontMulConst256(b, zMont, qVec256, qInvVec256);
                        AddMod256(a, t, qVec256).StoreUnsafe(ref wRef, (nuint)j);
                        SubMod256(a, t, qVec256).StoreUnsafe(ref wRef, (nuint)(j + len));
                    }
                }
            }

            // len == 4 with Vector128<int>
            var qVec128 = Vector128.Create(Q);
            var qInvVec128 = Vector128.Create(QInv);
            for (var start = 0; start < N; start += 8)
            {
                var zMont = Vector128.Create(ZetasMont[++m]);
                var a = Vector128.LoadUnsafe(ref wRef, (nuint)start);
                var b = Vector128.LoadUnsafe(ref wRef, (nuint)(start + 4));
                var t = MontMulConst128(b, zMont, qVec128, qInvVec128);
                AddMod128(a, t, qVec128).StoreUnsafe(ref wRef, (nuint)start);
                SubMod128(a, t, qVec128).StoreUnsafe(ref wRef, (nuint)(start + 4));
            }

            for (var len = 2; len >= 1; len >>= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var z = Zetas[++m];
                    for (var j = start; j < start + len; j++)
                    {
                        var t = MulMod(z, w[j + len]);
                        w[j + len] = SubMod(w[j], t);
                        w[j] = AddMod(w[j], t);
                    }
                }
            }

            return;
        }

        if (Sse41.IsSupported || AdvSimd.Arm64.IsSupported)
        {
            ref var wRef = ref MemoryMarshal.GetReference(w);
            var qVec128 = Vector128.Create(Q);
            var qInvVec128 = Vector128.Create(QInv);

            for (var len = 128; len >= 4; len >>= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var zMont = Vector128.Create(ZetasMont[++m]);
                    for (var j = start; j < start + len; j += 4)
                    {
                        var a = Vector128.LoadUnsafe(ref wRef, (nuint)j);
                        var b = Vector128.LoadUnsafe(ref wRef, (nuint)(j + len));
                        var t = MontMulConst128(b, zMont, qVec128, qInvVec128);
                        AddMod128(a, t, qVec128).StoreUnsafe(ref wRef, (nuint)j);
                        SubMod128(a, t, qVec128).StoreUnsafe(ref wRef, (nuint)(j + len));
                    }
                }
            }

            for (var len = 2; len >= 1; len >>= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var z = Zetas[++m];
                    for (var j = start; j < start + len; j++)
                    {
                        var t = MulMod(z, w[j + len]);
                        w[j + len] = SubMod(w[j], t);
                        w[j] = AddMod(w[j], t);
                    }
                }
            }

            return;
        }
#endif
        for (var len = 128; len >= 1; len >>= 1)
        {
            for (var start = 0; start < N; start += len << 1)
            {
                var z = Zetas[++m];
                for (var j = start; j < start + len; j++)
                {
                    var t = MulMod(z, w[j + len]);
                    w[j + len] = SubMod(w[j], t);
                    w[j] = AddMod(w[j], t);
                }
            }
        }
    }

    internal static void NttInv(Span<int> w)
    {
        var m = N;
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            for (var len = 1; len <= 2; len <<= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var z = Q - Zetas[--m];
                    for (var j = start; j < start + len; j++)
                    {
                        var t = w[j];
                        w[j] = AddMod(t, w[j + len]);
                        w[j + len] = MulMod(z, SubMod(t, w[j + len]));
                    }
                }
            }

            ref var wRef = ref MemoryMarshal.GetReference(w);
            var qVec128 = Vector128.Create(Q);
            var qInvVec128 = Vector128.Create(QInv);
            for (var start = 0; start < N; start += 8)
            {
                var zMont = Vector128.Create(NegZetasMont[--m]);
                var a = Vector128.LoadUnsafe(ref wRef, (nuint)start);
                var b = Vector128.LoadUnsafe(ref wRef, (nuint)(start + 4));
                AddMod128(a, b, qVec128).StoreUnsafe(ref wRef, (nuint)start);
                var diff = SubMod128(a, b, qVec128);
                MontMulConst128(diff, zMont, qVec128, qInvVec128).StoreUnsafe(ref wRef, (nuint)(start + 4));
            }

            var qVec256 = Vector256.Create(Q);
            var qInvVec256 = Vector256.Create(QInv);
            for (var len = 8; len <= 128; len <<= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var zMont = Vector256.Create(NegZetasMont[--m]);
                    for (var j = start; j < start + len; j += 8)
                    {
                        var a = Vector256.LoadUnsafe(ref wRef, (nuint)j);
                        var b = Vector256.LoadUnsafe(ref wRef, (nuint)(j + len));
                        AddMod256(a, b, qVec256).StoreUnsafe(ref wRef, (nuint)j);
                        var diff = SubMod256(a, b, qVec256);
                        MontMulConst256(diff, zMont, qVec256, qInvVec256).StoreUnsafe(ref wRef, (nuint)(j + len));
                    }
                }
            }

            var invMont = Vector256.Create(Inv256Mont);
            for (var j = 0; j < N; j += 8)
            {
                var v = Vector256.LoadUnsafe(ref wRef, (nuint)j);
                MontMulConst256(v, invMont, qVec256, qInvVec256).StoreUnsafe(ref wRef, (nuint)j);
            }

            return;
        }

        if (Sse41.IsSupported || AdvSimd.Arm64.IsSupported)
        {
            for (var len = 1; len <= 2; len <<= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var z = Q - Zetas[--m];
                    for (var j = start; j < start + len; j++)
                    {
                        var t = w[j];
                        w[j] = AddMod(t, w[j + len]);
                        w[j + len] = MulMod(z, SubMod(t, w[j + len]));
                    }
                }
            }

            ref var wRef = ref MemoryMarshal.GetReference(w);
            var qVec128 = Vector128.Create(Q);
            var qInvVec128 = Vector128.Create(QInv);
            for (var len = 4; len <= 128; len <<= 1)
            {
                for (var start = 0; start < N; start += len << 1)
                {
                    var zMont = Vector128.Create(NegZetasMont[--m]);
                    for (var j = start; j < start + len; j += 4)
                    {
                        var a = Vector128.LoadUnsafe(ref wRef, (nuint)j);
                        var b = Vector128.LoadUnsafe(ref wRef, (nuint)(j + len));
                        AddMod128(a, b, qVec128).StoreUnsafe(ref wRef, (nuint)j);
                        var diff = SubMod128(a, b, qVec128);
                        MontMulConst128(diff, zMont, qVec128, qInvVec128).StoreUnsafe(ref wRef, (nuint)(j + len));
                    }
                }
            }

            var invMont = Vector128.Create(Inv256Mont);
            for (var j = 0; j < N; j += 4)
            {
                var v = Vector128.LoadUnsafe(ref wRef, (nuint)j);
                MontMulConst128(v, invMont, qVec128, qInvVec128).StoreUnsafe(ref wRef, (nuint)j);
            }

            return;
        }
#endif
        for (var len = 1; len <= 128; len <<= 1)
        {
            for (var start = 0; start < N; start += len << 1)
            {
                var z = Q - Zetas[--m];
                for (var j = start; j < start + len; j++)
                {
                    var t = w[j];
                    w[j] = AddMod(t, w[j + len]);
                    w[j + len] = MulMod(z, SubMod(t, w[j + len]));
                }
            }
        }

        for (var j = 0; j < N; j++)
        {
            w[j] = MulMod(w[j], Inv256ModQ);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void PointwiseMultiply(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> c)
    {
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            ref var aRef = ref MemoryMarshal.GetReference(a);
            ref var bRef = ref MemoryMarshal.GetReference(b);
            ref var cRef = ref MemoryMarshal.GetReference(c);
            var qVec = Vector256.Create(Q);
            var qInvVec = Vector256.Create(QInv);
            var r2Vec = Vector256.Create(R2ModQ);

            for (nuint i = 0; i < N; i += 8)
            {
                var va = Vector256.LoadUnsafe(ref aRef, i);
                var vb = Vector256.LoadUnsafe(ref bRef, i);
                var abRInv = MontMul256(va, vb, qVec, qInvVec);
                MontMulConst256(abRInv, r2Vec, qVec, qInvVec).StoreUnsafe(ref cRef, i);
            }

            return;
        }

        if (Sse41.IsSupported || AdvSimd.Arm64.IsSupported)
        {
            ref var aRef = ref MemoryMarshal.GetReference(a);
            ref var bRef = ref MemoryMarshal.GetReference(b);
            ref var cRef = ref MemoryMarshal.GetReference(c);
            var qVec = Vector128.Create(Q);
            var qInvVec = Vector128.Create(QInv);
            var r2Vec = Vector128.Create(R2ModQ);

            for (nuint i = 0; i < N; i += 4)
            {
                var va = Vector128.LoadUnsafe(ref aRef, i);
                var vb = Vector128.LoadUnsafe(ref bRef, i);
                var abRInv = MontMul128(va, vb, qVec, qInvVec);
                MontMulConst128(abRInv, r2Vec, qVec, qInvVec).StoreUnsafe(ref cRef, i);
            }

            return;
        }
#endif
        for (var i = 0; i < N; i++)
        {
            c[i] = MulMod(a[i], b[i]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void PolyAdd(Span<int> acc, ReadOnlySpan<int> addend)
    {
#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var accRef = ref MemoryMarshal.GetReference(acc);
            ref var addRef = ref MemoryMarshal.GetReference(addend);
            var qVec = Vector256.Create(Q);
            for (nuint i = 0; i < N; i += 8)
            {
                var a = Vector256.LoadUnsafe(ref accRef, i);
                var b = Vector256.LoadUnsafe(ref addRef, i);
                AddMod256(a, b, qVec).StoreUnsafe(ref accRef, i);
            }

            return;
        }

        if (Vector128.IsHardwareAccelerated)
        {
            ref var accRef = ref MemoryMarshal.GetReference(acc);
            ref var addRef = ref MemoryMarshal.GetReference(addend);
            var qVec = Vector128.Create(Q);
            for (nuint i = 0; i < N; i += 4)
            {
                var a = Vector128.LoadUnsafe(ref accRef, i);
                var b = Vector128.LoadUnsafe(ref addRef, i);
                AddMod128(a, b, qVec).StoreUnsafe(ref accRef, i);
            }

            return;
        }
#endif
        for (var i = 0; i < N; i++)
        {
            acc[i] = AddMod(acc[i], addend[i]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void PolySub(Span<int> acc, ReadOnlySpan<int> subtrahend)
    {
#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var accRef = ref MemoryMarshal.GetReference(acc);
            ref var subRef = ref MemoryMarshal.GetReference(subtrahend);
            var qVec = Vector256.Create(Q);
            for (nuint i = 0; i < N; i += 8)
            {
                var a = Vector256.LoadUnsafe(ref accRef, i);
                var b = Vector256.LoadUnsafe(ref subRef, i);
                SubMod256(a, b, qVec).StoreUnsafe(ref accRef, i);
            }

            return;
        }

        if (Vector128.IsHardwareAccelerated)
        {
            ref var accRef = ref MemoryMarshal.GetReference(acc);
            ref var subRef = ref MemoryMarshal.GetReference(subtrahend);
            var qVec = Vector128.Create(Q);
            for (nuint i = 0; i < N; i += 4)
            {
                var a = Vector128.LoadUnsafe(ref accRef, i);
                var b = Vector128.LoadUnsafe(ref subRef, i);
                SubMod128(a, b, qVec).StoreUnsafe(ref accRef, i);
            }

            return;
        }
#endif
        for (var i = 0; i < N; i++)
        {
            acc[i] = SubMod(acc[i], subtrahend[i]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void PolyReduce(Span<int> poly)
    {
#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var pRef = ref MemoryMarshal.GetReference(poly);
            var qVec = Vector256.Create(Q);
            var half23 = Vector256.Create(1 << 22);
            for (nuint i = 0; i < N; i += 8)
            {
                var v = Vector256.LoadUnsafe(ref pRef, i);
                var t = Vector256.ShiftRightArithmetic(v + half23, 23);
                var r = v - Vector256.Multiply(t, qVec);
                r += qVec & Vector256.ShiftRightArithmetic(r, 31);
                r.StoreUnsafe(ref pRef, i);
            }

            return;
        }

        if (Vector128.IsHardwareAccelerated)
        {
            ref var pRef = ref MemoryMarshal.GetReference(poly);
            var qVec = Vector128.Create(Q);
            var half23 = Vector128.Create(1 << 22);
            for (nuint i = 0; i < N; i += 4)
            {
                var v = Vector128.LoadUnsafe(ref pRef, i);
                var t = Vector128.ShiftRightArithmetic(v + half23, 23);
                var r = v - Vector128.Multiply(t, qVec);
                r += qVec & Vector128.ShiftRightArithmetic(r, 31);
                r.StoreUnsafe(ref pRef, i);
            }

            return;
        }
#endif
        for (var i = 0; i < N; i++)
        {
            var v = poly[i];
            var t = (v + (1 << 22)) >> 23;
            var r = v - (t * Q);
            r += Q & (r >> 31);
            poly[i] = r;
        }
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> AddMod256(Vector256<int> a, Vector256<int> b, Vector256<int> qVec)
    {
        var diff = a + b - qVec;
        return diff + (qVec & Vector256.ShiftRightArithmetic(diff, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> SubMod256(Vector256<int> a, Vector256<int> b, Vector256<int> qVec)
    {
        var diff = a - b;
        return diff + (qVec & Vector256.ShiftRightArithmetic(diff, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> MontMulConst256(
        Vector256<int> a,
        Vector256<int> bBroadcast,
        Vector256<int> qVec,
        Vector256<int> qInvVec)
    {
        var pEven = Avx2.Multiply(a, bBroadcast);
        var tEven = Avx2.Multiply(pEven.AsInt32(), qInvVec);
        var diffEven = pEven - Avx2.Multiply(tEven.AsInt32(), qVec);

        var aOdd = Avx2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
        var pOdd = Avx2.Multiply(aOdd, bBroadcast);
        var tOdd = Avx2.Multiply(pOdd.AsInt32(), qInvVec);
        var diffOdd = pOdd - Avx2.Multiply(tOdd.AsInt32(), qVec);

        var evenRes = Avx2.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
        var res = evenRes | diffOdd.AsInt32();
        return res + (qVec & Vector256.ShiftRightArithmetic(res, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> MontMul256(
        Vector256<int> a,
        Vector256<int> b,
        Vector256<int> qVec,
        Vector256<int> qInvVec)
    {
        var pEven = Avx2.Multiply(a, b);
        var tEven = Avx2.Multiply(pEven.AsInt32(), qInvVec);
        var diffEven = pEven - Avx2.Multiply(tEven.AsInt32(), qVec);

        var aOdd = Avx2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
        var bOdd = Avx2.ShiftRightLogical(b.AsUInt64(), 32).AsInt32();
        var pOdd = Avx2.Multiply(aOdd, bOdd);
        var tOdd = Avx2.Multiply(pOdd.AsInt32(), qInvVec);
        var diffOdd = pOdd - Avx2.Multiply(tOdd.AsInt32(), qVec);

        var evenRes = Avx2.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
        var res = evenRes | diffOdd.AsInt32();
        return res + (qVec & Vector256.ShiftRightArithmetic(res, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<int> AddMod128(Vector128<int> a, Vector128<int> b, Vector128<int> qVec)
    {
        var diff = a + b - qVec;
        return diff + (qVec & Vector128.ShiftRightArithmetic(diff, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<int> SubMod128(Vector128<int> a, Vector128<int> b, Vector128<int> qVec)
    {
        var diff = a - b;
        return diff + (qVec & Vector128.ShiftRightArithmetic(diff, 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<int> MontMulConst128(
        Vector128<int> a,
        Vector128<int> bBroadcast,
        Vector128<int> qVec,
        Vector128<int> qInvVec)
    {
        if (Sse41.IsSupported)
        {
            var pEven = Sse41.Multiply(a, bBroadcast);
            var tEven = Sse41.Multiply(pEven.AsInt32(), qInvVec);
            var diffEven = pEven - Sse41.Multiply(tEven.AsInt32(), qVec);

            var aOdd = Sse2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
            var pOdd = Sse41.Multiply(aOdd, bBroadcast);
            var tOdd = Sse41.Multiply(pOdd.AsInt32(), qInvVec);
            var diffOdd = pOdd - Sse41.Multiply(tOdd.AsInt32(), qVec);

            var evenRes = Sse2.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
            var res = evenRes | diffOdd.AsInt32();
            return res + (qVec & Vector128.ShiftRightArithmetic(res, 31));
        }

        return MontMulArm128(a, bBroadcast, qVec, qInvVec);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<int> MontMul128(
        Vector128<int> a,
        Vector128<int> b,
        Vector128<int> qVec,
        Vector128<int> qInvVec)
    {
        if (Sse41.IsSupported)
        {
            var pEven = Sse41.Multiply(a, b);
            var tEven = Sse41.Multiply(pEven.AsInt32(), qInvVec);
            var diffEven = pEven - Sse41.Multiply(tEven.AsInt32(), qVec);

            var aOdd = Sse2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
            var bOdd = Sse2.ShiftRightLogical(b.AsUInt64(), 32).AsInt32();
            var pOdd = Sse41.Multiply(aOdd, bOdd);
            var tOdd = Sse41.Multiply(pOdd.AsInt32(), qInvVec);
            var diffOdd = pOdd - Sse41.Multiply(tOdd.AsInt32(), qVec);

            var evenRes = Sse2.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
            var res = evenRes | diffOdd.AsInt32();
            return res + (qVec & Vector128.ShiftRightArithmetic(res, 31));
        }

        return MontMulArm128(a, b, qVec, qInvVec);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<int> MontMulArm128(
        Vector128<int> a,
        Vector128<int> b,
        Vector128<int> qVec,
        Vector128<int> qInvVec)
    {
        var q64 = qVec.GetLower();
        var qInv64 = qInvVec.GetLower();

        var pLo = AdvSimd.MultiplyWideningLower(a.GetLower(), b.GetLower());
        var tLo = AdvSimd.MultiplyWideningLower(AdvSimd.ExtractNarrowingLower(pLo), qInv64);
        var diffLo = pLo - AdvSimd.MultiplyWideningLower(AdvSimd.ExtractNarrowingLower(tLo), q64);

        var pHi = AdvSimd.MultiplyWideningUpper(a, b);
        var tHi = AdvSimd.MultiplyWideningLower(AdvSimd.ExtractNarrowingLower(pHi), qInv64);
        var diffHi = pHi - AdvSimd.MultiplyWideningLower(AdvSimd.ExtractNarrowingLower(tHi), q64);

        var res = AdvSimd.Arm64.UnzipOdd(diffLo.AsInt32(), diffHi.AsInt32());
        return res + (qVec & Vector128.ShiftRightArithmetic(res, 31));
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Power2Round(int r, out int r1, out int r0)
    {
        var low = r & ((1 << D) - 1);
        var half = 1 << (D - 1);
        // If low > 4096, subtract 8192 (branchless)
        var mask = (half - low) >> 31; // -1 if low > 4096, 0 otherwise
        r0 = low - ((1 << D) & mask);
        r1 = (r - r0) >> D;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Decompose(int r, int gamma2, out int r1, out int r0)
    {
        var twoGamma2 = gamma2 << 1;
        int m;
        int q1;
        if (gamma2 == (Q - 1) / 88)
        {
            m = 44;
            q1 = (int)(((uint)(r + gamma2 - 1) * RecipGamma2_44) >> ShiftGamma2_44);
        }
        else
        {
            m = 16;
            q1 = (int)(((uint)(r + gamma2 - 1) * RecipGamma2_65_87) >> ShiftGamma2_65_87);
        }

        var rem = r - (q1 * twoGamma2);
        var isMax = (m - 1 - q1) >> 31; // -1 when q1 == m, 0 otherwise
        r1 = q1 & ~isMax;
        r0 = rem + isMax;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int MakeHint(int z, int r, int gamma2)
    {
        Decompose(r, gamma2, out var r1, out _);
        Decompose(AddMod(r, z), gamma2, out var v1, out _);
        return r1 != v1 ? 1 : 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int UseHint(int hint, int r, int gamma2)
    {
        Decompose(r, gamma2, out var r1, out var r0);
        if (hint == 0)
        {
            return r1;
        }

        var m = gamma2 == (Q - 1) / 88 ? 44 : 16;
        if (r0 > 0)
        {
            return r1 == m - 1 ? 0 : r1 + 1;
        }

        return r1 == 0 ? m - 1 : r1 - 1;
    }

    private static void BitPack10(ReadOnlySpan<int> poly, Span<byte> output)
    {
        for (var i = 0; i < N; i += 4)
        {
            var pos = (i >> 2) * 5;
            var a = poly[i];
            var b = poly[i + 1];
            var c = poly[i + 2];
            var d = poly[i + 3];

            output[pos] = (byte)a;
            output[pos + 1] = (byte)((a >> 8) | (b << 2));
            output[pos + 2] = (byte)((b >> 6) | (c << 4));
            output[pos + 3] = (byte)((c >> 4) | (d << 6));
            output[pos + 4] = (byte)(d >> 2);
        }
    }

    private static void BitUnpack10(ReadOnlySpan<byte> input, Span<int> output)
    {
        for (var i = 0; i < N; i += 4)
        {
            var pos = (i >> 2) * 5;
            output[i] = (input[pos] | (input[pos + 1] << 8)) & 0x3FF;
            output[i + 1] = ((input[pos + 1] >> 2) | (input[pos + 2] << 6)) & 0x3FF;
            output[i + 2] = ((input[pos + 2] >> 4) | (input[pos + 3] << 4)) & 0x3FF;
            output[i + 3] = ((input[pos + 3] >> 6) | (input[pos + 4] << 2)) & 0x3FF;
        }
    }

    private static void BitPackEta(ReadOnlySpan<int> poly, int eta, Span<byte> output)
    {
        if (eta == 2)
        {
            for (var i = 0; i < N; i += 8)
            {
                var pos = (i >> 3) * 3;
                var t0 = eta - poly[i];
                var t1 = eta - poly[i + 1];
                var t2 = eta - poly[i + 2];
                var t3 = eta - poly[i + 3];
                var t4 = eta - poly[i + 4];
                var t5 = eta - poly[i + 5];
                var t6 = eta - poly[i + 6];
                var t7 = eta - poly[i + 7];

                output[pos] = (byte)(t0 | (t1 << 3) | (t2 << 6));
                output[pos + 1] = (byte)((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7));
                output[pos + 2] = (byte)((t5 >> 1) | (t6 << 2) | (t7 << 5));
            }
        }
        else
        {
            for (var i = 0; i < N; i += 2)
            {
                var t0 = eta - poly[i];
                var t1 = eta - poly[i + 1];
                output[i >> 1] = (byte)(t0 | (t1 << 4));
            }
        }
    }

    private static void BitUnpackEta(ReadOnlySpan<byte> input, int eta, Span<int> output)
    {
        _ = TryBitUnpackEta(input, eta, output);
    }

    private static bool TryBitUnpackEta(ReadOnlySpan<byte> input, int eta, Span<int> output)
    {
        var maxVal = eta << 1;
        var valid = true;

        if (eta == 2)
        {
            for (var i = 0; i < N; i += 8)
            {
                var pos = (i >> 3) * 3;
                var b0 = input[pos];
                var b1 = input[pos + 1];
                var b2 = input[pos + 2];

                var t0 = b0 & 7;
                var t1 = (b0 >> 3) & 7;
                var t2 = ((b0 >> 6) | (b1 << 2)) & 7;
                var t3 = (b1 >> 1) & 7;
                var t4 = (b1 >> 4) & 7;
                var t5 = ((b1 >> 7) | (b2 << 1)) & 7;
                var t6 = (b2 >> 2) & 7;
                var t7 = (b2 >> 5) & 7;

                if (t0 > maxVal || t1 > maxVal || t2 > maxVal || t3 > maxVal ||
                    t4 > maxVal || t5 > maxVal || t6 > maxVal || t7 > maxVal)
                {
                    valid = false;
                }

                output[i] = eta - t0;
                output[i + 1] = eta - t1;
                output[i + 2] = eta - t2;
                output[i + 3] = eta - t3;
                output[i + 4] = eta - t4;
                output[i + 5] = eta - t5;
                output[i + 6] = eta - t6;
                output[i + 7] = eta - t7;
            }
        }
        else
        {
            for (var i = 0; i < N; i += 2)
            {
                var b = input[i >> 1];
                var t0 = b & 0x0F;
                var t1 = b >> 4;
                if (t0 > maxVal || t1 > maxVal)
                {
                    valid = false;
                }

                output[i] = eta - t0;
                output[i + 1] = eta - t1;
            }
        }

        return valid;
    }

    private static void BitPackT0(ReadOnlySpan<int> poly, Span<byte> output)
    {
        const int half = 1 << (D - 1);
        for (var i = 0; i < N; i += 8)
        {
            var pos = (i >> 3) * 13;
            var t0 = half - poly[i];
            var t1 = half - poly[i + 1];
            var t2 = half - poly[i + 2];
            var t3 = half - poly[i + 3];
            var t4 = half - poly[i + 4];
            var t5 = half - poly[i + 5];
            var t6 = half - poly[i + 6];
            var t7 = half - poly[i + 7];

            output[pos] = (byte)t0;
            output[pos + 1] = (byte)((t0 >> 8) | (t1 << 5));
            output[pos + 2] = (byte)(t1 >> 3);
            output[pos + 3] = (byte)((t1 >> 11) | (t2 << 2));
            output[pos + 4] = (byte)((t2 >> 6) | (t3 << 7));
            output[pos + 5] = (byte)(t3 >> 1);
            output[pos + 6] = (byte)((t3 >> 9) | (t4 << 4));
            output[pos + 7] = (byte)(t4 >> 4);
            output[pos + 8] = (byte)((t4 >> 12) | (t5 << 1));
            output[pos + 9] = (byte)((t5 >> 7) | (t6 << 6));
            output[pos + 10] = (byte)(t6 >> 2);
            output[pos + 11] = (byte)((t6 >> 10) | (t7 << 3));
            output[pos + 12] = (byte)(t7 >> 5);
        }
    }

    private static void BitUnpackT0(ReadOnlySpan<byte> input, Span<int> output)
    {
        const int half = 1 << (D - 1);
        for (var i = 0; i < N; i += 8)
        {
            var pos = (i >> 3) * 13;
            output[i] = half - ((input[pos] | (input[pos + 1] << 8)) & 0x1FFF);
            output[i + 1] = half - (((input[pos + 1] >> 5) | (input[pos + 2] << 3) | (input[pos + 3] << 11)) & 0x1FFF);
            output[i + 2] = half - (((input[pos + 3] >> 2) | (input[pos + 4] << 6)) & 0x1FFF);
            output[i + 3] = half - (((input[pos + 4] >> 7) | (input[pos + 5] << 1) | (input[pos + 6] << 9)) & 0x1FFF);
            output[i + 4] = half - (((input[pos + 6] >> 4) | (input[pos + 7] << 4) | (input[pos + 8] << 12)) & 0x1FFF);
            output[i + 5] = half - (((input[pos + 8] >> 1) | (input[pos + 9] << 7)) & 0x1FFF);
            output[i + 6] = half - (((input[pos + 9] >> 6) | (input[pos + 10] << 2) | (input[pos + 11] << 10)) & 0x1FFF);
            output[i + 7] = half - (((input[pos + 11] >> 3) | (input[pos + 12] << 5)) & 0x1FFF);
        }
    }

    private static void BitPackZ(ReadOnlySpan<int> poly, int gamma1, int gamma1Bits, Span<byte> output)
    {
        if (gamma1Bits == 17)
        {
            // 18 bits per coefficient -> 4 coeffs = 9 bytes
            for (var i = 0; i < N; i += 4)
            {
                var pos = (i >> 2) * 9;
                var t0 = gamma1 - poly[i];
                var t1 = gamma1 - poly[i + 1];
                var t2 = gamma1 - poly[i + 2];
                var t3 = gamma1 - poly[i + 3];

                output[pos] = (byte)t0;
                output[pos + 1] = (byte)(t0 >> 8);
                output[pos + 2] = (byte)((t0 >> 16) | (t1 << 2));
                output[pos + 3] = (byte)(t1 >> 6);
                output[pos + 4] = (byte)((t1 >> 14) | (t2 << 4));
                output[pos + 5] = (byte)(t2 >> 4);
                output[pos + 6] = (byte)((t2 >> 12) | (t3 << 6));
                output[pos + 7] = (byte)(t3 >> 2);
                output[pos + 8] = (byte)(t3 >> 10);
            }
        }
        else
        {
            // 20 bits per coefficient -> 2 coeffs = 5 bytes
            for (var i = 0; i < N; i += 2)
            {
                var pos = (i >> 1) * 5;
                var t0 = gamma1 - poly[i];
                var t1 = gamma1 - poly[i + 1];

                output[pos] = (byte)t0;
                output[pos + 1] = (byte)(t0 >> 8);
                output[pos + 2] = (byte)((t0 >> 16) | (t1 << 4));
                output[pos + 3] = (byte)(t1 >> 4);
                output[pos + 4] = (byte)(t1 >> 12);
            }
        }
    }

    private static void BitUnpackZ(ReadOnlySpan<byte> input, int gamma1, int gamma1Bits, Span<int> output)
    {
        if (gamma1Bits == 17)
        {
            for (var i = 0; i < N; i += 4)
            {
                var pos = (i >> 2) * 9;
                output[i] = gamma1 - ((input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16)) & 0x3FFFF);
                output[i + 1] = gamma1 - (((input[pos + 2] >> 2) | (input[pos + 3] << 6) | (input[pos + 4] << 14)) & 0x3FFFF);
                output[i + 2] = gamma1 - (((input[pos + 4] >> 4) | (input[pos + 5] << 4) | (input[pos + 6] << 12)) & 0x3FFFF);
                output[i + 3] = gamma1 - (((input[pos + 6] >> 6) | (input[pos + 7] << 2) | (input[pos + 8] << 10)) & 0x3FFFF);
            }
        }
        else
        {
            for (var i = 0; i < N; i += 2)
            {
                var pos = (i >> 1) * 5;
                output[i] = gamma1 - ((input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16)) & 0xFFFFF);
                output[i + 1] = gamma1 - (((input[pos + 2] >> 4) | (input[pos + 3] << 4) | (input[pos + 4] << 12)) & 0xFFFFF);
            }
        }
    }

    private static void BitPackW1(ReadOnlySpan<int> poly, int bits, Span<byte> output)
    {
        if (bits == 6)
        {
            for (var i = 0; i < N; i += 4)
            {
                var pos = (i >> 2) * 3;
                output[pos] = (byte)(poly[i] | (poly[i + 1] << 6));
                output[pos + 1] = (byte)((poly[i + 1] >> 2) | (poly[i + 2] << 4));
                output[pos + 2] = (byte)((poly[i + 2] >> 4) | (poly[i + 3] << 2));
            }
        }
        else
        {
            for (var i = 0; i < N; i += 2)
            {
                output[i >> 1] = (byte)(poly[i] | (poly[i + 1] << 4));
            }
        }
    }

    private static void HintBitPack(ReadOnlySpan<int> h, int k, int omega, Span<byte> output)
    {
        output.Clear();
        var index = 0;
        for (var i = 0; i < k; i++)
        {
            var baseIdx = i * N;
            for (var j = 0; j < N; j++)
            {
                if (h[baseIdx + j] != 0)
                {
                    output[index++] = (byte)j;
                }
            }

            output[omega + i] = (byte)index;
        }
    }

    private static bool TryHintBitUnpack(ReadOnlySpan<byte> input, int k, int omega, Span<int> h)
    {
        h.Clear();
        var index = 0;
        for (var i = 0; i < k; i++)
        {
            var limit = input[omega + i];
            if (limit < index || limit > omega)
            {
                return false;
            }

            var first = index;
            var baseIdx = i * N;
            while (index < limit)
            {
                if (index > first && input[index - 1] >= input[index])
                {
                    return false;
                }

                h[baseIdx + input[index]] = 1;
                index++;
            }
        }

        for (var i = index; i < omega; i++)
        {
            if (input[i] != 0)
            {
                return false;
            }
        }

        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int FromSigned(int x) => x + (Q & (x >> 31));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int CenterMod(int a)
    {
        var diff = a - HalfQ;
        return a - (Q & ~((diff - 1) >> 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int Abs(int x)
    {
        var mask = x >> 31;
        return (x ^ mask) - mask;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int AddMod(int a, int b)
    {
        var sum = a + b;
        return sum - (Q & ~((sum - Q) >> 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int SubMod(int a, int b)
    {
        var diff = a - b;
        return diff + (Q & (diff >> 31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int MulMod(int a, int b)
    {
        var prod = (ulong)a * (ulong)b;
        var quo = ((prod >> 20) * BarrettQMul) >> 32;
        var rem = (long)prod - (long)(quo * Q);
        rem -= Q & ~((rem - Q) >> 63);
        rem -= Q & ~((rem - Q) >> 63);
        return (int)rem;
    }

    private static int BitRev8(int value)
    {
        var result = 0;
        for (var i = 0; i < 8; i++)
        {
            result = (result << 1) | ((value >> i) & 1);
        }

        return result;
    }

    private static int ModPow(int baseVal, int exponent, int modulus)
    {
        long result = 1;
        long b = baseVal % modulus;
        var e = exponent;
        while (e > 0)
        {
            if ((e & 1) != 0)
            {
                result = (result * b) % modulus;
            }

            b = (b * b) % modulus;
            e >>= 1;
        }

        return (int)result;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ClearIntSpan(Span<int> span)
    {
        SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(span));
    }
}
