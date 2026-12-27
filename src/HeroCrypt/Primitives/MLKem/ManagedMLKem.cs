using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.MLKem;

/// <summary>
/// Pure-managed NIST FIPS 203 ML-KEM implementation (ML-KEM-512, ML-KEM-768, ML-KEM-1024).
/// Provides portable post-quantum key encapsulation across all target frameworks and operating systems.
/// </summary>
internal static class ManagedMLKem
{
    private const int N = 256;
    private const int Q = 3329;
    private const int Inv128ModQ = 3303;
    private const uint BarrettQMul = 1290167U; // floor(2^32 / 3329)
    private const ulong CompressRecip = 10321340UL; // ceil(2^36 / (2 * 3329))

    internal const int SeedSize = 64;
    internal const int SharedSecretSize = 32;

    private static readonly int[] Zetas = new int[128];
    private static readonly int[] GammaZetas = new int[128];

    static ManagedMLKem()
    {
        for (var i = 0; i < 128; i++)
        {
            var rev = BitRev7(i);
            Zetas[i] = ModPow(17, rev, Q);
            GammaZetas[i] = ModPow(17, (2 * rev) + 1, Q);
        }
    }

    internal readonly struct Parameters
    {
        internal readonly MLKemCore.SecurityLevel Level;
        internal readonly int K;
        internal readonly int Eta1;
        internal readonly int Eta2;
        internal readonly int Du;
        internal readonly int Dv;
        internal readonly int EncapsulationKeySize;
        internal readonly int DecapsulationKeySize;
        internal readonly int CiphertextSize;
        internal readonly string Oid;

        private Parameters(MLKemCore.SecurityLevel level, int k, int eta1, int eta2, int du, int dv, string oid)
        {
            Level = level;
            K = k;
            Eta1 = eta1;
            Eta2 = eta2;
            Du = du;
            Dv = dv;
            EncapsulationKeySize = (384 * k) + 32;
            DecapsulationKeySize = (768 * k) + 96;
            CiphertextSize = 32 * ((du * k) + dv);
            Oid = oid;
        }

        internal static readonly Parameters MLKem512 = new(MLKemCore.SecurityLevel.MLKem512, 2, 3, 2, 10, 4, PqcPemHelper.MlKem512Oid);
        internal static readonly Parameters MLKem768 = new(MLKemCore.SecurityLevel.MLKem768, 3, 2, 2, 10, 4, PqcPemHelper.MlKem768Oid);
        internal static readonly Parameters MLKem1024 = new(MLKemCore.SecurityLevel.MLKem1024, 4, 2, 2, 11, 5, PqcPemHelper.MlKem1024Oid);

        internal static Parameters FromLevel(MLKemCore.SecurityLevel level)
        {
            return level switch
            {
                MLKemCore.SecurityLevel.MLKem512 => MLKem512,
                MLKemCore.SecurityLevel.MLKem768 => MLKem768,
                MLKemCore.SecurityLevel.MLKem1024 => MLKem1024,
                _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
            };
        }

        internal static Parameters FromOid(string oid)
        {
            return oid switch
            {
                PqcPemHelper.MlKem512Oid => MLKem512,
                PqcPemHelper.MlKem768Oid => MLKem768,
                PqcPemHelper.MlKem1024Oid => MLKem1024,
                _ => throw new CryptographicException($"Unsupported ML-KEM OID '{oid}'.")
            };
        }
    }

    internal sealed class KeyState : IDisposable
    {
        private byte[]? decapsulationKey;
        private byte[]? seed;
        private readonly byte[] encapsulationKey;
        private bool disposed;

        internal Parameters Params { get; }

        internal bool HasPrivateKey => decapsulationKey != null;

        internal bool HasSeed => seed != null;

        internal KeyState(Parameters parameters, byte[] encapsulationKey, byte[]? decapsulationKey, byte[]? seed)
        {
            Params = parameters;
            this.encapsulationKey = encapsulationKey;
            this.decapsulationKey = decapsulationKey;
            this.seed = seed;
        }

        internal byte[] ExportEncapsulationKey()
        {
            ThrowIfDisposed();
            return (byte[])encapsulationKey.Clone();
        }

        internal void ExportEncapsulationKey(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (destination.Length != encapsulationKey.Length)
            {
                throw new ArgumentException($"Destination buffer must be exactly {encapsulationKey.Length} bytes.", nameof(destination));
            }

            encapsulationKey.AsSpan().CopyTo(destination);
        }

        internal byte[] ExportDecapsulationKey()
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return (byte[])decapsulationKey!.Clone();
        }

        internal void ExportDecapsulationKey(Span<byte> destination)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            if (destination.Length != decapsulationKey!.Length)
            {
                throw new ArgumentException($"Destination buffer must be exactly {decapsulationKey.Length} bytes.", nameof(destination));
            }

            decapsulationKey.AsSpan().CopyTo(destination);
        }

        internal byte[] ExportPrivateSeed()
        {
            ThrowIfDisposed();
            if (seed == null)
            {
                throw new CryptographicException("Private seed is not available for this ML-KEM key.");
            }

            return (byte[])seed.Clone();
        }

        internal void ExportPrivateSeed(Span<byte> destination)
        {
            ThrowIfDisposed();
            if (seed == null)
            {
                throw new CryptographicException("Private seed is not available for this ML-KEM key.");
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
            return PqcPemHelper.EncodeSubjectPublicKeyInfo(Params.Oid, encapsulationKey);
        }

        internal bool TryExportSubjectPublicKeyInfo(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
            return PqcPemHelper.TryEncodeSubjectPublicKeyInfo(Params.Oid, encapsulationKey, destination, out bytesWritten);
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
                : PqcPemHelper.EncodePkcs8PrivateKey(Params.Oid, decapsulationKey!, isSeed: false);
        }

        internal bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            return seed != null
                ? PqcPemHelper.TryEncodePkcs8PrivateKey(Params.Oid, seed, isSeed: true, destination, out bytesWritten)
                : PqcPemHelper.TryEncodePkcs8PrivateKey(Params.Oid, decapsulationKey!, isSeed: false, destination, out bytesWritten);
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

        internal void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
        {
            ThrowIfDisposed();
            ManagedMLKem.Encapsulate(Params, encapsulationKey, ciphertext, sharedSecret);
        }

        internal void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            ThrowIfDisposed();
            EnsurePrivateKey();
            ManagedMLKem.Decapsulate(Params, decapsulationKey!, ciphertext, sharedSecret);
        }

        /// <summary>Disposes this key state and securely clears private material.</summary>

        public void Dispose()
        {
            if (!disposed)
            {
                if (decapsulationKey != null)
                {
                    SecureMemoryOperations.SecureClear(decapsulationKey);
                    decapsulationKey = null;
                }

                if (seed != null)
                {
                    SecureMemoryOperations.SecureClear(seed);
                    seed = null;
                }

                disposed = true;
            }
        }

        private void EnsurePrivateKey()
        {
            if (decapsulationKey == null)
            {
                throw new CryptographicException("This ML-KEM key instance contains only a public key.");
            }
        }

        private void ThrowIfDisposed()
        {
            PqcPemHelper.ThrowIfDisposed(disposed, this);
        }
    }

    internal static KeyState GenerateKey(MLKemCore.SecurityLevel level)
    {
        var p = Parameters.FromLevel(level);
        var seed = new byte[SeedSize];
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

    internal static KeyState ImportPrivateSeed(MLKemCore.SecurityLevel level, ReadOnlySpan<byte> seed)
    {
        return ImportPrivateSeed(Parameters.FromLevel(level), seed);
    }

    internal static KeyState ImportPrivateSeed(Parameters p, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedSize)
        {
            throw new ArgumentException($"ML-KEM private seed must be exactly {SeedSize} bytes.", nameof(seed));
        }

        var ek = new byte[p.EncapsulationKeySize];
        var dk = new byte[p.DecapsulationKeySize];
        var seedCopy = seed.ToArray();
        try
        {
            KeyGenInternal(p, seed[..32], seed.Slice(32, 32), ek, dk);
            var result = new KeyState(p, ek, dk, seedCopy);
            dk = null!;
            seedCopy = null!;
            return result;
        }
        finally
        {
            if (dk != null)
            {
                SecureMemoryOperations.SecureClear(dk);
            }

            if (seedCopy != null)
            {
                SecureMemoryOperations.SecureClear(seedCopy);
            }
        }
    }

    internal static KeyState ImportDecapsulationKey(MLKemCore.SecurityLevel level, ReadOnlySpan<byte> decapsulationKey)
    {
        return ImportDecapsulationKey(Parameters.FromLevel(level), decapsulationKey);
    }

    internal static KeyState ImportDecapsulationKey(Parameters p, ReadOnlySpan<byte> decapsulationKey)
    {
        if (decapsulationKey.Length != p.DecapsulationKeySize)
        {
            throw new ArgumentException(
                $"ML-KEM decapsulation key must be exactly {p.DecapsulationKeySize} bytes.",
                nameof(decapsulationKey));
        }

        ValidateDecapsulationKey(p, decapsulationKey);

        var ekOffset = 384 * p.K;
        var ek = decapsulationKey.Slice(ekOffset, p.EncapsulationKeySize).ToArray();
        var dk = decapsulationKey.ToArray();
        return new KeyState(p, ek, dk, seed: null);
    }

    internal static KeyState ImportEncapsulationKey(MLKemCore.SecurityLevel level, ReadOnlySpan<byte> encapsulationKey)
    {
        return ImportEncapsulationKey(Parameters.FromLevel(level), encapsulationKey);
    }

    internal static KeyState ImportEncapsulationKey(Parameters p, ReadOnlySpan<byte> encapsulationKey)
    {
        if (encapsulationKey.Length != p.EncapsulationKeySize)
        {
            throw new ArgumentException(
                $"ML-KEM encapsulation key must be exactly {p.EncapsulationKeySize} bytes.",
                nameof(encapsulationKey));
        }

        ValidateEncapsulationKey(p, encapsulationKey);
        return new KeyState(p, encapsulationKey.ToArray(), decapsulationKey: null, seed: null);
    }

    internal static KeyState ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> spkiDer)
    {
        var (oid, rawPublicKey) = PqcPemHelper.DecodeSubjectPublicKeyInfo(spkiDer);
        var p = Parameters.FromOid(oid);
        if (rawPublicKey.Length != p.EncapsulationKeySize)
        {
            throw new CryptographicException(
                $"Invalid ML-KEM SubjectPublicKeyInfo: expected {p.EncapsulationKeySize}-byte encapsulation key, found {rawPublicKey.Length} bytes.");
        }

        ValidateEncapsulationKey(p, rawPublicKey);
        return new KeyState(p, rawPublicKey, decapsulationKey: null, seed: null);
    }

    internal static KeyState ImportPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8Der)
    {
        var (oid, seed, expanded) = PqcPemHelper.DecodePkcs8PrivateKey(pkcs8Der);
        try
        {
            var p = Parameters.FromOid(oid);
            if (seed != null && expanded != null)
            {
                if (seed.Length != SeedSize || expanded.Length != p.DecapsulationKeySize)
                {
                    throw new CryptographicException("Invalid ML-KEM PKCS#8 private key lengths.");
                }

                var derived = ImportPrivateSeed(p, seed);
                var derivedDk = derived.ExportDecapsulationKey();
                try
                {
                    if (!SecureMemoryOperations.ConstantTimeEquals(derivedDk, expanded))
                    {
                        derived.Dispose();
                        throw new CryptographicException("ML-KEM PKCS#8 private key seed and expanded key do not match.");
                    }

                    return derived;
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(derivedDk);
                }
            }

            if (seed != null)
            {
                if (seed.Length != SeedSize)
                {
                    throw new CryptographicException($"Invalid ML-KEM PKCS#8 seed length: expected {SeedSize}, found {seed.Length}.");
                }

                return ImportPrivateSeed(p, seed);
            }

            if (expanded != null)
            {
                if (expanded.Length != p.DecapsulationKeySize)
                {
                    throw new CryptographicException(
                        $"Invalid ML-KEM PKCS#8 expanded key length: expected {p.DecapsulationKeySize}, found {expanded.Length}.");
                }

                return ImportDecapsulationKey(p, expanded);
            }

            throw new CryptographicException("Invalid ML-KEM PKCS#8 private key.");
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
    /// FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z).
    /// </summary>
    internal static void KeyGenInternal(
        Parameters p,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> z,
        Span<byte> ek,
        Span<byte> dk)
    {
        var k = p.K;
        var ekPkeLen = (384 * k) + 32;
        var dkPkeLen = 384 * k;

        Span<byte> gInput = stackalloc byte[33];
        Span<byte> gOutput = stackalloc byte[64];
        var s = new int[k * N];
        var e = new int[k * N];
        var t = new int[k * N];
        var aRow = new int[N];
        var prod = new int[N];
        var prfBuf = new byte[64 * p.Eta1];

        try
        {
            // (rho, sigma) = G(d || k)
            d.CopyTo(gInput);
            gInput[32] = (byte)k;
            KeccakCore.Sha3_512(gInput, gOutput);

            var rho = gOutput[..32];
            var sigma = gOutput.Slice(32, 32);

            // Sample secret vector s and error vector e
            byte nonce = 0;
            for (var i = 0; i < k; i++)
            {
                Prf(sigma, nonce++, prfBuf);
                SamplePolyCbd(prfBuf, p.Eta1, s.AsSpan(i * N, N));
                Ntt(s.AsSpan(i * N, N));
            }

            for (var i = 0; i < k; i++)
            {
                Prf(sigma, nonce++, prfBuf);
                SamplePolyCbd(prfBuf, p.Eta1, e.AsSpan(i * N, N));
                Ntt(e.AsSpan(i * N, N));
            }

            // t_hat = A_hat * s_hat + e_hat
            for (var i = 0; i < k; i++)
            {
                var tSlice = t.AsSpan(i * N, N);
                tSlice.Clear();
                for (var j = 0; j < k; j++)
                {
                    SampleNtt(rho, (byte)j, (byte)i, aRow);
                    MultiplyNtts(aRow, s.AsSpan(j * N, N), prod);
                    PolyAdd(tSlice, prod);
                }

                PolyAdd(tSlice, e.AsSpan(i * N, N));
            }

            // ek_pke = ByteEncode_12(t_hat) || rho
            for (var i = 0; i < k; i++)
            {
                ByteEncode12(t.AsSpan(i * N, N), ek.Slice(i * 384, 384));
            }

            rho.CopyTo(ek.Slice(384 * k, 32));

            // dk = dk_pke || ek || H(ek) || z
            for (var i = 0; i < k; i++)
            {
                ByteEncode12(s.AsSpan(i * N, N), dk.Slice(i * 384, 384));
            }

            ek[..ekPkeLen].CopyTo(dk.Slice(dkPkeLen, ekPkeLen));
            KeccakCore.Sha3_256(ek[..ekPkeLen], dk.Slice(dkPkeLen + ekPkeLen, 32));
            z.CopyTo(dk.Slice(dkPkeLen + ekPkeLen + 32, 32));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(gInput);
            SecureMemoryOperations.SecureClear(gOutput);
            SecureMemoryOperations.SecureClear(prfBuf);
            ClearIntArray(s);
            ClearIntArray(e);
            ClearIntArray(t);
            ClearIntArray(aRow);
            ClearIntArray(prod);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 20: ML-KEM.Encaps(ek).
    /// </summary>
    internal static void Encapsulate(
        Parameters p,
        ReadOnlySpan<byte> ek,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        if (ek.Length != p.EncapsulationKeySize)
        {
            throw new ArgumentException($"Encapsulation key must be {p.EncapsulationKeySize} bytes.", nameof(ek));
        }

        if (ciphertext.Length != p.CiphertextSize)
        {
            throw new ArgumentException($"Ciphertext buffer must be {p.CiphertextSize} bytes.", nameof(ciphertext));
        }

        if (sharedSecret.Length != SharedSecretSize)
        {
            throw new ArgumentException($"Shared secret buffer must be {SharedSecretSize} bytes.", nameof(sharedSecret));
        }

        ValidateEncapsulationKey(p, ek);

        Span<byte> m = stackalloc byte[32];
        try
        {
            PqcPemHelper.FillRandom(m);
            EncapsInternal(p, ek, m, ciphertext, sharedSecret);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(m);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m).
    /// </summary>
    internal static void EncapsInternal(
        Parameters p,
        ReadOnlySpan<byte> ek,
        ReadOnlySpan<byte> m,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        Span<byte> gInput = stackalloc byte[64];
        Span<byte> gOutput = stackalloc byte[64];
        try
        {
            m.CopyTo(gInput[..32]);
            KeccakCore.Sha3_256(ek, gInput.Slice(32, 32));
            KeccakCore.Sha3_512(gInput, gOutput);

            gOutput[..32].CopyTo(sharedSecret);
            KPkeEncrypt(p, ek, m, gOutput.Slice(32, 32), ciphertext);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(gInput);
            SecureMemoryOperations.SecureClear(gOutput);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 18 / 21: ML-KEM.Decaps(dk, c) with constant-time implicit rejection.
    /// </summary>
    internal static void Decapsulate(
        Parameters p,
        ReadOnlySpan<byte> dk,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        if (dk.Length != p.DecapsulationKeySize)
        {
            throw new ArgumentException($"Decapsulation key must be {p.DecapsulationKeySize} bytes.", nameof(dk));
        }

        if (ciphertext.Length != p.CiphertextSize)
        {
            throw new ArgumentException($"Ciphertext must be exactly {p.CiphertextSize} bytes.", nameof(ciphertext));
        }

        if (sharedSecret.Length != SharedSecretSize)
        {
            throw new ArgumentException($"Shared secret buffer must be exactly {SharedSecretSize} bytes.", nameof(sharedSecret));
        }

        var dkPkeLen = 384 * p.K;
        var ekLen = p.EncapsulationKeySize;

        var dkPke = dk[..dkPkeLen];
        var ekPke = dk.Slice(dkPkeLen, ekLen);
        var h = dk.Slice(dkPkeLen + ekLen, 32);
        var z = dk.Slice(dkPkeLen + ekLen + 32, 32);

        Span<byte> mPrime = stackalloc byte[32];
        Span<byte> gInput = stackalloc byte[64];
        Span<byte> gOutput = stackalloc byte[64];
        Span<byte> kBar = stackalloc byte[32];
        var jInput = new byte[32 + p.CiphertextSize];
        var cPrime = new byte[p.CiphertextSize];

        try
        {
            KPkeDecrypt(p, dkPke, ciphertext, mPrime);

            mPrime.CopyTo(gInput[..32]);
            h.CopyTo(gInput.Slice(32, 32));
            KeccakCore.Sha3_512(gInput, gOutput);

            var kPrime = gOutput[..32];
            var rPrime = gOutput.Slice(32, 32);

            z.CopyTo(jInput);
            ciphertext.CopyTo(jInput.AsSpan(32));
            KeccakCore.Shake256(jInput, kBar);

            KPkeEncrypt(p, ekPke, mPrime, rPrime, cPrime);

            // Constant-time equality check between ciphertext and cPrime
            var diff = 0;
            for (var i = 0; i < ciphertext.Length; i++)
            {
                diff |= ciphertext[i] ^ cPrime[i];
            }

            // mask = 0xFF if diff != 0 (mismatch -> select kBar), 0x00 if diff == 0 (match -> select kPrime)
            var isDiff = (int)((uint)(diff | -diff) >> 31);
            var mask = (byte)(-isDiff);
            var invMask = (byte)~mask;

            for (var i = 0; i < SharedSecretSize; i++)
            {
                sharedSecret[i] = (byte)((kPrime[i] & invMask) | (kBar[i] & mask));
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mPrime);
            SecureMemoryOperations.SecureClear(gInput);
            SecureMemoryOperations.SecureClear(gOutput);
            SecureMemoryOperations.SecureClear(kBar);
            SecureMemoryOperations.SecureClear(jInput);
            SecureMemoryOperations.SecureClear(cPrime);
        }
    }

    /// <summary>
    /// FIPS 203 §7.2 encapsulation key modulus check: every 12-bit integer in t_hat must be strictly less than q.
    /// </summary>
    internal static void ValidateEncapsulationKey(Parameters p, ReadOnlySpan<byte> ek)
    {
        if (ek.Length != p.EncapsulationKeySize)
        {
            throw new CryptographicException($"Invalid ML-KEM encapsulation key length: expected {p.EncapsulationKeySize}.");
        }

        var temp = new int[N];
        for (var i = 0; i < p.K; i++)
        {
            if (!TryByteDecode12(ek.Slice(i * 384, 384), temp))
            {
                throw new CryptographicException("Invalid ML-KEM encapsulation key: coefficient exceeds modulus q = 3329.");
            }
        }
    }

    /// <summary>
    /// FIPS 203 §7.3 decapsulation key validation: length, H(ek) hash match, and modulus bounds.
    /// </summary>
    private static void ValidateDecapsulationKey(Parameters p, ReadOnlySpan<byte> dk)
    {
        var dkPkeLen = 384 * p.K;
        var ekLen = p.EncapsulationKeySize;
        var ek = dk.Slice(dkPkeLen, ekLen);
        var storedHash = dk.Slice(dkPkeLen + ekLen, 32);

        Span<byte> computedHash = stackalloc byte[32];
        KeccakCore.Sha3_256(ek, computedHash);
        if (!SecureMemoryOperations.ConstantTimeEquals(computedHash, storedHash))
        {
            throw new CryptographicException("Invalid ML-KEM decapsulation key: H(ek) hash mismatch.");
        }

        ValidateEncapsulationKey(p, ek);

        var temp = new int[N];
        try
        {
            for (var i = 0; i < p.K; i++)
            {
                if (!TryByteDecode12(dk.Slice(i * 384, 384), temp))
                {
                    throw new CryptographicException("Invalid ML-KEM decapsulation key: secret polynomial coefficient exceeds modulus q = 3329.");
                }
            }
        }
        finally
        {
            ClearIntArray(temp);
        }
    }

    private static void KPkeEncrypt(
        Parameters p,
        ReadOnlySpan<byte> ek,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> r,
        Span<byte> ciphertext)
    {
        var k = p.K;
        var tHat = new int[k * N];
        var yHat = new int[k * N];
        var e1 = new int[k * N];
        var e2 = new int[N];
        var u = new int[N];
        var v = new int[N];
        var mu = new int[N];
        var aCol = new int[N];
        var prod = new int[N];
        var prfBuf = new byte[64 * Math.Max(p.Eta1, p.Eta2)];

        try
        {
            for (var i = 0; i < k; i++)
            {
                ByteDecode12Unchecked(ek.Slice(i * 384, 384), tHat.AsSpan(i * N, N));
            }

            var rho = ek.Slice(384 * k, 32);

            byte nonce = 0;
            for (var i = 0; i < k; i++)
            {
                var buf = prfBuf.AsSpan(0, 64 * p.Eta1);
                Prf(r, nonce++, buf);
                SamplePolyCbd(buf, p.Eta1, yHat.AsSpan(i * N, N));
                Ntt(yHat.AsSpan(i * N, N));
            }

            for (var i = 0; i < k; i++)
            {
                var buf = prfBuf.AsSpan(0, 64 * p.Eta2);
                Prf(r, nonce++, buf);
                SamplePolyCbd(buf, p.Eta2, e1.AsSpan(i * N, N));
            }

            {
                var buf = prfBuf.AsSpan(0, 64 * p.Eta2);
                Prf(r, nonce, buf);
                SamplePolyCbd(buf, p.Eta2, e2);
            }

            // u[i] = NTTInv(sum_j A_hat[j, i] * y_hat[j]) + e1[i]
            var c1PolyBytes = 32 * p.Du;
            for (var i = 0; i < k; i++)
            {
                Array.Clear(u, 0, N);
                for (var j = 0; j < k; j++)
                {
                    SampleNtt(rho, (byte)i, (byte)j, aCol);
                    MultiplyNtts(aCol, yHat.AsSpan(j * N, N), prod);
                    PolyAdd(u, prod);
                }

                NttInv(u);
                PolyAdd(u, e1.AsSpan(i * N, N));
                CompressPoly(u, p.Du);
                ByteEncode(u, p.Du, ciphertext.Slice(i * c1PolyBytes, c1PolyBytes));
            }

            // v = NTTInv(t_hat^T * y_hat) + e2 + Decompress_1(ByteDecode_1(m))
            Array.Clear(v, 0, N);
            for (var j = 0; j < k; j++)
            {
                MultiplyNtts(tHat.AsSpan(j * N, N), yHat.AsSpan(j * N, N), prod);
                PolyAdd(v, prod);
            }

            NttInv(v);
            PolyAdd(v, e2);
            ByteDecode1(m, mu);
            DecompressPoly(mu, 1);
            PolyAdd(v, mu);
            CompressPoly(v, p.Dv);
            ByteEncode(v, p.Dv, ciphertext.Slice(k * c1PolyBytes, 32 * p.Dv));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(prfBuf);
            ClearIntArray(tHat);
            ClearIntArray(yHat);
            ClearIntArray(e1);
            ClearIntArray(e2);
            ClearIntArray(u);
            ClearIntArray(v);
            ClearIntArray(mu);
            ClearIntArray(aCol);
            ClearIntArray(prod);
        }
    }

    private static void KPkeDecrypt(
        Parameters p,
        ReadOnlySpan<byte> dkPke,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> message)
    {
        var k = p.K;
        var c1PolyBytes = 32 * p.Du;
        var u = new int[N];
        var sHat = new int[N];
        var acc = new int[N];
        var prod = new int[N];
        var v = new int[N];

        try
        {
            Array.Clear(acc, 0, N);
            for (var i = 0; i < k; i++)
            {
                ByteDecode(ciphertext.Slice(i * c1PolyBytes, c1PolyBytes), p.Du, u);
                DecompressPoly(u, p.Du);
                Ntt(u);

                ByteDecode12Unchecked(dkPke.Slice(i * 384, 384), sHat);
                MultiplyNtts(sHat, u, prod);
                PolyAdd(acc, prod);
            }

            NttInv(acc);

            ByteDecode(ciphertext.Slice(k * c1PolyBytes, 32 * p.Dv), p.Dv, v);
            DecompressPoly(v, p.Dv);

            for (var i = 0; i < N; i++)
            {
                v[i] = SubMod(v[i], acc[i]);
            }

            CompressPoly(v, 1);
            ByteEncode1(v, message);
        }
        finally
        {
            ClearIntArray(u);
            ClearIntArray(sHat);
            ClearIntArray(acc);
            ClearIntArray(prod);
            ClearIntArray(v);
        }
    }

    private static void Prf(ReadOnlySpan<byte> sigma, byte nonce, Span<byte> output)
    {
        Span<byte> input = stackalloc byte[33];
        try
        {
            sigma.CopyTo(input);
            input[32] = nonce;
            KeccakCore.Shake256(input, output);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(input);
        }
    }

    private static void SampleNtt(ReadOnlySpan<byte> rho, byte b0, byte b1, Span<int> output)
    {
        Span<byte> seed = stackalloc byte[34];
        Span<byte> buf = stackalloc byte[KeccakCore.Shake128Rate];
        using var sponge = KeccakCore.CreateShake128();
        try
        {
            rho.CopyTo(seed);
            seed[32] = b0;
            seed[33] = b1;
            sponge.Absorb(seed);

            var j = 0;
            while (j < N)
            {
                sponge.Squeeze(buf);
                for (var pos = 0; pos < KeccakCore.Shake128Rate && j < N; pos += 3)
                {
                    var d1 = buf[pos] | ((buf[pos + 1] & 0x0F) << 8);
                    var d2 = (buf[pos + 1] >> 4) | (buf[pos + 2] << 4);
                    if (d1 < Q)
                    {
                        output[j++] = d1;
                    }

                    if (d2 < Q && j < N)
                    {
                        output[j++] = d2;
                    }
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(buf);
        }
    }

    private static void SamplePolyCbd(ReadOnlySpan<byte> bytes, int eta, Span<int> output)
    {
        if (eta == 2)
        {
            for (var i = 0; i < N; i += 2)
            {
                var b = bytes[i >> 1];
                var x0 = (b & 1) + ((b >> 1) & 1);
                var y0 = ((b >> 2) & 1) + ((b >> 3) & 1);
                output[i] = SubMod(x0, y0);

                var x1 = ((b >> 4) & 1) + ((b >> 5) & 1);
                var y1 = ((b >> 6) & 1) + ((b >> 7) & 1);
                output[i + 1] = SubMod(x1, y1);
            }
        }
        else
        {
            // eta == 3: 3 bytes encode 4 coefficients (6 bits each)
            for (var i = 0; i < N; i += 4)
            {
                var offset = (i >> 2) * 3;
                var bits = bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16);
                for (var k = 0; k < 4; k++)
                {
                    var shift = k * 6;
                    var x = ((bits >> shift) & 1) + ((bits >> (shift + 1)) & 1) + ((bits >> (shift + 2)) & 1);
                    var y = ((bits >> (shift + 3)) & 1) + ((bits >> (shift + 4)) & 1) + ((bits >> (shift + 5)) & 1);
                    output[i + k] = SubMod(x, y);
                }
            }
        }
    }

    private static void Ntt(Span<int> f)
    {
        var i = 1;
        for (var len = 128; len >= 2; len >>= 1)
        {
            for (var start = 0; start < N; start += len << 1)
            {
                var zeta = Zetas[i++];
                for (var j = start; j < start + len; j++)
                {
                    var t = MulMod(zeta, f[j + len]);
                    f[j + len] = SubMod(f[j], t);
                    f[j] = AddMod(f[j], t);
                }
            }
        }
    }

    private static void NttInv(Span<int> f)
    {
        var i = 127;
        for (var len = 2; len <= 128; len <<= 1)
        {
            for (var start = 0; start < N; start += len << 1)
            {
                var zeta = Zetas[i--];
                for (var j = start; j < start + len; j++)
                {
                    var t = f[j];
                    f[j] = AddMod(t, f[j + len]);
                    f[j + len] = MulMod(zeta, SubMod(f[j + len], t));
                }
            }
        }

        for (var j = 0; j < N; j++)
        {
            f[j] = MulMod(f[j], Inv128ModQ);
        }
    }

    private static void MultiplyNtts(ReadOnlySpan<int> f, ReadOnlySpan<int> g, Span<int> h)
    {
        for (var i = 0; i < 128; i++)
        {
            var idx = i << 1;
            var a0 = f[idx];
            var a1 = f[idx + 1];
            var b0 = g[idx];
            var b1 = g[idx + 1];
            var gamma = GammaZetas[i];

            var c0 = AddMod(MulMod(a0, b0), MulMod(MulMod(a1, b1), gamma));
            var c1 = AddMod(MulMod(a0, b1), MulMod(a1, b0));
            h[idx] = c0;
            h[idx + 1] = c1;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PolyAdd(Span<int> acc, ReadOnlySpan<int> addend)
    {
        for (var i = 0; i < N; i++)
        {
            acc[i] = AddMod(acc[i], addend[i]);
        }
    }

    private static void CompressPoly(Span<int> f, int d)
    {
        var mask = (1 << d) - 1;
        for (var i = 0; i < N; i++)
        {
            // floor((x * 2^(d+1) + q) / (2*q)) mod 2^d using constant-time fixed-point reciprocal
            var num = ((ulong)(uint)f[i] << (d + 1)) + Q;
            var quo = (int)((num * CompressRecip) >> 36);
            f[i] = quo & mask;
        }
    }

    private static void DecompressPoly(Span<int> f, int d)
    {
        var half = 1 << (d - 1);
        for (var i = 0; i < N; i++)
        {
            f[i] = ((f[i] * Q) + half) >> d;
        }
    }

    private static void ByteEncode12(ReadOnlySpan<int> f, Span<byte> output)
    {
        for (var i = 0; i < N; i += 2)
        {
            var a = f[i];
            var b = f[i + 1];
            var pos = (i >> 1) * 3;
            output[pos] = (byte)a;
            output[pos + 1] = (byte)((a >> 8) | ((b & 0x0F) << 4));
            output[pos + 2] = (byte)(b >> 4);
        }
    }

    private static bool TryByteDecode12(ReadOnlySpan<byte> input, Span<int> output)
    {
        var valid = true;
        for (var i = 0; i < N; i += 2)
        {
            var pos = (i >> 1) * 3;
            var a = input[pos] | ((input[pos + 1] & 0x0F) << 8);
            var b = (input[pos + 1] >> 4) | (input[pos + 2] << 4);
            if (a >= Q || b >= Q)
            {
                valid = false;
            }

            output[i] = a;
            output[i + 1] = b;
        }

        return valid;
    }

    private static void ByteDecode12Unchecked(ReadOnlySpan<byte> input, Span<int> output)
    {
        for (var i = 0; i < N; i += 2)
        {
            var pos = (i >> 1) * 3;
            output[i] = input[pos] | ((input[pos + 1] & 0x0F) << 8);
            output[i + 1] = (input[pos + 1] >> 4) | (input[pos + 2] << 4);
        }
    }

    private static void ByteEncode1(ReadOnlySpan<int> f, Span<byte> output)
    {
        for (var i = 0; i < 32; i++)
        {
            var baseIdx = i << 3;
            byte val = 0;
            for (var bit = 0; bit < 8; bit++)
            {
                val |= (byte)((f[baseIdx + bit] & 1) << bit);
            }

            output[i] = val;
        }
    }

    private static void ByteDecode1(ReadOnlySpan<byte> input, Span<int> output)
    {
        for (var i = 0; i < 32; i++)
        {
            var val = input[i];
            var baseIdx = i << 3;
            for (var bit = 0; bit < 8; bit++)
            {
                output[baseIdx + bit] = (val >> bit) & 1;
            }
        }
    }

    private static void ByteEncode(ReadOnlySpan<int> f, int d, Span<byte> output)
    {
        output.Clear();
        ulong buffer = 0;
        var bitsInBuffer = 0;
        var outPos = 0;

        for (var i = 0; i < N; i++)
        {
            buffer |= (ulong)(uint)f[i] << bitsInBuffer;
            bitsInBuffer += d;
            while (bitsInBuffer >= 8)
            {
                output[outPos++] = (byte)buffer;
                buffer >>= 8;
                bitsInBuffer -= 8;
            }
        }
    }

    private static void ByteDecode(ReadOnlySpan<byte> input, int d, Span<int> output)
    {
        var mask = (1UL << d) - 1;
        ulong buffer = 0;
        var bitsInBuffer = 0;
        var inPos = 0;

        for (var i = 0; i < N; i++)
        {
            while (bitsInBuffer < d)
            {
                buffer |= (ulong)input[inPos++] << bitsInBuffer;
                bitsInBuffer += 8;
            }

            output[i] = (int)(buffer & mask);
            buffer >>= d;
            bitsInBuffer -= d;
        }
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
        var prod = a * b;
        var quo = (uint)(((ulong)(uint)prod * BarrettQMul) >> 32);
        var rem = prod - (int)(quo * Q);
        return rem - (Q & ~((rem - Q) >> 31));
    }

    private static int BitRev7(int value)
    {
        var result = 0;
        for (var i = 0; i < 7; i++)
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

    private static void ClearIntArray(int[] array)
    {
        for (var i = 0; i < array.Length; i++)
        {
            Volatile.Write(ref array[i], 0);
        }

        Thread.MemoryBarrier();
    }
}
