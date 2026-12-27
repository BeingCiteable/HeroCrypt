#if NET8_0_OR_GREATER
#pragma warning disable IL2026, IL2070, IL2072, IL2075, IL2080, IL3050
using System.Diagnostics;
using System.Reflection;
using System.Runtime.Loader;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Cross-<see cref="AssemblyLoadContext"/> bidirectional interoperability tests between the
/// <c>netstandard2.0/HeroCrypt.dll</c> assembly (pure-managed <c>Asn1KeyCodec</c> path) and the host
/// modern .NET <c>HeroCrypt.dll</c> assembly across HS256/384/512, RS256, PS256, ES256/384/512, and Ed25519.
/// </summary>
[Trait("Category", TestCategories.INTEGRATION)]
[Trait("Category", TestCategories.SECURITY)]
public class NetstandardInteropTests : IDisposable
{
    private static readonly byte[] SamplePayload =
        Encoding.UTF8.GetBytes("eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJIZXJvU0QtSldUIiwiaWF0IjoxNzAwMDAwMDAwfQ");

    private delegate byte[] HmacComputeDelegate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data);
    private delegate bool HmacVerifyDelegate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac);
    private delegate byte[] RsaSignDelegate(ReadOnlySpan<byte> privateKeyPkcs8, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding);
    private delegate bool RsaVerifyDelegate(ReadOnlySpan<byte> publicKeySpki, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding);
    private delegate byte[] EcdsaSignDelegate(ReadOnlySpan<byte> privateKeyDer, ReadOnlySpan<byte> data, int curveSizeBits);
    private delegate bool EcdsaVerifyDelegate(ReadOnlySpan<byte> publicKeySpki, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, int curveSizeBits);
    private delegate byte[] Ed25519SignDelegate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);
    private delegate bool Ed25519VerifyDelegate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    private delegate (byte[] X, byte[] Y) ExtractEcdsaCoordsDelegate(ReadOnlySpan<byte> publicKeySpki, int expectedCurveSizeBits);
    private delegate byte[] EncodeEcdsaSpkiDelegate(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, int curveSizeBits);

    private static readonly Lazy<string> NetstandardAssemblyPath = new(
        ResolveOrBuildNetstandardAssemblyPath,
        LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly NetstandardHeroCryptLoadContext loadContext;
    private readonly Assembly nsAssembly;
    private readonly Type nsCryptoSignatures;
    private readonly Type nsCryptoKeyGenerator;
    private readonly Type nsCryptoKeyConverter;

    public NetstandardInteropTests()
    {
        var netstandardDllPath = NetstandardAssemblyPath.Value;
        loadContext = new NetstandardHeroCryptLoadContext(netstandardDllPath);
        nsAssembly = loadContext.LoadFromAssemblyPath(netstandardDllPath);

        // Sanity check: confirm we actually loaded the netstandard2.0 HeroCrypt assembly, distinct from host
        Assert.NotSame(typeof(CryptoSignatures).Assembly, nsAssembly);
        var tfmAttr = nsAssembly.GetCustomAttribute<TargetFrameworkAttribute>();
        Assert.NotNull(tfmAttr);
        Assert.Equal(".NETStandard,Version=v2.0", tfmAttr.FrameworkName);

        nsCryptoSignatures = nsAssembly.GetType("HeroCrypt.Operations.CryptoSignatures", throwOnError: true)!;
        nsCryptoKeyGenerator = nsAssembly.GetType("HeroCrypt.Operations.CryptoKeyGenerator", throwOnError: true)!;
        nsCryptoKeyConverter = nsAssembly.GetType("HeroCrypt.Operations.CryptoKeyConverter", throwOnError: true)!;
    }

    public void Dispose()
    {
        loadContext.Unload();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void Hmac_HS256_HS384_HS512_BidirectionalInterop()
    {
        var nsGenHmac = (Func<int, byte[]>)Delegate.CreateDelegate(
            typeof(Func<int, byte[]>),
            nsCryptoKeyGenerator.GetMethod("GenerateHmacKey", [typeof(int)])!);

        var nsCompute256 = CreateSignatureDelegate<HmacComputeDelegate>("ComputeHmacSha256", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsVerify256 = CreateSignatureDelegate<HmacVerifyDelegate>("VerifyHmacSha256", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsCompute384 = CreateSignatureDelegate<HmacComputeDelegate>("ComputeHmacSha384", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsVerify384 = CreateSignatureDelegate<HmacVerifyDelegate>("VerifyHmacSha384", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsCompute512 = CreateSignatureDelegate<HmacComputeDelegate>("ComputeHmacSha512", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsVerify512 = CreateSignatureDelegate<HmacVerifyDelegate>("VerifyHmacSha512", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);

        // HS256 bidirectional
        var key256 = nsGenHmac(256);
        var nsMac256 = nsCompute256(key256, SamplePayload);
        var hostMac256 = CryptoSignatures.ComputeHmacSha256(key256, SamplePayload);
        Assert.Equal(hostMac256, nsMac256);
        Assert.True(CryptoSignatures.VerifyHmacSha256(key256, SamplePayload, nsMac256));
        Assert.True(nsVerify256(key256, SamplePayload, hostMac256));

        // HS384 bidirectional
        var key384 = CryptoKeyGenerator.GenerateHmacKey(384);
        var nsMac384 = nsCompute384(key384, SamplePayload);
        var hostMac384 = CryptoSignatures.ComputeHmacSha384(key384, SamplePayload);
        Assert.Equal(hostMac384, nsMac384);
        Assert.True(CryptoSignatures.VerifyHmacSha384(key384, SamplePayload, nsMac384));
        Assert.True(nsVerify384(key384, SamplePayload, hostMac384));

        // HS512 bidirectional
        var key512 = nsGenHmac(512);
        var nsMac512 = nsCompute512(key512, SamplePayload);
        var hostMac512 = CryptoSignatures.ComputeHmacSha512(key512, SamplePayload);
        Assert.Equal(hostMac512, nsMac512);
        Assert.True(CryptoSignatures.VerifyHmacSha512(key512, SamplePayload, nsMac512));
        Assert.True(nsVerify512(key512, SamplePayload, hostMac512));
    }

    [Fact]
    public void Rsa_RS256_And_PS256_BidirectionalInterop()
    {
        var nsGenRsa = (Func<int, (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey)>)Delegate.CreateDelegate(
            typeof(Func<int, (byte[], byte[])>),
            nsCryptoKeyGenerator.GetMethod("GenerateRsaKeyPair", [typeof(int)])!);

        var nsSignRsa = CreateSignatureDelegate<RsaSignDelegate>(
            "SignRsa",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(HashAlgorithmName), typeof(RSASignaturePadding)]);
        var nsVerifyRsa = CreateSignatureDelegate<RsaVerifyDelegate>(
            "VerifyRsa",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(HashAlgorithmName), typeof(RSASignaturePadding)]);

        var paddings = new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss };

        // 1. Key generated in netstandard2.0 -> sign in netstandard2.0 -> verify in host (and vice versa)
        var (nsPkcs8, nsSpki) = nsGenRsa(2048);
        foreach (var padding in paddings)
        {
            var nsSig = nsSignRsa(nsPkcs8, SamplePayload, HashAlgorithmName.SHA256, padding);
            Assert.True(CryptoSignatures.VerifyRsa(nsSpki, SamplePayload, nsSig, HashAlgorithmName.SHA256, padding));

            var hostSig = CryptoSignatures.SignRsa(nsPkcs8, SamplePayload, HashAlgorithmName.SHA256, padding);
            Assert.True(nsVerifyRsa(nsSpki, SamplePayload, hostSig, HashAlgorithmName.SHA256, padding));
        }

        // 2. Key generated in host -> sign in host -> verify in netstandard2.0 (and vice versa)
        var (hostPkcs8, hostSpki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        foreach (var padding in paddings)
        {
            var hostSig = CryptoSignatures.SignRsa(hostPkcs8, SamplePayload, HashAlgorithmName.SHA256, padding);
            Assert.True(nsVerifyRsa(hostSpki, SamplePayload, hostSig, HashAlgorithmName.SHA256, padding));

            var nsSig = nsSignRsa(hostPkcs8, SamplePayload, HashAlgorithmName.SHA256, padding);
            Assert.True(CryptoSignatures.VerifyRsa(hostSpki, SamplePayload, nsSig, HashAlgorithmName.SHA256, padding));
        }

        // 3. Fluent SignatureBuilder / VerificationBuilder on netstandard2.0 (verifies NotSupportedException stubs are gone!)
        var builderSig = InvokeNetstandardBuilderSign("RsaPssSha256", nsPkcs8, SamplePayload);
        Assert.True(CryptoSignatures.VerifyRsa(nsSpki, SamplePayload, builderSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        Assert.True(InvokeNetstandardBuilderVerify("RsaPssSha256", nsSpki, builderSig, SamplePayload));

        // 4. Negative security checks on netstandard2.0: trailing bytes and 1024-bit RSA rejected
        var spkiTrailing = new byte[hostSpki.Length + 1];
        Buffer.BlockCopy(hostSpki, 0, spkiTrailing, 0, hostSpki.Length);
        var trailingEx = Assert.ThrowsAny<CryptographicException>(() =>
            nsVerifyRsa(spkiTrailing, SamplePayload, new byte[256], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal("TrailingBytes", trailingEx.GetType().GetProperty("FailureReason")?.GetValue(trailingEx)?.ToString());

        using var rsa1024 = RSA.Create(1024);
        var weakEx = Assert.ThrowsAny<CryptographicException>(() =>
            nsSignRsa(rsa1024.ExportPkcs8PrivateKey(), SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal("WeakKeySize", weakEx.GetType().GetProperty("FailureReason")?.GetValue(weakEx)?.ToString());
    }

    [Theory]
    [InlineData(256, 64, "EcdsaP256Sha256")]
    [InlineData(384, 96, "EcdsaP384Sha384")]
    [InlineData(521, 132, "EcdsaP521Sha512")]
    public void Ecdsa_ES256_ES384_ES512_BidirectionalInterop(int curveSizeBits, int expectedSigLen, string builderAlgName)
    {
        var nsGenEc = (Func<int, (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey)>)Delegate.CreateDelegate(
            typeof(Func<int, (byte[], byte[])>),
            nsCryptoKeyGenerator.GetMethod("GenerateEcdsaKeyPair", [typeof(int)])!);

        var nsSignEc = CreateSignatureDelegate<EcdsaSignDelegate>(
            "SignEcdsa",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(int)]);
        var nsVerifyEc = CreateSignatureDelegate<EcdsaVerifyDelegate>(
            "VerifyEcdsa",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(int)]);

        // 1. Key generated in netstandard2.0 -> sign in netstandard2.0 -> verify in host
        var (nsPkcs8, nsSpki) = nsGenEc(curveSizeBits);
        var nsSig = nsSignEc(nsPkcs8, SamplePayload, curveSizeBits);
        Assert.Equal(expectedSigLen, nsSig.Length);
        Assert.True(CryptoSignatures.VerifyEcdsa(nsSpki, SamplePayload, nsSig, curveSizeBits));

        // 2. Host signs with netstandard2.0-generated PKCS#8 -> netstandard2.0 verifies
        var hostSig = CryptoSignatures.SignEcdsa(nsPkcs8, SamplePayload, curveSizeBits);
        Assert.Equal(expectedSigLen, hostSig.Length);
        Assert.True(nsVerifyEc(nsSpki, SamplePayload, hostSig, curveSizeBits));

        // 3. Host generates key (both PKCS#8 and SEC1) -> netstandard2.0 signs BOTH formats -> host verifies
        using var hostEc = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var hostPkcs8 = hostEc.ExportPkcs8PrivateKey();
        var hostSec1 = hostEc.ExportECPrivateKey();
        var hostSpki = hostEc.ExportSubjectPublicKeyInfo();

        var nsSigFromHostPkcs8 = nsSignEc(hostPkcs8, SamplePayload, curveSizeBits);
        Assert.Equal(expectedSigLen, nsSigFromHostPkcs8.Length);
        Assert.True(CryptoSignatures.VerifyEcdsa(hostSpki, SamplePayload, nsSigFromHostPkcs8, curveSizeBits));

        var nsSigFromHostSec1 = nsSignEc(hostSec1, SamplePayload, curveSizeBits);
        Assert.Equal(expectedSigLen, nsSigFromHostSec1.Length);
        Assert.True(CryptoSignatures.VerifyEcdsa(hostSpki, SamplePayload, nsSigFromHostSec1, curveSizeBits));

        // 4. Fluent builder on netstandard2.0 works with both PKCS#8 and SEC1
        var builderSig = InvokeNetstandardBuilderSign(builderAlgName, hostSec1, SamplePayload);
        Assert.Equal(expectedSigLen, builderSig.Length);
        Assert.True(InvokeNetstandardBuilderVerify(builderAlgName, hostSpki, builderSig, SamplePayload));
        Assert.True(CryptoSignatures.VerifyEcdsa(hostSpki, SamplePayload, builderSig, curveSizeBits));

        // 5. DER ASN.1 signature rejected on netstandard2.0 (returns false)
        var hash = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);
        var derSig = hostEc.SignData(SamplePayload, hash, DSASignatureFormat.Rfc3279DerSequence);
        Assert.False(nsVerifyEc(hostSpki, SamplePayload, derSig, curveSizeBits));

        // 6. Cross-curve mismatch throws on netstandard2.0
        var wrongCurve = curveSizeBits == 256 ? 384 : 256;
        var signMismatchEx = Assert.ThrowsAny<CryptographicException>(() => nsSignEc(hostPkcs8, SamplePayload, wrongCurve));
        Assert.Equal("CurveMismatch", signMismatchEx.GetType().GetProperty("FailureReason")?.GetValue(signMismatchEx)?.ToString());
        var verifyMismatchEx = Assert.ThrowsAny<CryptographicException>(() => nsVerifyEc(hostSpki, SamplePayload, nsSig, wrongCurve));
        Assert.Equal("CurveMismatch", verifyMismatchEx.GetType().GetProperty("FailureReason")?.GetValue(verifyMismatchEx)?.ToString());

        // 7. CryptoKeyConverter ECDSA SPKI <-> (X, Y) round-trip across netstandard2.0 and host
        var nsExtractCoords = (ExtractEcdsaCoordsDelegate)Delegate.CreateDelegate(
            typeof(ExtractEcdsaCoordsDelegate),
            nsCryptoKeyConverter.GetMethod("ExtractEcdsaPublicKeyCoordinates", [typeof(ReadOnlySpan<byte>), typeof(int)])!);
        var nsEncodeSpki = (EncodeEcdsaSpkiDelegate)Delegate.CreateDelegate(
            typeof(EncodeEcdsaSpkiDelegate),
            nsCryptoKeyConverter.GetMethod("EncodeEcdsaSubjectPublicKeyInfo", [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(int)])!);

        var (nsX, nsY) = nsExtractCoords(hostSpki, curveSizeBits);
        var (hostX, hostY) = CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(nsSpki, curveSizeBits);
        Assert.Equal(hostSpki, nsEncodeSpki(nsX, nsY, curveSizeBits));
        Assert.Equal(nsSpki, CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(hostX, hostY, curveSizeBits));
    }

    [Fact]
    public void Ed25519_BidirectionalInterop()
    {
        var nsGenEd = (Func<(byte[] PrivateKeySeed, byte[] PublicKey)>)Delegate.CreateDelegate(
            typeof(Func<(byte[], byte[])>),
            nsCryptoKeyGenerator.GetMethod("GenerateEd25519KeyPair", Type.EmptyTypes)!);

        var nsSignEd = CreateSignatureDelegate<Ed25519SignDelegate>(
            "SignEd25519",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);
        var nsVerifyEd = CreateSignatureDelegate<Ed25519VerifyDelegate>(
            "VerifyEd25519",
            [typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>)]);

        // netstandard2.0 keygen + sign -> host verify
        var (nsSeed, nsPub) = nsGenEd();
        var nsSig = nsSignEd(nsSeed, SamplePayload);
        var hostSigSameKey = CryptoSignatures.SignEd25519(nsSeed, SamplePayload);
        Assert.Equal(hostSigSameKey, nsSig); // Ed25519 is deterministic
        Assert.True(CryptoSignatures.VerifyEd25519(nsPub, SamplePayload, nsSig));
        Assert.True(nsVerifyEd(nsPub, SamplePayload, hostSigSameKey));

        // host keygen + sign -> netstandard2.0 verify
        var (hostSeed, hostPub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        var hostSig = CryptoSignatures.SignEd25519(hostSeed, SamplePayload);
        Assert.True(nsVerifyEd(hostPub, SamplePayload, hostSig));
    }

    private TDelegate CreateSignatureDelegate<TDelegate>(string methodName, Type[] parameterTypes)
        where TDelegate : Delegate
    {
        var method = nsCryptoSignatures.GetMethod(methodName, BindingFlags.Public | BindingFlags.Static, binder: null, parameterTypes, modifiers: null);
        Assert.NotNull(method);
        return (TDelegate)Delegate.CreateDelegate(typeof(TDelegate), method);
    }

    private byte[] InvokeNetstandardBuilderSign(string algorithmName, byte[] privateKey, byte[] data)
    {
        var builderType = nsAssembly.GetType("HeroCrypt.HeroCryptBuilder", throwOnError: true)!;
        var algEnumType = nsAssembly.GetType("HeroCrypt.Operations.SignatureAlgorithm", throwOnError: true)!;
        var algValue = Enum.Parse(algEnumType, algorithmName);

        var signer = builderType.GetMethod("Sign", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, null)!;
        try
        {
            var signerType = signer.GetType();
            signerType.GetMethod("WithAlgorithm", [algEnumType])!.Invoke(signer, [algValue]);
            signerType.GetMethod("WithPrivateKey", [typeof(byte[])])!.Invoke(signer, [privateKey]);
            return (byte[])signerType.GetMethod("Sign", [typeof(byte[])])!.Invoke(signer, [data])!;
        }
        finally
        {
            ((IDisposable)signer).Dispose();
        }
    }

    private bool InvokeNetstandardBuilderVerify(string algorithmName, byte[] publicKey, byte[] signature, byte[] data)
    {
        var builderType = nsAssembly.GetType("HeroCrypt.HeroCryptBuilder", throwOnError: true)!;
        var algEnumType = nsAssembly.GetType("HeroCrypt.Operations.SignatureAlgorithm", throwOnError: true)!;
        var algValue = Enum.Parse(algEnumType, algorithmName);

        var verifier = builderType.GetMethod("Verify", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, null)!;
        try
        {
            var verifierType = verifier.GetType();
            verifierType.GetMethod("WithAlgorithm", [algEnumType])!.Invoke(verifier, [algValue]);
            verifierType.GetMethod("WithPublicKey", [typeof(byte[])])!.Invoke(verifier, [publicKey]);
            verifierType.GetMethod("WithSignature", [typeof(byte[])])!.Invoke(verifier, [signature]);
            return (bool)verifierType.GetMethod("Verify", [typeof(byte[])])!.Invoke(verifier, [data])!;
        }
        finally
        {
            ((IDisposable)verifier).Dispose();
        }
    }

    private static string ResolveOrBuildNetstandardAssemblyPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? repoRoot = null;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "HeroCrypt.slnx")) ||
                File.Exists(Path.Combine(dir.FullName, "src", "HeroCrypt", "HeroCrypt.csproj")))
            {
                repoRoot = dir.FullName;
                break;
            }

            dir = dir.Parent;
        }

        Assert.NotNull(repoRoot);

        // Prefer the configuration matching the test assembly (Debug or Release), then fall back.
        var preferredConfig = AppContext.BaseDirectory.Contains($"{Path.DirectorySeparatorChar}Release{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
            ? "Release"
            : "Debug";
        var fallbackConfig = string.Equals(preferredConfig, "Release", StringComparison.Ordinal) ? "Debug" : "Release";

        var preferredPath = Path.Combine(repoRoot, "src", "HeroCrypt", "bin", preferredConfig, "netstandard2.0", "HeroCrypt.dll");
        if (File.Exists(preferredPath))
        {
            return preferredPath;
        }

        var fallbackPath = Path.Combine(repoRoot, "src", "HeroCrypt", "bin", fallbackConfig, "netstandard2.0", "HeroCrypt.dll");
        if (File.Exists(fallbackPath))
        {
            return fallbackPath;
        }

        // Single-TFM CI matrix jobs build only their target runtime TFM (e.g. net8.0 or net11.0),
        // so build HeroCrypt for netstandard2.0 on-demand once into an isolated temp directory.
        return BuildNetstandardAssemblyOnDemand(repoRoot, preferredConfig);
    }

    private static string BuildNetstandardAssemblyOnDemand(string repoRoot, string configuration)
    {
        var projectPath = Path.Combine(repoRoot, "src", "HeroCrypt", "HeroCrypt.csproj");
        var tempOutputDir = Path.Combine(
            Path.GetTempPath(),
            $"HeroCrypt-ns20-interop-{Environment.ProcessId}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempOutputDir);

        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                if (Directory.Exists(tempOutputDir))
                {
                    Directory.Delete(tempOutputDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of temp build output.
            }
        };

        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = repoRoot,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add("build");
        startInfo.ArgumentList.Add(projectPath);
        startInfo.ArgumentList.Add("--configuration");
        startInfo.ArgumentList.Add(configuration);
        startInfo.ArgumentList.Add("--framework");
        startInfo.ArgumentList.Add("netstandard2.0");
        startInfo.ArgumentList.Add("--no-restore");
        startInfo.ArgumentList.Add("-nr:false");
        startInfo.ArgumentList.Add("-m:1");
        startInfo.ArgumentList.Add("-p:GeneratePackageOnBuild=false");
        startInfo.ArgumentList.Add("-o");
        startInfo.ArgumentList.Add(tempOutputDir);

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start 'dotnet build' for netstandard2.0 interop assembly.");

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(120_000))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore kill errors on timeout.
            }

            throw new TimeoutException("Timed out building HeroCrypt (netstandard2.0) on-demand for interop tests.");
        }

        var stdout = stdoutTask.GetAwaiter().GetResult();
        var stderr = stderrTask.GetAwaiter().GetResult();

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"On-demand build of HeroCrypt (netstandard2.0) failed with exit code {process.ExitCode}.{Environment.NewLine}STDOUT:{Environment.NewLine}{stdout}{Environment.NewLine}STDERR:{Environment.NewLine}{stderr}");
        }

        var outputDll = Path.Combine(tempOutputDir, "HeroCrypt.dll");
        if (!File.Exists(outputDll))
        {
            throw new FileNotFoundException(
                $"On-demand build succeeded but '{outputDll}' was not found.",
                outputDll);
        }

        return outputDll;
    }

    private sealed class NetstandardHeroCryptLoadContext(string heroCryptPath)
        : AssemblyLoadContext("HeroCryptNetstandard20Interop", isCollectible: true)
    {
        private readonly string heroCryptPath = heroCryptPath;

        protected override Assembly? Load(AssemblyName assemblyName)
        {
            if (string.Equals(assemblyName.Name, "HeroCrypt", StringComparison.OrdinalIgnoreCase))
            {
                return LoadFromAssemblyPath(heroCryptPath);
            }

            // Delegate BCL / shared framework assemblies (including System.Formats.Asn1, System.Memory, netstandard)
            // to the host default load context so types like HashAlgorithmName/RSASignaturePadding are unified.
            return null;
        }
    }
}
#pragma warning restore IL2026, IL2070, IL2072, IL2075, IL2080, IL3050
#endif
