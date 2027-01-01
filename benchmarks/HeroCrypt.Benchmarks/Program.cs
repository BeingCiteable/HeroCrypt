using BenchmarkDotNet.Running;

namespace HeroCrypt.Benchmarks;

public static class Program
{
    public static void Main(string[] args)
    {
#if NET11_0_OR_GREATER
        // BenchmarkDotNet 0.15.8 does not recognize RuntimeMoniker.Net11_0 in CsProjCoreToolchain
        // (throws NotImplementedException for GetRuntimeVersion). Default to in-process execution
        // unless the caller explicitly selected a toolchain or requested help/listing.
        if (!HasExplicitToolchainOrInfoFlag(args))
        {
            args = [.. args, "--inProcess"];
        }
#endif
        BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
    }

#if NET11_0_OR_GREATER
    private static bool HasExplicitToolchainOrInfoFlag(string[] args)
    {
        foreach (var arg in args)
        {
            if (arg is "--inProcess" or "--inProcessNoEmit" or "-i" or "--toolchain" or "--help" or "-h" or "--list")
            {
                return true;
            }
        }

        return false;
    }
#endif
}
