using System.Reflection;
using System.Runtime.InteropServices;
using Evelin;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]

internal static partial class NativeFixture
{
    static NativeFixture() =>
        NativeLibrary.SetDllImportResolver(typeof(NativeFixture).Assembly, ResolveLibrary);

    private static IntPtr ResolveLibrary(
        string libraryName,
        Assembly assembly,
        DllImportSearchPath? searchPath)
    {
        _ = assembly;
        _ = searchPath;
        if (libraryName != "evelin") return IntPtr.Zero;
        string path = Environment.GetEnvironmentVariable("EVELIN_LIB")
            ?? throw new DllNotFoundException("EVELIN_LIB is required by the lifetime fixture");
        if (!Path.IsPathFullyQualified(path))
            throw new DllNotFoundException("EVELIN_LIB must be an absolute path");
        return NativeLibrary.Load(path);
    }

    [LibraryImport("evelin")]
    internal static partial int evln_test_run_entered();

    [LibraryImport("evelin")]
    internal static partial void evln_test_release_run();

    [LibraryImport("evelin")]
    internal static partial int evln_test_free_overlapped_run();

    [LibraryImport("evelin")]
    internal static partial int evln_test_cancel_called();
}

internal static class Program
{
    private static int Main()
    {
        using var client = new Client("fixture-identity");
        var session = client.Connect("fixture", 1);
        Task<(byte[] Stdout, int ExitCode)> run = Task.Run(() => session.Run("fixture", 1));

        if (!SpinWait.SpinUntil(() => NativeFixture.evln_test_run_entered() != 0,
                                TimeSpan.FromSeconds(5)))
        {
            NativeFixture.evln_test_release_run();
            throw new TimeoutException("native run did not start");
        }

        session.Dispose();
        if (NativeFixture.evln_test_cancel_called() == 0)
            throw new InvalidOperationException("session disposal did not request cancellation");
        NativeFixture.evln_test_release_run();

        if (!run.Wait(TimeSpan.FromSeconds(5)))
            throw new TimeoutException("native run did not finish");
        if (NativeFixture.evln_test_free_overlapped_run() != 0)
            throw new InvalidOperationException("session was released during an in-flight native call");

        return 0;
    }
}
