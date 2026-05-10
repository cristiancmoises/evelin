// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin.Sdk — .NET 8 binding to libevelin via source-generated P/Invoke.
//
//   var client = new Evelin.Client("/home/me/.evelin/id");
//   using var session = client.Connect("localhost", 22000);
//   var (stdout, exit) = session.Run("echo Quantum-secured!");
//   Console.Write(System.Text.Encoding.UTF8.GetString(stdout));

using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Evelin;

internal static partial class Native
{
    private const string Lib = "evelin";

    [LibraryImport(Lib)] public static partial uint evln_abi_version();
    [LibraryImport(Lib)] public static partial IntPtr evln_version_string();
    [LibraryImport(Lib)] public static partial IntPtr evln_strerror(int s);
    [LibraryImport(Lib)] public static partial int evln_init();
    [LibraryImport(Lib)] public static partial void evln_shutdown();

    [LibraryImport(Lib)] public static partial int evln_client_new(out IntPtr outHandle);
    [LibraryImport(Lib)] public static partial void evln_client_free(IntPtr c);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_client_load_identity(IntPtr c, string path);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_client_known_hosts(IntPtr c, string path);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_connect(IntPtr c, string host, ushort port,
                                            uint timeoutMs, out IntPtr outSession);
    [LibraryImport(Lib)] public static partial void evln_session_free(IntPtr s);
    [LibraryImport(Lib)] public static partial void evln_cancel(IntPtr s);
    [LibraryImport(Lib)] public static unsafe partial int evln_session_peer_fingerprint(
        IntPtr s, byte* buf, nuint cap, out nuint written);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static unsafe partial int evln_session_run(
        IntPtr s, string cmd, byte* stdoutBuf, nuint cap,
        out nuint written, out int exitCode);
}

public sealed class EvelinException : Exception
{
    public int Code { get; }
    public EvelinException(int code, string ctx)
        : base($"{ctx}: {ErrStr(code)} (evln_status={code})")
    {
        Code = code;
    }
    private static string ErrStr(int s) =>
        Marshal.PtrToStringUTF8(Native.evln_strerror(s)) ?? "unknown";
}

public static class EvelinSdk
{
    public const string Version = "1.4.0";
    public static readonly (int Major, int Minor) AbiVersion = (1, 0);

    private static readonly Lock _initLock = new();
    private static bool _initDone;

    public static string LibevelinVersion =>
        Marshal.PtrToStringUTF8(Native.evln_version_string()) ?? "?";

    internal static void EnsureInit()
    {
        if (_initDone) return;
        lock (_initLock)
        {
            if (_initDone) return;
            uint abi = Native.evln_abi_version();
            if (((abi >> 16) & 0xFFFF) != AbiVersion.Major)
                throw new EvelinException(
                    255, $"libevelin ABI mismatch: SDK v{AbiVersion.Major}, lib v{(abi >> 16) & 0xFFFF}");
            int rc = Native.evln_init();
            if (rc != 0) throw new EvelinException(rc, "evln_init");
            _initDone = true;
        }
    }

    internal static void Check(int rc, string ctx)
    {
        if (rc != 0) throw new EvelinException(rc, ctx);
    }
}

public sealed class Client : IDisposable
{
    private IntPtr _handle;

    public Client(string identityPath, string? knownHostsPath = null)
    {
        EvelinSdk.EnsureInit();
        EvelinSdk.Check(Native.evln_client_new(out _handle), "client_new");
        try
        {
            EvelinSdk.Check(Native.evln_client_load_identity(_handle, identityPath),
                            $"load_identity({identityPath})");
            if (knownHostsPath != null)
                EvelinSdk.Check(Native.evln_client_known_hosts(_handle, knownHostsPath),
                                "known_hosts");
        }
        catch
        {
            Native.evln_client_free(_handle);
            _handle = IntPtr.Zero;
            throw;
        }
    }

    public Session Connect(string host, ushort port, TimeSpan? timeout = null)
    {
        if (_handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(Client));
        uint ms = timeout is null ? 10_000u : (uint)timeout.Value.TotalMilliseconds;
        EvelinSdk.Check(Native.evln_connect(_handle, host, port, ms, out IntPtr sh),
                        $"connect({host}:{port})");
        return new Session(sh);
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            Native.evln_client_free(_handle);
            _handle = IntPtr.Zero;
        }
        GC.SuppressFinalize(this);
    }

    ~Client() => Dispose();
}

public sealed class Session : IDisposable
{
    private IntPtr _handle;

    internal Session(IntPtr h) => _handle = h;

    public unsafe byte[] PeerFingerprint()
    {
        if (_handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(Session));
        var buf = new byte[32];
        nuint written;
        fixed (byte* p = buf)
        {
            EvelinSdk.Check(Native.evln_session_peer_fingerprint(_handle, p, 32, out written),
                            "peer_fingerprint");
        }
        return buf.AsSpan(0, (int)written).ToArray();
    }

    public unsafe (byte[] Stdout, int ExitCode) Run(string cmd, int capacity = 1 << 20)
    {
        if (_handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(Session));
        var buf = new byte[capacity];
        nuint written;
        int exit;
        fixed (byte* p = buf)
        {
            EvelinSdk.Check(Native.evln_session_run(_handle, cmd, p, (nuint)capacity,
                                                     out written, out exit),
                            "run");
        }
        return (buf.AsSpan(0, (int)written).ToArray(), exit);
    }

    public void Cancel()
    {
        if (_handle != IntPtr.Zero) Native.evln_cancel(_handle);
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            Native.evln_session_free(_handle);
            _handle = IntPtr.Zero;
        }
        GC.SuppressFinalize(this);
    }

    ~Session() => Dispose();
}
