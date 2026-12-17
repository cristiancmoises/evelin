// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin.Sdk — .NET 8 binding to libevelin via source-generated P/Invoke.
//
//   using var client = new Evelin.Client("/home/me/.evelin/id",
//                                       knownHostsPath: "/home/me/.evelin/server-pins");
//   using var session = client.Connect("localhost", 22000);
//   var (stdout, exit) = session.Run("echo Quantum-secured!");
//   Console.Write(System.Text.Encoding.UTF8.GetString(stdout));
//
// knownHostsPath is required for successful connections: one independently
// verified 64-hex server fingerprint per non-comment UTF-8 line. Blank lines
// and # comments are allowed; CLI address/fingerprint entries are invalid.
// Missing or malformed pins fail closed. The connection timeout covers DNS,
// dialing and the entire handshake; TimeSpan.Zero disables it. Command output
// beyond the capture capacity is discarded without a truncation indicator.
// Native lookup uses safe system directories. Set EVELIN_LIB to an absolute
// library path when an application ships libevelin outside those directories.

using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]

namespace Evelin;

internal static partial class Native
{
    private const string Lib = "evelin";

    static Native() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, ResolveLibrary);

    private static IntPtr ResolveLibrary(
        string libraryName,
        Assembly assembly,
        DllImportSearchPath? searchPath)
    {
        _ = assembly;
        _ = searchPath;
        if (libraryName != Lib) return IntPtr.Zero;

        string? configured = Environment.GetEnvironmentVariable("EVELIN_LIB");
        if (string.IsNullOrEmpty(configured)) return IntPtr.Zero;
        if (!Path.IsPathFullyQualified(configured))
            throw new DllNotFoundException("EVELIN_LIB must be an absolute path");
        return NativeLibrary.Load(configured);
    }

    [LibraryImport(Lib)] public static partial uint evln_abi_version();
    [LibraryImport(Lib)] public static partial IntPtr evln_version_string();
    [LibraryImport(Lib)] public static partial IntPtr evln_strerror(int s);
    [LibraryImport(Lib)] public static partial int evln_init();
    [LibraryImport(Lib)] public static partial void evln_shutdown();

    [LibraryImport(Lib)] public static partial int evln_client_new(out IntPtr outHandle);
    [LibraryImport(Lib)] public static partial void evln_client_free(IntPtr c);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_client_load_identity(ClientHandle c, string path);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_client_known_hosts(ClientHandle c, string path);

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int evln_connect(ClientHandle c, string host, ushort port,
                                            uint timeoutMs, out IntPtr outSession);
    [LibraryImport(Lib)] public static partial void evln_session_free(IntPtr s);
    [LibraryImport(Lib)] public static partial void evln_cancel(SessionHandle s);
    [LibraryImport(Lib)]
    public static unsafe partial int evln_session_peer_fingerprint(
        SessionHandle s, byte* buf, nuint cap, out nuint written);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    public static unsafe partial int evln_session_run(
        SessionHandle s, string cmd, byte* stdoutBuf, nuint cap,
        out nuint written, out int exitCode);
}

internal sealed class ClientHandle : SafeHandle
{
    internal ClientHandle(IntPtr value) : base(IntPtr.Zero, true) => SetHandle(value);

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
    {
        Native.evln_client_free(handle);
        return true;
    }
}

internal sealed class SessionHandle : SafeHandle
{
    internal SessionHandle(IntPtr value) : base(IntPtr.Zero, true) => SetHandle(value);

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
    {
        Native.evln_session_free(handle);
        return true;
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage(
    "Design",
    "CA1032:Implement standard exception constructors",
    Justification = "Every EvelinException carries a native status code and operation context.")]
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

    private static readonly object _initLock = new();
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
    private readonly ClientHandle _handle;

    public Client(string identityPath, string? knownHostsPath = null)
    {
        EvelinSdk.EnsureInit();
        EvelinSdk.Check(Native.evln_client_new(out IntPtr rawHandle), "client_new");
        _handle = new ClientHandle(rawHandle);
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
            _handle.Dispose();
            throw;
        }
    }

    public Session Connect(string host, ushort port, TimeSpan? timeout = null)
    {
        ClientHandle handle = GetHandle();
        uint ms = timeout is null ? 10_000u : (uint)timeout.Value.TotalMilliseconds;
        EvelinSdk.Check(Native.evln_connect(handle, host, port, ms, out IntPtr sh),
                        $"connect({host}:{port})");
        return new Session(sh);
    }

    private ClientHandle GetHandle()
    {
        ObjectDisposedException.ThrowIf(_handle.IsClosed || _handle.IsInvalid, this);
        return _handle;
    }

    public void Dispose()
    {
        _handle.Dispose();
        GC.SuppressFinalize(this);
    }
}

public sealed class Session : IDisposable
{
    private readonly SessionHandle _handle;

    internal Session(IntPtr h) => _handle = new SessionHandle(h);

    public unsafe byte[] PeerFingerprint()
    {
        SessionHandle handle = GetHandle();
        var buf = new byte[32];
        nuint written;
        fixed (byte* p = buf)
        {
            EvelinSdk.Check(Native.evln_session_peer_fingerprint(handle, p, 32, out written),
                            "peer_fingerprint");
        }
        return buf.AsSpan(0, (int)written).ToArray();
    }

    public unsafe (byte[] Stdout, int ExitCode) Run(string cmd, int capacity = 1 << 20)
    {
        SessionHandle handle = GetHandle();
        var buf = new byte[capacity];
        nuint written;
        int exit;
        fixed (byte* p = buf)
        {
            EvelinSdk.Check(Native.evln_session_run(handle, cmd, p, (nuint)capacity,
                                                     out written, out exit),
                            "run");
        }
        return (buf.AsSpan(0, (int)written).ToArray(), exit);
    }

    public void Cancel()
    {
        if (_handle.IsClosed || _handle.IsInvalid) return;
        try
        {
            Native.evln_cancel(_handle);
        }
        catch (ObjectDisposedException)
        {
            // A concurrent Dispose won the race before marshalling retained the handle.
        }
    }

    private SessionHandle GetHandle()
    {
        ObjectDisposedException.ThrowIf(_handle.IsClosed || _handle.IsInvalid, this);
        return _handle;
    }

    public void Dispose()
    {
        if (!_handle.IsClosed && !_handle.IsInvalid)
        {
            try
            {
                Native.evln_cancel(_handle);
            }
            catch (ObjectDisposedException)
            {
                // Another disposer closed the handle before marshalling retained it.
            }
            finally
            {
                _handle.Dispose();
            }
        }
        GC.SuppressFinalize(this);
    }
}
