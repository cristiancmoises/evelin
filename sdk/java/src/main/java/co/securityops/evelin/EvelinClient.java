// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
package co.securityops.evelin;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

/**
 * evelin — Java SDK for the evelin post-quantum secure communication protocol.
 *
 * Uses the JEP 442 Foreign Function and Memory API (preview in JDK 21,
 * stable in JDK 22+). On JDK 21, run with:
 *   java --enable-preview --enable-native-access=ALL-UNNAMED ...
 *
 * <pre>
 * try (var client = new EvelinClient("/home/me/.evelin/id", "/home/me/.evelin/server-pins");
 *      var session = client.connect("localhost", 22000)) {
 *     var result = session.run("echo Quantum-secured!");
 *     System.out.print(new String(result.stdout()));
 *     System.exit(result.exitCode());
 * }
 * </pre>
 * The pin file is required for a successful connection. Each non-comment UTF-8
 * line contains one independently verified 64-hex server fingerprint; blank
 * lines and # comments are allowed. CLI address/fingerprint entries are invalid.
 * A missing or malformed list fails closed. The connection timeout covers DNS,
 * dialing and the entire handshake; zero disables it. Command output beyond
 * the capture capacity is discarded without a truncation indicator.
 */
public final class EvelinClient implements AutoCloseable {
    public static final String VERSION = "1.4.0";
    public static final int ABI_MAJOR = 1;
    public static final int ABI_MINOR = 0;

    private static final SymbolLookup LIB;
    private static final Linker LINKER = Linker.nativeLinker();

    private static final MethodHandle ABI_VER, INIT, SHUTDOWN, STRERROR, VER_STR;
    private static final MethodHandle CLIENT_NEW, CLIENT_FREE, CLIENT_LOAD_ID, CLIENT_KH;
    private static final MethodHandle CONNECT, SESSION_FREE, CANCEL, PEER_FP, RUN;

    static {
        String envLib = System.getenv("EVELIN_LIB");
        String name = envLib != null ? envLib :
            System.getProperty("os.name").toLowerCase().contains("mac") ? "evelin" : "evelin";
        LIB = SymbolLookup.libraryLookup(envLib != null ? envLib : System.mapLibraryName(name),
                                        Arena.global());

        ABI_VER  = link("evln_abi_version", FunctionDescriptor.of(ValueLayout.JAVA_INT));
        VER_STR  = link("evln_version_string", FunctionDescriptor.of(ValueLayout.ADDRESS));
        STRERROR = link("evln_strerror", FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        INIT     = link("evln_init", FunctionDescriptor.of(ValueLayout.JAVA_INT));
        SHUTDOWN = link("evln_shutdown", FunctionDescriptor.ofVoid());

        CLIENT_NEW = link("evln_client_new",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        CLIENT_FREE = link("evln_client_free",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        CLIENT_LOAD_ID = link("evln_client_load_identity",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        CLIENT_KH = link("evln_client_known_hosts",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

        CONNECT = link("evln_connect", FunctionDescriptor.of(
            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.JAVA_SHORT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        SESSION_FREE = link("evln_session_free",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        CANCEL = link("evln_cancel", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        PEER_FP = link("evln_session_peer_fingerprint", FunctionDescriptor.of(
            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
        RUN = link("evln_session_run", FunctionDescriptor.of(
            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

        // ABI guard
        try {
            int abi = (int) ABI_VER.invokeExact();
            int major = (abi >>> 16) & 0xFFFF;
            if (major != ABI_MAJOR)
                throw new ExceptionInInitializerError("libevelin ABI mismatch: SDK v" + ABI_MAJOR + ", lib v" + major);
            int rc = (int) INIT.invokeExact();
            if (rc != 0) throw new EvelinException(rc, "evln_init");
        } catch (Throwable t) {
            throw new ExceptionInInitializerError(t);
        }
    }

    private static MethodHandle link(String sym, FunctionDescriptor desc) {
        return LINKER.downcallHandle(LIB.find(sym).orElseThrow(() ->
            new UnsatisfiedLinkError("libevelin missing symbol: " + sym)), desc);
    }

    private MemorySegment handle;

    public EvelinClient(String identityPath) throws EvelinException {
        this(identityPath, null);
    }

    public EvelinClient(String identityPath, String knownHostsPath) throws EvelinException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment outPtr = a.allocate(ValueLayout.ADDRESS);
            int rc = (int) CLIENT_NEW.invokeExact(outPtr);
            if (rc != 0) throw new EvelinException(rc, "client_new");
            this.handle = outPtr.get(ValueLayout.ADDRESS, 0).reinterpret(8);

            MemorySegment idStr = a.allocateUtf8String(identityPath);
            rc = (int) CLIENT_LOAD_ID.invokeExact(this.handle, idStr);
            if (rc != 0) {
                CLIENT_FREE.invokeExact(this.handle);
                throw new EvelinException(rc, "load_identity(" + identityPath + ")");
            }
            if (knownHostsPath != null) {
                MemorySegment khStr = a.allocateUtf8String(knownHostsPath);
                rc = (int) CLIENT_KH.invokeExact(this.handle, khStr);
                if (rc != 0) {
                    CLIENT_FREE.invokeExact(this.handle);
                    throw new EvelinException(rc, "known_hosts");
                }
            }
        } catch (Throwable t) {
            if (t instanceof EvelinException ee) throw ee;
            throw new EvelinException(255, "client init: " + t.getMessage());
        }
    }

    public EvelinSession connect(String host, int port) throws EvelinException {
        return connect(host, port, 10_000);
    }
    public EvelinSession connect(String host, int port, int timeoutMs) throws EvelinException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment hostStr = a.allocateUtf8String(host);
            MemorySegment outPtr = a.allocate(ValueLayout.ADDRESS);
            int rc = (int) CONNECT.invokeExact(handle, hostStr, (short) port, timeoutMs, outPtr);
            if (rc != 0) throw new EvelinException(rc, "connect(" + host + ":" + port + ")");
            MemorySegment sh = outPtr.get(ValueLayout.ADDRESS, 0).reinterpret(8);
            return new EvelinSession(sh);
        } catch (Throwable t) {
            if (t instanceof EvelinException ee) throw ee;
            throw new EvelinException(255, t.getMessage());
        }
    }

    @Override public void close() {
        if (handle != null) {
            try { CLIENT_FREE.invokeExact(handle); }
            catch (Throwable ignored) {}
            handle = null;
        }
    }

    public static String libevelinVersion() {
        try {
            MemorySegment p = (MemorySegment) VER_STR.invokeExact();
            return p.reinterpret(64).getUtf8String(0);
        } catch (Throwable t) {
            return "unknown";
        }
    }

    public static final class EvelinSession implements AutoCloseable {
        private MemorySegment handle;
        EvelinSession(MemorySegment h) { this.handle = h; }

        public byte[] peerFingerprint() throws EvelinException {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(32);
                MemorySegment written = a.allocate(ValueLayout.JAVA_LONG);
                int rc = (int) PEER_FP.invokeExact(handle, buf, 32L, written);
                if (rc != 0) throw new EvelinException(rc, "peer_fingerprint");
                long n = written.get(ValueLayout.JAVA_LONG, 0);
                byte[] out = new byte[(int) n];
                MemorySegment.copy(buf, 0, MemorySegment.ofArray(out), 0, n);
                return out;
            } catch (Throwable t) {
                if (t instanceof EvelinException ee) throw ee;
                throw new EvelinException(255, t.getMessage());
            }
        }

        public RunResult run(String cmd) throws EvelinException { return run(cmd, 1 << 20); }
        public RunResult run(String cmd, int capacity) throws EvelinException {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment cmdStr = a.allocateUtf8String(cmd);
                MemorySegment buf = a.allocate(capacity);
                MemorySegment written = a.allocate(ValueLayout.JAVA_LONG);
                MemorySegment exit = a.allocate(ValueLayout.JAVA_INT);
                int rc = (int) RUN.invokeExact(handle, cmdStr, buf, (long) capacity, written, exit);
                if (rc != 0) throw new EvelinException(rc, "run");
                long n = written.get(ValueLayout.JAVA_LONG, 0);
                byte[] out = new byte[(int) n];
                MemorySegment.copy(buf, 0, MemorySegment.ofArray(out), 0, n);
                return new RunResult(out, exit.get(ValueLayout.JAVA_INT, 0));
            } catch (Throwable t) {
                if (t instanceof EvelinException ee) throw ee;
                throw new EvelinException(255, t.getMessage());
            }
        }

        public void cancel() {
            if (handle != null) {
                try { CANCEL.invokeExact(handle); } catch (Throwable ignored) {}
            }
        }

        @Override public void close() {
            if (handle != null) {
                try { SESSION_FREE.invokeExact(handle); } catch (Throwable ignored) {}
                handle = null;
            }
        }
    }

    public record RunResult(byte[] stdout, int exitCode) {}

    public static final class EvelinException extends Exception {
        public final int code;
        public EvelinException(int code, String ctx) {
            super(ctx + " (evln_status=" + code + ")");
            this.code = code;
        }
    }
}
