// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Hello.java — Java SDK hello-evelin example.
//
// Compile:  javac --enable-preview --release 21 \
//                 -d out -cp src/main/java \
//                 examples/Hello.java
// Run:      EVELIN_LIB=/path/to/libevelin.so \
//           java --enable-preview --enable-native-access=ALL-UNNAMED \
//                -cp out:src/main/java co.securityops.evelin.Hello \
//                /absolute/path/client.key /absolute/path/server-pins 127.0.0.1 22000

package co.securityops.evelin;

import java.util.HexFormat;

public class Hello {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: Hello <identity_path> <pin_list_path> [host] [port]");
            System.exit(2);
        }
        String identity = args[0];
        String knownHosts = args[1];
        String host     = args.length > 2 ? args[2] : "127.0.0.1";
        int port        = args.length > 3 ? Integer.parseInt(args[3]) : 22000;

        System.out.println("hello-evelin (Java SDK), libevelin "
            + EvelinClient.libevelinVersion()
            + " ABI v" + EvelinClient.ABI_MAJOR + "." + EvelinClient.ABI_MINOR);

        // Load independently verified pins before connecting.
        try (var client = new EvelinClient(identity, knownHosts);
             var session = client.connect(host, port)) {
            System.err.println("peer fingerprint: " +
                HexFormat.of().formatHex(session.peerFingerprint()));
            var r = session.run("echo Quantum-secured!");
            System.out.write(r.stdout(), 0, r.stdout().length);
            System.out.flush();
            System.out.println("[exit=" + r.exitCode() + ", " + r.stdout().length + " bytes]");
            if (r.exitCode() != 0) System.exit(r.exitCode());
        }
    }
}
