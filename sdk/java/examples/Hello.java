// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Hello.java — Java SDK hello-evelin example.
//
// Compile:  javac --enable-preview --release 21 \
//                 -d out -cp src/main/java \
//                 examples/Hello.java
// Run:      java --enable-preview --enable-native-access=ALL-UNNAMED \
//                -Develin.lib=/path/to/libevelin.so \
//                -cp out:src/main/java co.securityops.evelin.Hello \
//                /tmp/e2e/keys/client.key 127.0.0.1 22000

package co.securityops.evelin;

import java.util.HexFormat;

public class Hello {
    public static void main(String[] args) throws Exception {
        String identity = args.length > 0 ? args[0] : "/tmp/evelin/id";
        String host     = args.length > 1 ? args[1] : "127.0.0.1";
        int port        = args.length > 2 ? Integer.parseInt(args[2]) : 22000;

        System.out.println("hello-evelin (Java SDK), libevelin "
            + EvelinClient.libevelinVersion()
            + " ABI v" + EvelinClient.ABI_MAJOR + "." + EvelinClient.ABI_MINOR);

        try (var client = new EvelinClient(identity);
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
