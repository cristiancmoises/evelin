// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// hello.go — Go SDK hello-evelin example.
//
//	cd sdk/go/examples/hello && go build .
//	./hello /absolute/path/client.key /absolute/path/server-pins 127.0.0.1 22000
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"time"

	evelin "forgejo.securityops.co/evelin/sdk-go/evelin"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: hello <identity_path> <pin_list_path> [host] [port]")
		os.Exit(2)
	}
	identity := os.Args[1]
	knownHosts := os.Args[2]
	host := arg(3, "127.0.0.1")
	port := uint16(22000)
	if p := arg(4, ""); p != "" {
		fmt.Sscanf(p, "%d", &port)
	}

	fmt.Printf("hello-evelin (Go SDK), libevelin %s ABI v%d.%d\n",
		evelin.LibevelinVersion(),
		evelin.ABIVersion.Major, evelin.ABIVersion.Minor)

	c, err := evelin.NewClient(identity)
	if err != nil { die(err) }
	defer c.Close()
	// Configure independently verified pins before any connection attempt.
	if err := c.SetKnownHosts(knownHosts); err != nil { die(err) }

	s, err := c.Connect(host, port, 10*time.Second)
	if err != nil { die(err) }
	defer s.Close()

	if fp, err := s.PeerFingerprint(); err == nil {
		fmt.Fprintf(os.Stderr, "peer fingerprint: %s\n", hex.EncodeToString(fp))
	}

	stdout, exit, err := s.Run("echo Quantum-secured!")
	if err != nil { die(err) }
	os.Stdout.Write(stdout)
	fmt.Printf("[exit=%d, %d bytes]\n", exit, len(stdout))
	if exit != 0 { os.Exit(int(exit)) }
}

func arg(i int, def string) string {
	if i < len(os.Args) { return os.Args[i] }
	return def
}
func die(err error) {
	fmt.Fprintf(os.Stderr, "hello-evelin: %v\n", err)
	os.Exit(1)
}
