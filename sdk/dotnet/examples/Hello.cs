// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Hello.cs — .NET hello-evelin.
//
// Use in a .NET 8 console project referencing Evelin.Sdk.
// Arguments: <identity_path> <pin_list_path> [host] [port]

using System.Text;
using Evelin;

if (args.Length < 2)
{
    Console.Error.WriteLine("usage: Hello <identity_path> <pin_list_path> [host] [port]");
    return 2;
}
string identity = args[0];
string knownHosts = args[1];
string host     = args.Length > 2 ? args[2] : "127.0.0.1";
ushort port     = args.Length > 3 ? ushort.Parse(args[3]) : (ushort)22000;

Console.WriteLine($"hello-evelin (.NET SDK), libevelin {EvelinSdk.LibevelinVersion} " +
                  $"ABI v{EvelinSdk.AbiVersion.Major}.{EvelinSdk.AbiVersion.Minor}");

// Load independently verified pins before connecting.
using var client  = new Client(identity, knownHostsPath: knownHosts);
using var session = client.Connect(host, port);

Console.Error.WriteLine($"peer fingerprint: {Convert.ToHexString(session.PeerFingerprint()).ToLowerInvariant()}");

var (stdout, exit) = session.Run("echo Quantum-secured!");
Console.OpenStandardOutput().Write(stdout);
Console.WriteLine($"[exit={exit}, {stdout.Length} bytes]");
return exit;
