// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Hello.cs — .NET hello-evelin.
//
//   dotnet run --project examples -- /tmp/e2e/keys/client.key 127.0.0.1 22000

using System.Text;
using Evelin;

string identity = args.Length > 0 ? args[0] : "/tmp/evelin/id";
string host     = args.Length > 1 ? args[1] : "127.0.0.1";
ushort port     = args.Length > 2 ? ushort.Parse(args[2]) : (ushort)22000;

Console.WriteLine($"hello-evelin (.NET SDK), libevelin {EvelinSdk.LibevelinVersion} " +
                  $"ABI v{EvelinSdk.AbiVersion.Major}.{EvelinSdk.AbiVersion.Minor}");

using var client  = new Client(identity);
using var session = client.Connect(host, port);

Console.Error.WriteLine($"peer fingerprint: {Convert.ToHexString(session.PeerFingerprint()).ToLowerInvariant()}");

var (stdout, exit) = session.Run("echo Quantum-secured!");
Console.OpenStandardOutput().Write(stdout);
Console.WriteLine($"[exit={exit}, {stdout.Length} bytes]");
return exit;
