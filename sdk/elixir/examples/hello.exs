# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# hello.exs — Elixir hello-evelin.
#
#   mix run examples/hello.exs /absolute/path/client.key /absolute/path/server-pins 127.0.0.1 22000

if length(System.argv()) < 2 do
  IO.puts(:stderr, "usage: hello.exs <identity_path> <pin_list_path> [host] [port]")
  System.halt(2)
end

[identity, known_hosts | rest] = System.argv()
host = Enum.at(rest, 0, "127.0.0.1")
port_s = Enum.at(rest, 1, "22000")

port = String.to_integer(port_s)

IO.puts("hello-evelin (Elixir SDK), libevelin #{Evelin.libevelin_version()} ABI #{inspect(Evelin.abi_version())}")

{:ok, c} = Evelin.client_new(identity)

try do
  # Independently verified fingerprint list, not CLI address/fingerprint entries.
  :ok = Evelin.client_known_hosts(c, known_hosts)
  {:ok, s} = Evelin.connect(c, host, port)
  try do
    {:ok, fp} = Evelin.peer_fingerprint(s)
    IO.puts(:stderr, "peer fingerprint: #{Base.encode16(fp, case: :lower)}")

    {:ok, %{stdout: out, exit_code: exit}} =
        Evelin.run(s, "echo Quantum-secured!")
    IO.write(out)
    IO.puts("[exit=#{exit}, #{byte_size(out)} bytes]")
    System.halt(if exit == 0, do: 0, else: exit)
  after
    Evelin.session_close(s)
  end
after
  Evelin.client_close(c)
end
