# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
defmodule Evelin do
  @moduledoc """
  Elixir SDK for the evelin post-quantum secure communication protocol.

  Implemented as a Rustler NIF that wraps libevelin. Blocking I/O operations
  run on dirty I/O schedulers; identity loading uses a dirty CPU scheduler.

  ## Quick start

      {:ok, client} = Evelin.client_new("/home/me/.evelin/id")
      :ok = Evelin.client_known_hosts(client, "/home/me/.evelin/server-pins")
      {:ok, session} = Evelin.connect(client, "localhost", 22000)
      {:ok, %{stdout: out, exit_code: 0}} =
          Evelin.run(session, "echo Quantum-secured!")
      IO.write(out)
      Evelin.session_close(session)
      Evelin.client_close(client)

  The pin file is required: one independently verified 64-hex server identity
  fingerprint per non-comment line, with blank lines and `#` comments allowed.
  It is not the CLI address/fingerprint file. An empty or malformed list returns
  `{:error, :verify}`; a failed update preserves the previous valid list.
  Connecting without pins returns `{:error, :verify}` before dialing, and an
  unexpected server fails authentication. `timeout_ms` bounds name resolution,
  dialing and the entire handshake; zero disables it. It does not limit commands.
  `run` drains output and returns the exit status while retaining at most its
  capacity (default 1 MiB); excess output is discarded without a truncation flag.
  Operations on one native handle remain serialized. Cancellation and close do
  not wait for peer I/O; close cancels an active session operation and defers
  native release until that operation returns.

  ## Errors

  Operations return `{:ok, value}`, `:ok` or `{:error, reason}` where
  `reason` is one of `:invalid_arg`, `:io`, `:auth`, `:protocol`,
  `:timeout`, `:cancelled`, `:verify`, `:closed`, `:internal`.
  """

  @version "1.4.0"
  @abi_major 1
  @abi_minor 0

  defdelegate client_new(identity_path), to: Evelin.NIF, as: :client_new
  defdelegate client_close(client), to: Evelin.NIF, as: :client_free
  @doc "Load the required, independently verified server fingerprint list."
  defdelegate client_known_hosts(client, path), to: Evelin.NIF
  defdelegate connect(client, host, port, timeout_ms \\ 10_000),
    to: Evelin.NIF, as: :connect
  defdelegate session_close(session), to: Evelin.NIF, as: :session_free
  defdelegate cancel(session), to: Evelin.NIF, as: :cancel
  defdelegate peer_fingerprint(session),
    to: Evelin.NIF, as: :peer_fingerprint
  defdelegate run(session, cmd, capacity \\ 1_048_576),
    to: Evelin.NIF, as: :session_run
  defdelegate libevelin_version(), to: Evelin.NIF
  defdelegate abi_version(), to: Evelin.NIF

  def version, do: @version
  def abi_compatible?,
    do: match?({@abi_major, _}, abi_version())
end

defmodule Evelin.NIF do
  @moduledoc false
  use Rustler, otp_app: :evelin, crate: :evelin_nif

  # NIF stubs — replaced at compile time by the Rust impl.
  def client_new(_path), do: :erlang.nif_error(:nif_not_loaded)
  def client_free(_c), do: :erlang.nif_error(:nif_not_loaded)
  def client_known_hosts(_c, _path), do: :erlang.nif_error(:nif_not_loaded)
  def connect(_c, _h, _p, _t), do: :erlang.nif_error(:nif_not_loaded)
  def session_free(_s), do: :erlang.nif_error(:nif_not_loaded)
  def cancel(_s), do: :erlang.nif_error(:nif_not_loaded)
  def peer_fingerprint(_s), do: :erlang.nif_error(:nif_not_loaded)
  def session_run(_s, _cmd, _cap), do: :erlang.nif_error(:nif_not_loaded)
  def libevelin_version(), do: :erlang.nif_error(:nif_not_loaded)
  def abi_version(), do: :erlang.nif_error(:nif_not_loaded)
end
