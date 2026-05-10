# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
defmodule Evelin do
  @moduledoc """
  Elixir SDK for the evelin post-quantum secure communication protocol.

  Implemented as a Rustler NIF that wraps libevelin. All blocking
  operations run on **dirty CPU schedulers** so they don't starve
  the regular BEAM scheduler threads.

  ## Quick start

      {:ok, client} = Evelin.client_new("/home/me/.evelin/id")
      {:ok, session} = Evelin.connect(client, "localhost", 22000)
      {:ok, %{stdout: out, exit_code: 0}} =
          Evelin.run(session, "echo Quantum-secured!")
      IO.write(out)
      Evelin.session_close(session)
      Evelin.client_close(client)

  ## Errors

  All functions return `{:ok, value}` or `{:error, reason}` where
  `reason` is one of `:invalid_arg`, `:io`, `:auth`, `:protocol`,
  `:timeout`, `:cancelled`, `:verify`, `:closed`, `:internal`.
  """

  @version "1.4.0"
  @abi_major 1
  @abi_minor 0

  defdelegate client_new(identity_path), to: Evelin.NIF, as: :client_new
  defdelegate client_close(client), to: Evelin.NIF, as: :client_free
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
  def connect(_c, _h, _p, _t), do: :erlang.nif_error(:nif_not_loaded)
  def session_free(_s), do: :erlang.nif_error(:nif_not_loaded)
  def cancel(_s), do: :erlang.nif_error(:nif_not_loaded)
  def peer_fingerprint(_s), do: :erlang.nif_error(:nif_not_loaded)
  def session_run(_s, _cmd, _cap), do: :erlang.nif_error(:nif_not_loaded)
  def libevelin_version(), do: :erlang.nif_error(:nif_not_loaded)
  def abi_version(), do: :erlang.nif_error(:nif_not_loaded)
end
