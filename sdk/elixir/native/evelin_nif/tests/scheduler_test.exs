# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

defmodule Evelin.NIF do
  @on_load :load_nif

  def load_nif do
    path = System.fetch_env!("EVELIN_NIF_PATH")
    :erlang.load_nif(String.to_charlist(path), 0)
  end

  def libevelin_version, do: :erlang.nif_error(:not_loaded)
  def abi_version, do: :erlang.nif_error(:not_loaded)
  def client_new(_path), do: :erlang.nif_error(:not_loaded)
  def client_free(_client), do: :erlang.nif_error(:not_loaded)
  def client_known_hosts(_client, _path), do: :erlang.nif_error(:not_loaded)
  def connect(_client, _host, _port, _timeout_ms), do: :erlang.nif_error(:not_loaded)
  def session_free(_session), do: :erlang.nif_error(:not_loaded)
  def cancel(_session), do: :erlang.nif_error(:not_loaded)
  def peer_fingerprint(_session), do: :erlang.nif_error(:not_loaded)
  def session_run(_session, _command, _capacity), do: :erlang.nif_error(:not_loaded)
end

defmodule SchedulerProbe do
  @limit_us 250_000

  def run do
    state_path =
      Path.join(System.tmp_dir!(), "evelin-nif-scheduler-#{System.unique_integer([:positive])}")

    File.rm(state_path)
    try do
      run_probe(state_path)
    after
      File.rm(state_path)
    end
  end

  defp run_probe(state_path) do
    {1, 0} = Evelin.NIF.abi_version()
    "fixture-ready" = Evelin.NIF.libevelin_version()
    {:ok, client} = Evelin.NIF.client_new("fixture")
    :ok = Evelin.NIF.client_known_hosts(client, "fixture")
    {:ok, session} = Evelin.NIF.connect(client, "fixture", 1, 1_000)

    parent = self()
    ticker = spawn(fn -> ticker(parent, System.monotonic_time(:microsecond), 0) end)
    spawn(fn ->
      send(parent, :run_starting)
      send(parent, {:run_result, Evelin.NIF.session_run(session, state_path, 1)})
    end)
    receive do
      :run_starting -> :ok
    after
      1_000 -> raise "dirty session run process did not start"
    end
    wait_for_state(state_path, System.monotonic_time(:millisecond) + 2_000)

    cancel_us = elapsed(fn -> :ok = Evelin.NIF.cancel(session) end)
    close_us = elapsed(fn -> :ok = Evelin.NIF.session_free(session) end)

    receive do
      {:run_result, {:ok, %{stdout: <<>>, exit_code: 0}}} -> :ok
    after
      2_000 -> raise "dirty session run did not finish"
    end

    send(ticker, :stop)
    max_gap_us =
      receive do
        {:ticker_stopped, gap} -> gap
      after
        1_000 -> raise "ticker did not stop"
      end

    "session-freed" = Evelin.NIF.libevelin_version()
    :ok = Evelin.NIF.client_free(client)

    if cancel_us >= @limit_us, do: raise("cancel blocked for #{cancel_us} us")
    if close_us >= @limit_us, do: raise("session_free blocked for #{close_us} us")
    if max_gap_us >= @limit_us, do: raise("normal scheduler gap was #{max_gap_us} us")

    IO.puts("cancel_us=#{cancel_us} close_us=#{close_us} max_gap_us=#{max_gap_us}")
  end

  defp wait_for_state(path, deadline_ms) do
    if File.exists?(path) do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline_ms do
        raise "dirty session run did not enter native code"
      end
      Process.sleep(5)
      wait_for_state(path, deadline_ms)
    end
  end

  defp elapsed(fun) do
    started = System.monotonic_time(:microsecond)
    fun.()
    System.monotonic_time(:microsecond) - started
  end

  defp ticker(parent, previous_us, max_gap_us) do
    receive do
      :stop -> send(parent, {:ticker_stopped, max_gap_us})
    after
      10 ->
        now_us = System.monotonic_time(:microsecond)
        ticker(parent, now_us, max(max_gap_us, now_us - previous_us))
    end
  end
end

SchedulerProbe.run()
