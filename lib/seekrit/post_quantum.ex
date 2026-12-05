defmodule Seekrit.PostQuantum do
  @moduledoc false

  def unwrap_grants(_key, _org_id, []), do: {:ok, []}
  def unwrap_grants(%{seed: nil}, _org_id, _layers), do: failure()

  # One isolated instance per batch. The binary output follows grant order.
  def unwrap_grants(key, org_id, layers) do
    grants = Enum.map(layers, &Map.take(&1, ~w(environmentId keyGeneration recipient wrappedDek)))

    payload =
      JSON.encode!(%{tokenId: key.token_id, seed: key.seed, orgId: org_id, grants: grants})

    expected = 32 * length(grants)

    with {:ok, {engine, module}} <- reader(),
         {:ok, store} <- Wasmex.Store.new(nil, engine),
         {:ok, pid} <- Wasmex.start_link(%{store: store, module: module}) do
      try do
        with {:ok, memory} <- Wasmex.memory(pid),
             {:ok, [ptr]} <- Wasmex.call_function(pid, "seekrit_prepare", [byte_size(payload)]),
             :ok <- Wasmex.Memory.write_binary(store, memory, ptr, payload),
             {:ok, [^expected]} <- Wasmex.call_function(pid, "seekrit_unwrap_grants", []),
             {:ok, [result]} <- Wasmex.call_function(pid, "seekrit_output", []),
             output when byte_size(output) == expected <-
               Wasmex.Memory.read_binary(store, memory, result, expected),
             {:ok, [_]} <- Wasmex.call_function(pid, "seekrit_prepare", [0]) do
          {:ok, for(<<dek::binary-size(32) <- output>>, do: dek)}
        else
          _ -> failure()
        end
      after
        GenServer.stop(pid)
      end
    else
      _ -> failure()
    end
  end

  # Cache only public executable code; never share a store between customers.
  @external_resource Path.expand("../../priv/resolve.wasm", __DIR__)
  @cache_key {__MODULE__, :crypto.hash(:sha256, File.read!(@external_resource))}
  defp reader do
    case :persistent_term.get(@cache_key, nil) do
      nil ->
        engine = Wasmex.Engine.default()

        with {:ok, bytes} <- File.read(Application.app_dir(:seekrit, "priv/resolve.wasm")),
             {:ok, store} <- Wasmex.Store.new(nil, engine),
             {:ok, module} <- Wasmex.Module.compile(store, bytes) do
          :persistent_term.put(@cache_key, {engine, module})
          {:ok, {engine, module}}
        end

      reader ->
        {:ok, reader}
    end
  end

  defp failure,
    do: {:error, %Seekrit.CryptoError{message: "environment grant authentication failed"}}
end
