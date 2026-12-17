# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
defmodule Evelin.MixProject do
  use Mix.Project

  def project do
    [
      app: :evelin,
      version: "1.4.0",
      elixir: "~> 1.16",
      compilers: [:rustler] ++ Mix.compilers(),
      rustler_crates: rustler_crates(),
      description:
        "Elixir SDK for the evelin post-quantum secure communication protocol. " <>
          "Wraps libevelin via a Rustler NIF that runs on dirty schedulers.",
      package: package(),
      deps: deps()
    ]
  end

  def application, do: [extra_applications: [:logger]]

  defp deps do
    [
      {:rustler, "~> 0.32"},
      {:ex_doc, "~> 0.31", only: :dev, runtime: false}
    ]
  end

  defp rustler_crates do
    [
      evelin_nif: [
        path: "native/evelin_nif",
        mode: if(Mix.env() == :prod, do: :release, else: :debug)
      ]
    ]
  end

  defp package do
    [
      licenses: ["AGPL-3.0-or-later"],
      links: %{
        "Repository" => "https://forgejo.securityops.co/evelin/evelin",
        "Homepage" => "https://securityops.co/evelin"
      },
      files: ~w(lib mix.exs native/evelin_nif/Cargo.toml native/evelin_nif/Cargo.lock native/evelin_nif/src)
    ]
  end
end
