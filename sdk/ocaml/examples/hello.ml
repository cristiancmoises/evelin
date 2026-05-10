(* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial *)
(* hello.ml — OCaml hello-evelin. *)
(* dune exec examples/hello.exe -- /tmp/e2e/keys/client.key 127.0.0.1 22000 *)

let () =
  let identity = if Array.length Sys.argv > 1 then Sys.argv.(1) else "/tmp/evelin/id" in
  let host     = if Array.length Sys.argv > 2 then Sys.argv.(2) else "127.0.0.1" in
  let port     = if Array.length Sys.argv > 3 then int_of_string Sys.argv.(3) else 22000 in

  let major, minor = Evelin.abi_version () in
  Printf.printf "hello-evelin (OCaml SDK), libevelin %s ABI v%d.%d\n"
    (Evelin.libevelin_version ()) major minor;

  let c = Evelin.Client.create ~identity () in
  Fun.protect ~finally:(fun () -> Evelin.Client.close c) (fun () ->
    let s = Evelin.Client.connect c ~host ~port () in
    Fun.protect ~finally:(fun () -> Evelin.Session.close s) (fun () ->
      let fp = Evelin.Session.peer_fingerprint s in
      let hex_of_bytes b =
        let buf = Buffer.create (2 * Bytes.length b) in
        Bytes.iter (fun c -> Buffer.add_string buf (Printf.sprintf "%02x" (Char.code c))) b;
        Buffer.contents buf
      in
      Printf.eprintf "peer fingerprint: %s\n" (hex_of_bytes fp);

      let stdout, exit_code = Evelin.Session.run s "echo Quantum-secured!" in
      print_string stdout;
      Printf.printf "[exit=%d, %d bytes]\n" exit_code (String.length stdout);
      if exit_code <> 0 then exit exit_code))
