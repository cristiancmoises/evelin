(* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial *)
(* hello.ml — OCaml hello-evelin. *)
(* dune exec examples/hello.exe -- /absolute/path/client.key /absolute/path/server-pins 127.0.0.1 22000 *)

let () =
  if Array.length Sys.argv < 3 then (
    Printf.eprintf "usage: hello <identity_path> <pin_list_path> [host] [port]\n";
    exit 2);
  let identity = Sys.argv.(1) in
  let known_hosts = Sys.argv.(2) in
  let host     = if Array.length Sys.argv > 3 then Sys.argv.(3) else "127.0.0.1" in
  let port     = if Array.length Sys.argv > 4 then int_of_string Sys.argv.(4) else 22000 in

  let major, minor = Evelin.abi_version () in
  Printf.printf "hello-evelin (OCaml SDK), libevelin %s ABI v%d.%d\n"
    (Evelin.libevelin_version ()) major minor;

  (* The pin-list fingerprints must have been verified independently. *)
  let c = Evelin.Client.create ~identity ~known_hosts () in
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
