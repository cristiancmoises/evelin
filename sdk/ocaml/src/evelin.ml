(* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial *)
(*
 * evelin.ml — OCaml SDK for the evelin post-quantum secure
 * communication protocol. Wraps libevelin via the `ctypes`
 * library (no Rust toolchain required at build time).
 *
 * Quick start:
 *   open Evelin
 *   let c = Client.create ~identity:"/home/me/.evelin/id"
 *                         ~known_hosts:"/home/me/.evelin/server-pins" () in
 *   let s = Client.connect c ~host:"localhost" ~port:22000 () in
 *   let stdout, exit_code = Session.run s "echo Quantum-secured!" in
 *   print_string stdout;
 *   Session.close s;
 *   Client.close c
 *
 * known_hosts is required for a successful connection: one independently
 * verified 64-hex server fingerprint per non-comment UTF-8 line, not CLI entries.
 * Blank lines and # comments are allowed; empty or malformed lists fail closed.
 * timeout_ms covers DNS, dialing and the entire handshake; zero disables it.
 * Session.run drains output but discards bytes beyond capacity without a
 * truncation indicator. The connection deadline does not time out commands.
 *)

open Ctypes
open Foreign

let lib =
  match Sys.getenv_opt "EVELIN_LIB" with
  | Some p -> Dl.dlopen ~filename:p ~flags:[Dl.RTLD_NOW]
  | None ->
    (* Try common candidates. *)
    let cands = match Sys.os_type with
      | "Win32" -> ["evelin.dll"]
      | _ when Filename.check_suffix Sys.executable_name "darwin" -> ["libevelin.dylib"]
      | _ -> ["libevelin.so"; "libevelin.so.1"]
    in
    let rec try_open = function
      | [] -> failwith "libevelin not found; set EVELIN_LIB"
      | n :: rest ->
        try Dl.dlopen ~filename:n ~flags:[Dl.RTLD_NOW]
        with _ -> try_open rest
    in
    try_open cands

let foreign_lib name fn = foreign ~from:lib name fn

(* --- Bindings ----------------------------------------------------- *)

let evln_abi_version    = foreign_lib "evln_abi_version" (void @-> returning uint32_t)
let evln_version_string = foreign_lib "evln_version_string" (void @-> returning string)
let evln_strerror       = foreign_lib "evln_strerror" (int @-> returning string)
let evln_init           = foreign_lib "evln_init" (void @-> returning int)
let evln_shutdown       = foreign_lib "evln_shutdown" (void @-> returning void)

let evln_client_new = foreign_lib "evln_client_new" (ptr (ptr void) @-> returning int)
let evln_client_free = foreign_lib "evln_client_free" (ptr void @-> returning void)
let evln_client_load_identity =
  foreign_lib "evln_client_load_identity" (ptr void @-> string @-> returning int)
let evln_client_known_hosts =
  foreign_lib "evln_client_known_hosts" (ptr void @-> string @-> returning int)

let evln_connect = foreign_lib "evln_connect"
  (ptr void @-> string @-> uint16_t @-> uint32_t @-> ptr (ptr void) @-> returning int)
let evln_session_free = foreign_lib "evln_session_free" (ptr void @-> returning void)
let evln_cancel       = foreign_lib "evln_cancel" (ptr void @-> returning void)
let evln_session_peer_fingerprint = foreign_lib "evln_session_peer_fingerprint"
  (ptr void @-> ptr uchar @-> size_t @-> ptr size_t @-> returning int)
let evln_session_run = foreign_lib "evln_session_run"
  (ptr void @-> string @-> ptr uchar @-> size_t @-> ptr size_t @-> ptr int32_t @-> returning int)

(* ABI guard *)
let () =
  let abi = Unsigned.UInt32.to_int (evln_abi_version ()) in
  let major = (abi lsr 16) land 0xFFFF in
  if major <> 1 then
    failwith (Printf.sprintf "libevelin ABI mismatch: SDK v1.x, library v%d" major)

let init_done = ref false
let init_mutex = Mutex.create ()
let ensure_init () =
  if !init_done then () else
    Mutex.protect init_mutex (fun () ->
      if not !init_done then begin
        let rc = evln_init () in
        if rc <> 0 then failwith ("evln_init: " ^ evln_strerror rc);
        init_done := true
      end)

let libevelin_version () = evln_version_string ()
let abi_version () =
  let abi = Unsigned.UInt32.to_int (evln_abi_version ()) in
  ((abi lsr 16) land 0xFFFF, abi land 0xFFFF)

(* --- Errors ------------------------------------------------------- *)

type error = [
  | `Invalid_arg | `Nomem | `Io | `Auth | `Protocol | `Timeout
  | `Cancelled | `Verify | `Again | `Closed | `Not_init | `Busy
  | `Too_large | `Not_found | `Internal of int
]

let error_of_status = function
  | 1 -> `Invalid_arg | 2 -> `Nomem | 3 -> `Io | 4 -> `Auth
  | 5 -> `Protocol | 6 -> `Timeout | 7 -> `Cancelled | 8 -> `Verify
  | 9 -> `Again | 10 -> `Closed | 11 -> `Not_init | 12 -> `Busy
  | 13 -> `Too_large | 14 -> `Not_found | n -> `Internal n

(* --- Public API --------------------------------------------------- *)

module Client = struct
  type t = { handle : unit ptr ref }

  let create ?known_hosts ~identity () =
    ensure_init ();
    let out = allocate (ptr void) null in
    let rc = evln_client_new out in
    if rc <> 0 then Error (error_of_status rc) |> Result.get_error |> raise_notrace;
    let h = !@ out in
    let c = { handle = ref h } in
    let rc = evln_client_load_identity h identity in
    if rc <> 0 then begin
      evln_client_free h;
      c.handle := null;
      failwith ("load_identity: " ^ evln_strerror rc)
    end;
    (match known_hosts with
     | None -> ()
     | Some path ->
       let rc = evln_client_known_hosts h path in
       if rc <> 0 then begin
         evln_client_free h; c.handle := null;
         failwith ("known_hosts: " ^ evln_strerror rc)
       end);
    c

  let connect c ~host ~port ?(timeout_ms = 10_000) () =
    let out = allocate (ptr void) null in
    let rc = evln_connect !(c.handle) host
               (Unsigned.UInt16.of_int port)
               (Unsigned.UInt32.of_int timeout_ms) out in
    if rc <> 0 then failwith ("connect: " ^ evln_strerror rc);
    !@ out

  let close c =
    if not (is_null !(c.handle)) then begin
      evln_client_free !(c.handle);
      c.handle := null
    end
end

module Session = struct
  type t = unit ptr

  let peer_fingerprint (s : t) =
    let buf = allocate_n uchar ~count:32 in
    let written = allocate size_t Unsigned.Size_t.zero in
    let rc = evln_session_peer_fingerprint s buf (Unsigned.Size_t.of_int 32) written in
    if rc <> 0 then failwith ("peer_fingerprint: " ^ evln_strerror rc);
    let n = Unsigned.Size_t.to_int (!@ written) in
    Bytes.init n (fun i -> Char.chr (Unsigned.UChar.to_int (!@ (buf +@ i))))

  let run ?(capacity = 1 lsl 20) (s : t) cmd =
    let buf = allocate_n uchar ~count:capacity in
    let written = allocate size_t Unsigned.Size_t.zero in
    let exit = allocate int32_t 0l in
    let rc = evln_session_run s cmd buf (Unsigned.Size_t.of_int capacity) written exit in
    if rc <> 0 then failwith ("run: " ^ evln_strerror rc);
    let n = Unsigned.Size_t.to_int (!@ written) in
    let out = Bytes.init n (fun i -> Char.chr (Unsigned.UChar.to_int (!@ (buf +@ i)))) in
    (Bytes.unsafe_to_string out, Int32.to_int (!@ exit))

  let cancel (s : t) = evln_cancel s
  let close (s : t) = if not (is_null s) then evln_session_free s
end
