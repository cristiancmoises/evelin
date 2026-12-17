# frozen_string_literal: true
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# evelin — Ruby SDK for the evelin post-quantum secure communication protocol.
#
# Uses Ruby's stdlib Fiddle library (FFI without a native build).
# A future v1.5 release may add a native rb-sys + Magnus binding for
# better performance; for v1.4 the priority is zero-friction install.

require 'fiddle'
require 'fiddle/import'

module Evelin
  VERSION = '1.4.0'
  ABI_VERSION = { major: 1, minor: 0 }.freeze

  # --- Library loading ----------------------------------------------------
  module Lib
    extend Fiddle::Importer
    lib_path =
      ENV['EVELIN_LIB'] ||
      case RUBY_PLATFORM
      when /darwin/ then 'libevelin.dylib'
      when /mswin|mingw/ then 'evelin.dll'
      else 'libevelin.so'
      end
    dlload lib_path
    extern 'unsigned int evln_abi_version()'
    extern 'const char* evln_version_string()'
    extern 'const char* evln_strerror(int)'
    extern 'int evln_init()'
    extern 'void evln_shutdown()'
    extern 'int evln_client_new(void**)'
    extern 'void evln_client_free(void*)'
    extern 'int evln_client_load_identity(void*, const char*)'
    extern 'int evln_client_known_hosts(void*, const char*)'
    extern 'int evln_connect(void*, const char*, unsigned short, unsigned int, void**)'
    extern 'void evln_session_free(void*)'
    extern 'void evln_cancel(void*)'
    extern 'int evln_session_peer_fingerprint(void*, void*, size_t, size_t*)'
    extern 'int evln_session_run(void*, const char*, void*, size_t, size_t*, int*)'
  end

  abi = Lib.evln_abi_version
  major = (abi >> 16) & 0xFFFF
  raise "libevelin ABI mismatch: SDK v#{ABI_VERSION[:major]}, library v#{major}" \
    unless major == ABI_VERSION[:major]

  @init_done = false
  @init_mutex = Mutex.new
  def self.ensure_init
    return if @init_done
    @init_mutex.synchronize do
      next if @init_done
      rc = Lib.evln_init
      raise EvelinError.new(rc, 'evln_init') if rc != 0
      @init_done = true
    end
  end

  def self.libevelin_version
    Lib.evln_version_string.to_s
  end

  # --- Errors -------------------------------------------------------------
  class EvelinError < StandardError
    attr_reader :code, :errstr
    def initialize(code, ctx = nil)
      @code = code
      @errstr = Lib.evln_strerror(code).to_s
      super("#{ctx ? "#{ctx}: " : ''}#{@errstr} (evln_status=#{code})")
    end
  end

  def self.check(rc, ctx = nil)
    raise EvelinError.new(rc, ctx) if rc != 0
  end

  # --- Client / Session ---------------------------------------------------
  class Client
    # known_hosts is required for a successful connection: a UTF-8 list of
    # independently verified 64-hex server fingerprints, not CLI entries.
    # Blank lines and # comments are allowed; malformed/empty lists are rejected.
    def initialize(identity:, known_hosts: nil)
      Evelin.ensure_init
      handle_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      Evelin.check(Lib.evln_client_new(handle_p), 'client_new')
      @handle = handle_p.ptr
      begin
        Evelin.check(Lib.evln_client_load_identity(@handle, identity), "load_identity(#{identity})")
        if known_hosts
          Evelin.check(Lib.evln_client_known_hosts(@handle, known_hosts), 'known_hosts')
        end
      rescue
        Lib.evln_client_free(@handle); @handle = nil
        raise
      end
    end

    def connect(host, port, timeout_ms: 10_000)
      handle_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      Evelin.check(Lib.evln_connect(@handle, host, port, timeout_ms, handle_p),
                   "connect(#{host}:#{port})")
      Session.new(handle_p.ptr)
    end

    def close
      Lib.evln_client_free(@handle) if @handle
      @handle = nil
    end

    def with(&block)
      yield self
    ensure
      close
    end
  end

  class Session
    def initialize(handle)
      @handle = handle
    end

    def peer_fingerprint
      buf = Fiddle::Pointer.malloc(32, Fiddle::RUBY_FREE)
      written_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
      Evelin.check(Lib.evln_session_peer_fingerprint(@handle, buf, 32, written_p),
                   'peer_fingerprint')
      n = written_p[0, Fiddle::SIZEOF_SIZE_T].unpack1(Fiddle::SIZEOF_SIZE_T == 8 ? 'Q' : 'L')
      buf[0, n]
    end

    def run(cmd, capacity: 1 << 20)
      buf = Fiddle::Pointer.malloc(capacity, Fiddle::RUBY_FREE)
      written_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
      exit_p = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
      Evelin.check(Lib.evln_session_run(@handle, cmd, buf, capacity, written_p, exit_p),
                   "run(#{cmd.inspect})")
      n = written_p[0, Fiddle::SIZEOF_SIZE_T].unpack1(Fiddle::SIZEOF_SIZE_T == 8 ? 'Q' : 'L')
      exit_code = exit_p[0, 4].unpack1('l')
      [buf[0, n], exit_code]
    end

    def cancel
      Lib.evln_cancel(@handle) if @handle
    end

    def close
      Lib.evln_session_free(@handle) if @handle
      @handle = nil
    end
  end
end
