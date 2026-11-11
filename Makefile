# Makefile for verifying that the feature combinations compile.
#
# By default every target runs `cargo check --all-targets`, which is much faster
# than a full build and is sufficient to verify that a feature set compiles.
# `--all-targets` matters: plain `cargo check` only builds the lib, so the unit
# tests in src/lib.rs and everything in examples/ would never be verified.
# Run a full `cargo build` instead with:   make CMD=build
#
# Usage:
#   make                 verify every combination (default target)
#   make check-<name>    verify a single combination
#
# Combinations are the minimal feature sets needed for each capability:
#   sync, no TLS            -> (no features)
#   async                    -> async_tokio
#   sync + TLS (rustls)      -> tls_rustls
#   sync + TLS (openssl)     -> tls_openssl
#   async + TLS (rustls)     -> async_tokio + tls_rustls + tls_rustls_tokio
#   async + TLS (openssl)    -> async_tokio + tls_openssl + tls_openssl_tokio
#   CLI args (lib)           -> _tls_common + tls_rustls + clap
#   CLI args + tracing       -> _tls_common + tls_rustls + clap + tracing
#   async CLI args (lib)     -> ... + async_tokio + tls_rustls_tokio + clap
#   CLI crate                -> examples/clap_sender, in each of its feature sets
#
# Notes on why the CLI combinations carry the features they do:
# * `pub mod tls` is gated behind the internal `_tls_common` feature, and the
#   `tls_rustls` / `tls_openssl` re-exports inside it supply `StreamAdapter` and
#   `TlsError` that the rest of the crate needs. So `clap` on its own compiles
#   none of the clap-gated code (`src/tls/cli.rs`), and `_tls_common` without a
#   TLS backend does not compile at all. Hence the CLI combinations always pin
#   `_tls_common` together with a TLS backend.
# * `tls_rustls` and `tls_openssl` are mutually exclusive: both modules export
#   `StreamAdapter` and `TlsError`, so enabling them together fails to build
#   (E0252). There is deliberately no target for that combination.
# * The async TLS combinations need all three features together: the async
#   runtime, the TLS stack, and the matching *_tokio TLS wrapper. build.rs
#   rejects a `*_tokio` feature without its TLS stack, so no target for that.
# * examples/clap_sender is a separate workspace crate with its own mirror of
#   these features, and it always builds zbx_sender with `clap` + `tracing`.
#   Because the workspace root is also a package, `cargo` commands default to
#   the root package only, so that crate needs its own `-p clap_sender` targets.

CARGO   ?= cargo
CMD     ?= check
TARGETS ?= --all-targets

.PHONY: all \
	check-sync \
	check-async \
	check-sync-tls-rustls \
	check-sync-tls-openssl \
	check-async-tls-rustls \
	check-async-tls-openssl \
	check-clap-rustls \
	check-clap-openssl \
	check-clap-tracing \
	check-async-clap-rustls \
	check-async-clap-openssl \
	check-cli \
	check-cli-async \
	check-cli-tls-rustls \
	check-cli-tls-openssl \
	check-cli-async-tls-rustls \
	check-cli-async-tls-openssl

all: check-sync check-async \
	check-sync-tls-rustls check-sync-tls-openssl \
	check-async-tls-rustls check-async-tls-openssl \
	check-clap-rustls check-clap-openssl check-clap-tracing \
	check-async-clap-rustls check-async-clap-openssl \
	check-cli check-cli-async \
	check-cli-tls-rustls check-cli-tls-openssl \
	check-cli-async-tls-rustls check-cli-async-tls-openssl

# ---------------------------------------------------------------- lib targets
# The lib always builds zbx_sender, so these cover the crate's own feature sets
# plus its unit tests and the examples whose required-features are satisfied.

check-sync:
	$(CARGO) $(CMD) $(TARGETS)

check-async:
	$(CARGO) $(CMD) $(TARGETS) --features async_tokio

check-sync-tls-rustls:
	$(CARGO) $(CMD) $(TARGETS) --features tls_rustls

check-sync-tls-openssl:
	$(CARGO) $(CMD) $(TARGETS) --features tls_openssl

check-async-tls-rustls:
	$(CARGO) $(CMD) $(TARGETS) --features async_tokio,tls_rustls,tls_rustls_tokio

check-async-tls-openssl:
	$(CARGO) $(CMD) $(TARGETS) --features async_tokio,tls_openssl,tls_openssl_tokio

# ---------------------------------------------------------------- lib CLI args
# These also pull in examples/tls_sender.rs and examples/tls_sender_async.rs,
# whose required-features (`_tls_common` + `clap`, plus `async_tokio`) are met.

check-clap-rustls:
	$(CARGO) $(CMD) $(TARGETS) --features _tls_common,tls_rustls,clap

check-clap-openssl:
	$(CARGO) $(CMD) $(TARGETS) --features _tls_common,tls_openssl,clap

check-clap-tracing:
	$(CARGO) $(CMD) $(TARGETS) --features _tls_common,tls_rustls,clap,tracing

check-async-clap-rustls:
	$(CARGO) $(CMD) $(TARGETS) --features _tls_common,tls_rustls,tls_rustls_tokio,async_tokio,clap

check-async-clap-openssl:
	$(CARGO) $(CMD) $(TARGETS) --features _tls_common,tls_openssl,tls_openssl_tokio,async_tokio,clap

# ------------------------------------------------------------- CLI crate targets
# examples/clap_sender: the actual command-line sender, gated by its own features.

check-cli:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS)

check-cli-async:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS) --features async_tokio

check-cli-tls-rustls:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS) --features tls_rustls

check-cli-tls-openssl:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS) --features tls_openssl

check-cli-async-tls-rustls:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS) --features async_tokio,tls_rustls,tls_rustls_tokio

check-cli-async-tls-openssl:
	$(CARGO) $(CMD) -p clap_sender $(TARGETS) --features async_tokio,tls_openssl,tls_openssl_tokio
