# AGENTS.md — rustydotnet

Guidance for AI agents working in this repository.

## What this is

A pure-Rust .NET (CLR/CIL) interpreter built against ECMA-335. It executes
managed assemblies and disassembles/inspects managed PE files. **Not a CLR**:
no GC, no JIT, no P/Invoke, and incomplete CIL/framework compatibility.

## Commands

```sh
cargo test --all-targets      # 18 tests, must stay green
cargo check --all-targets     # must be warning-free
cargo clippy --all-targets    # ~15 known stylistic lints (Default impls etc.)
cargo run --bin rustydotnet -- run tests/fixtures/hello.dll   # smoke test
```

Expected smoke output: `hello from dotnet` + `[managed exit code: 42]`,
process exit 0.

## Hard rules

1. **Never panic on hostile input.** This tool parses other people's
   binaries. Every offset/size computation uses `checked_add`/`checked_mul`;
   every out-of-range or malformed structure returns `Error::fmt_err`.
   Before adding a parser, ask: "what does this do on a truncated / 0xFF-filled
   file?" and add a negative test.
2. **Reject, don't guess.** No silent fallbacks on corrupt metadata (no
   `from_utf8_lossy`, no "invalid tag → MethodDef 0"). An analysis tool that
   produces plausible-looking wrong output is worse than one that fails.
3. **Offsets are a loaded gun.** The metadata root uses root-relative stream
   offsets; `PeImage` uses absolute file offsets. `MetadataFile::parse_root`
   works root-relative, `from_relative` rebases. Never mix the two.
4. **ECMA-335 is the spec.** Compressed integers, coded indexes, heap widths
   (str/guid/blob wide flags) must follow it exactly — including the
   `LayoutHelper`/`MetadataFile` width agreement (a desync there corrupts
   every subsequent row).
5. **Exit codes are a contract.** `error.rs` maps `ErrorKind` → 2/3/4/5/6.
   The managed program's exit code is *data* (NDJSON `exit` event), never
   the process code. Don't break this — agents depend on it.
6. **JSON output uses `serde_json::json!` only.** No hand-built JSON strings.

## Known limits (intentional, don't "fix" silently)

- Heap only grows (no GC). `max-instr` budget is the guardrail.
- `Frame.ip` is an index into `instrs`; IL offsets translate through
  `MethodBody::il_index` built at decode time.
- Virtual dispatch compares raw signature blobs; unparseable signatures are
  treated as non-matching.
- `src/bin/mcp.rs` is a placeholder (exits 3).

## When touching the interpreter

- Branch targets are validated at decode time — keep it that way.
- Numeric promotions live in `values.rs`; follow ECMA conv rules, keep
  checked forms trapping as managed `OverflowException`.
- New icalls go to `icall.rs` keyed by fully-qualified `Type::Method`.

## Test layout

- Unit tests inline in `src/*.rs` (cursor, metadata builder, IL decoder).
- `tests/hello.rs` + `tests/fixtures/hello.dll`: golden end-to-end test
  against a real dotnet-SDK build. Regenerate the fixture only deliberately;
  it is committed on purpose.
