# rustydotnet

An experimental .NET (CLR/CIL) interpreter written in pure Rust against
ECMA-335. It runs managed assemblies through a growing CIL implementation,
provides selected BCL internal calls, and can disassemble and inspect managed
PE files.

**It is not a CLR**: no GC (the heap only grows), no JIT, no P/Invoke, and
incomplete framework and CIL compatibility.

## Status

The `tests/fixtures/hello.dll` end-to-end fixture runs: `Main` prints to
stdout and the managed exit code is reported. Current repository verification:
20 Rust tests pass (`cargo test --all-targets`). The interpreter sources and
fixtures are synchronized with `Kernel-Space-Program/crates/rustydotnet`,
including Unity/BCL host calls and support for the original Mono EH table sizes.
Game assemblies and assets are not included.

## Install / build

```sh
cargo build --release        # library and CLI
cargo build --release --features mcp   # + MCP server binary (placeholder)
```

## CLI

```
rustydotnet run    [--json] [--trace] [--max-instr N] <file.(exe|dll)>
rustydotnet disasm [--json] <file>     # CIL of every method body + EH clauses
rustydotnet info   [--json] <file>     # PE/CLR header + metadata summary
```

- `--json` emits NDJSON events (one JSON object per line) — the
  agent-consumable interface.
- `--trace` prints every executed instruction (IL offset, op, stack depth)
  to stderr.
- `--max-instr N` caps executed instructions (default 10,000,000) — the only
  termination guarantee, since there is no GC.

### Exit-code contract (stable)

| Code | Meaning |
|---|---|
| 0 | Engine ran fine; the *managed* exit code is in the `exit` event |
| 2 | Engine runtime error (stack underflow, budget exceeded, ...) |
| 3 | Valid file, unsupported CIL/feature |
| 4 | Malformed or non-.NET file |
| 5 | File I/O error |
| 6 | Uncaught managed exception |
| 64 | CLI usage error |

Note: the process exit code reports **engine** success; the managed
program's own `Main` return value is data (NDJSON `exit` event), not the
process status.

## Example

```console
$ rustydotnet run hello.dll
hello from dotnet
[managed exit code: 42]

$ rustydotnet run --json hello.dll
{"kind":"stdout","text":"hello from dotnet\n"}
{"kind":"exit","code":42}

$ rustydotnet info hello.dll
Assembly: hello
TypeDefs:  2
MethodDefs:2
...
```

## Library

```rust
let asm = rustydotnet::assembly::Assembly::load_bytes(bytes, "app.dll")?;
let mut vm = rustydotnet::interp::Vm::new(asm, VmOptions {
    max_instructions: 10_000_000, trace: false });
let (exit_code, instructions) = vm.run()?;
for ev in &vm.events.events { /* Stdout / Stderr / Trace / Exit / ... */ }
```

## Layout

| File | Role |
|---|---|
| `src/pe.rs` | PE/COFF: sections, data directories, RVA → offset |
| `src/metadata.rs` | ECMA-335 metadata root, heaps, row materialization |
| `src/md_tables.rs` | TableId, coded indexes, row types |
| `src/signature.rs` | Signature blobs (II.23.2) |
| `src/il.rs` | CIL opcode table + method-body decoder (tiny/fat/EH), branch validation |
| `src/assembly.rs` | Assembly image, TypeSpace, vtables, signature-aware overrides |
| `src/interp.rs` | The VM: frames, eval stack, calls, instruction budget |
| `src/icall.rs` | Built-in BCL implementations |
| `src/heap.rs` | Object heap (no GC — only grows, see module docs) |
| `src/values.rs` | Runtime values, numeric promotion, managed pointers |
| `src/events.rs` | Structured events for the frontends |
| `src/error.rs` | Error type → exit codes → JSON |
| `src/bin/cli.rs` | CLI (run/disasm/info) |
| `src/bin/mcp.rs` | MCP server — placeholder, exits 3 |

## Limits

- Many framework methods and CIL combinations remain unsupported; unsupported
  calls return explicit errors rather than providing full CLR behavior.
- Heap never collects; `max-instr` is the guardrail.
- Parser rejects malformed input with typed errors rather than guessing
  (strict #Strings/#US/#Blob bounds, reserved-table rejection, validated
  branch targets at decode time).
