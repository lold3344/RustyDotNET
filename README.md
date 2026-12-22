# RustyDotNET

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

## Getting started

Install the current stable [Rust toolchain](https://rustup.rs/) and Git.
No Unity or Kerbal Space Program installation is needed for the bundled smoke test.

```sh
git clone https://github.com/lold3344/RustyDotNET.git
cd RustyDotNET
cargo build --release --bin rustydotnet
cargo run --bin rustydotnet -- run tests/fixtures/hello.dll
```

Expected output includes `hello from dotnet` and `[managed exit code: 42]`.
The CLI process exits with code 0 on success; 42 is the managed program's result.
The compiled CLI is `target/release/rustydotnet` (`rustydotnet.exe` on Windows).

Use your own managed `.dll` or `.exe` files for other inputs. This is an
experimental interpreter, not a C#-to-Rust transpiler or a replacement for the
.NET runtime. Arbitrary .NET or Unity applications are not guaranteed to run.
The optional `mcp` feature builds a placeholder, not a working MCP server.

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
- `--max-instr N` caps executed instructions (default 10,000,000).
  This is not a memory limit or a security sandbox.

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
use rustydotnet::{assembly::Assembly, interp::{Vm, VmOptions}};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("app.dll")?;
    let asm = Assembly::load_bytes(bytes, "app.dll")?;
    let mut vm = Vm::new(asm, VmOptions::default());
    let (exit_code, instructions) = vm.run()?;
    println!("Managed exit code: {exit_code}; instructions: {instructions}");
    Ok(())
}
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

## Development

```sh
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

Report bugs through [GitHub Issues](https://github.com/lold3344/RustyDotNET/issues)
with the command, toolchain version, expected behavior, and actual error. Use a
minimal assembly you are allowed to share; do not upload proprietary game
assemblies, recovered assets, credentials, or private application data.

## Limits

- Many framework methods and CIL combinations remain unsupported; unsupported
  calls return explicit errors rather than providing full CLR behavior.
- Heap never collects; `max-instr` limits VM instructions, not memory use.
- The interpreter is not a security sandbox. Do not run untrusted assemblies
  with access to sensitive files or credentials.
- Parser rejects malformed input with typed errors rather than guessing
  (strict #Strings/#US/#Blob bounds, reserved-table rejection, validated
  branch targets at decode time).
