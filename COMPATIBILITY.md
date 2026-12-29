# Compatibility and host contract

This is a statement of the standalone interpreter's current scope, not a CLR conformance claim. `cargo test --all-targets` tests the committed fixtures only. No KSP/Unity assemblies are included or implied supported.

## Compatibility matrix

| Surface | Current status | Evidence / boundary |
|---|---|---|
| Managed PE, CLI header and metadata | Parsed for supported PE layouts; malformed input should return a format error | `src/pe.rs`, `src/metadata.rs`; only committed synthetic/golden tests are certified |
| CIL | Supported subset is decoded and executed | Constants, locals/args, arithmetic, conversions, branches, calls, strings, basic fields/statics and arrays; unsupported operations raised during execution include assembly, declaring type/method when available, typed opcode, MethodDef RID and IL offset. Decode-time unsupported opcodes cannot include method metadata context. |
| Exception handling | Not implemented during execution | `src/interp.rs` scope statement |
| Generics, `calli`, P/Invoke | Unsupported | `src/interp.rs` scope statement |
| BCL | Selected internal calls only | `src/icall.rs`; not a complete framework |
| Unity | No general Unity runtime contract in this repository | Host hooks are optional; no Unity lifecycle/GPU guarantees |
| GC/JIT | Not implemented | Heap grows for VM lifetime; no JIT |
| MCP | Placeholder | Optional binary exits 3 |

A feature is not “assembly supported” merely because PE parsing succeeds. Record exact assembly identity, methods, transitive calls, expected outputs, and host profile before making a workload-specific claim. Proprietary assemblies and assets remain external and must not be added to this repository.

## Host-call contract

The standalone extension point is `Vm::host_call`, invoked for external calls the built-in internal-call table does not cover. A host callback receives the mutable VM, declaring type name, method name and evaluated arguments (including `this` first for instance calls), and returns `IcallOutcome` (`Return`, `Void`, or `NotAnIcall`) or a typed interpreter `Error`. It may mutate VM heap/state deliberately. The callback owns the semantics and lifetime of any opaque handle it creates; the interpreter does not provide Unity object identity, lifecycle, threading, transforms, rendering, localization, or service behavior by implication. `NotAnIcall` allows normal unresolved-external handling; it must not be used to fabricate successful defaults. Callback implementations should be deterministic where possible, validate arguments, and return `Error::unsupported` for unavailable semantics. Dispatch currently receives declaring type and method name, not a signature; overload-sensitive adapters must validate argument shape themselves.

## Allocation and process limits

The heap has no GC, but VM heap allocations are budgeted: by default at most 1,000,000 objects and 268,435,456 cumulative estimated payload bytes (object headers, string UTF-8 bytes, and `Value`-sized array/field slots). Individual strings are limited to 16,777,216 UTF-8 bytes, arrays to 4,194,304 elements, and each method invocation to 100,000 allocated objects and 67,108,864 estimated bytes. Array lengths and global/per-call budgets are checked before backing storage is allocated. These limits are configurable through `VmOptions`; `--max-objects N` and `--max-alloc-bytes N` override the global object and byte limits for `run`. Zero is valid and disallows corresponding allocations. Exceeding a budget returns a resource-limit error with process exit code 2. The cumulative byte count is an estimate, not an OS RSS cap (allocator overhead, capacities and temporary host-side strings are not fully represented). Host hooks that allocate outside `Vm::heap` are outside the budget. Global heap allocations count for the VM lifetime; per-call counters reset when calls return. Keep process-level memory/time isolation for untrusted inputs.
