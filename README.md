# RustyDotNET

RustyDotNET is an experimental .NET (CLR/CIL) interpreter written in Rust. It reads managed PE assemblies, parses .NET metadata, decodes and executes a supported subset of CIL in its own virtual machine, and provides selected BCL and Unity host calls. It also includes tools to run, disassemble, and inspect managed assemblies.

This project explores running managed code through a Rust implementation; it is **not currently a C#-to-Rust transpiler** and is not a replacement for the .NET runtime. It does not implement a complete CLR: CIL and framework support are limited, there is no garbage collector or JIT, and P/Invoke is not supported. Arbitrary .NET applications are not guaranteed to run. The optional MCP binary is a placeholder.

The CLI's `version` command reports the package version, source revision and whether the source tree was dirty when built. It reads the Git revision when building from a checkout; release or vendored builds can provide `RUSTYDOTNET_SOURCE_REVISION` to record an exact source revision. Builds without Git metadata report the revision as `unknown` rather than implying an upstream match. This is standalone-build provenance; it does not establish which revision is embedded in any separate consumer or fork.

See [COMPATIBILITY.md](COMPATIBILITY.md) for the explicit supported-scope matrix, host-call contract and current allocation-limit boundary. The repository contains source code and a small managed hello-world test fixture. It does not include game assemblies or proprietary Unity/KSP assets. The project is released under the MIT License; see [LICENSE](LICENSE).
