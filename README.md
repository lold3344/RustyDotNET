# RustyDotNET

RustyDotNET is an experimental .NET (CLR/CIL) interpreter written in Rust. It reads managed PE assemblies, parses .NET metadata, decodes and executes a supported subset of CIL in its own virtual machine, and provides selected BCL and Unity host calls. It also includes tools to run, disassemble, and inspect managed assemblies.

This project explores running managed code through a Rust implementation; it is **not currently a C#-to-Rust transpiler** and is not a replacement for the .NET runtime. It does not implement a complete CLR: CIL and framework support are limited, there is no garbage collector or JIT, and P/Invoke is not supported. Arbitrary .NET applications are not guaranteed to run. The optional MCP binary is a placeholder.

The repository contains source code and a small managed hello-world test fixture. It does not include game assemblies or proprietary Unity/KSP assets. The project is released under the MIT License; see [LICENSE](LICENSE).
