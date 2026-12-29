//! rustydotnet CLI: headless runner / inspector / tracer for LLM agents.
//!
//! Exit-code contract (stable, agent-consumable):
//!   0 — the tool ran fine; the *managed* program's own exit code is reported
//!       in the `exit` NDJSON event / trace, not as the process exit code.
//!   2 — engine runtime error (stack underflow, budget exceeded, ...)
//!   3 — valid file, but uses CIL/features we don't support
//!   4 — malformed or non-.NET file
//!   5 — file I/O error
//!   6 — the managed program ran and threw an uncaught exception
//!  64 — CLI usage error

use rustydotnet::events::Event;
use rustydotnet::interp::{Vm, VmOptions};
use rustydotnet::md_tables::TableId;
use serde_json::json;
use std::io::{self, Write};
use std::process::ExitCode;

fn print_help() {
    println!(
        "rustydotnet — run & inspect a .NET assembly without the CLR.\n\
         \n\
         USAGE:\n\
         \trustydotnet <COMMAND> [OPTIONS] <file.(exe|dll)>\n\
         \n\
         COMMANDS:\n\
         \trun              execute the entry point (Main)\n\
         \tdisasm           dump CIL of every method body (incl. EH clauses)\n\
         \tinfo             PE/CLR header + metadata summary\n\
         \tversion          source revision and build-tree status\n\
         \thelp             this screen\n\
         \n\
         OPTIONS:\n\
         \t--json           emit NDJSON events: one JSON object per line\n\
         \t--trace          trace every executed instruction (to stderr)\n\
         \t--max-instr N    cap executed instructions (default 10,000,000)\n\
         \t--max-objects N  cap heap objects (default 1,000,000)\n\
         \t--max-alloc-bytes N cap cumulative allocation bytes (default 268435456)\n\
         \n\
         EXIT CODES:\n\
         \t0  success (managed exit code is in the `exit` event, not here)\n\
         \t2  engine runtime error\n\
         \t3  unsupported CIL/feature\n\
         \t4  malformed or non-.NET file\n\
         \t5  file I/O error\n\
         \t6  uncaught managed exception\n\
         \n\
         EXAMPLES:\n\
         \trustydotnet run --json hello.dll\n\
         \trustydotnet disasm hello.dll\n\
         \trustydotnet info hello.exe\n"
    );
}

struct Args {
    cmd: String,
    file: String,
    json: bool,
    trace: bool,
    max_instr: u64,
    max_objects: usize,
    max_alloc_bytes: usize,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut cmd: Option<String> = None;
    let mut file: Option<String> = None;
    let mut json = false;
    let mut trace = false;
    let mut max_instr = 10_000_000u64;
    let mut max_objects = 1_000_000usize;
    let mut max_alloc_bytes = 256 * 1024 * 1024;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--json" {
            json = true;
        } else if a == "--trace" {
            trace = true;
        } else if a == "--max-instr" {
            i += 1;
            let raw = argv
                .get(i)
                .ok_or_else(|| "--max-instr requires a value".to_string())?;
            max_instr = raw
                .parse()
                .map_err(|_| format!("invalid --max-instr value '{raw}' (expected u64)"))?;
        } else if a == "--max-objects" || a == "--max-alloc-bytes" {
            let option = a.clone();
            i += 1;
            let raw = argv
                .get(i)
                .ok_or_else(|| format!("{option} requires a value"))?;
            let value = raw
                .parse::<usize>()
                .map_err(|_| format!("invalid {option} value '{raw}' (expected usize)"))?;
            if option == "--max-objects" {
                max_objects = value;
            } else {
                max_alloc_bytes = value;
            }
        } else if a == "-h" || a == "--help" || a == "help" {
            print_help();
            std::process::exit(0);
        } else if cmd.is_none() {
            cmd = Some(a.clone());
        } else if file.is_none() {
            file = Some(a.clone());
        } else {
            return Err(format!("unexpected argument '{a}'"));
        }
        i += 1;
    }
    let cmd = cmd.ok_or_else(|| "missing command".to_string())?;
    let file = match file {
        Some(file) => file,
        None if cmd == "version" => String::new(),
        None => return Err("missing input file".to_string()),
    };
    Ok(Args {
        cmd,
        file,
        json,
        trace,
        max_instr,
        max_objects,
        max_alloc_bytes,
    })
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\nrun `rustydotnet help`");
            return ExitCode::from(64);
        }
    };

    match args.cmd.as_str() {
        "run" => run_cmd(&args),
        "disasm" => disasm_cmd(&args),
        "info" => info_cmd(&args),
        "version" => version_cmd(&args),
        _ => {
            eprintln!("unknown command: {}", args.cmd);
            ExitCode::from(64)
        }
    }
}

fn version_cmd(a: &Args) -> ExitCode {
    let revision = env!("RUSTYDOTNET_SOURCE_REVISION");
    let dirty = env!("RUSTYDOTNET_SOURCE_DIRTY");

    if a.json {
        println!(
            "{}",
            json!({
                "kind": "provenance",
                "revision": revision,
                "dirty": dirty,
                "package_version": env!("CARGO_PKG_VERSION"),
            })
        );
    } else {
        println!(
            "RustyDotNET {} ({revision}; working tree dirty: {dirty})",
            env!("CARGO_PKG_VERSION")
        );
    }
    ExitCode::SUCCESS
}

fn load_assembly(a: &Args) -> Result<rustydotnet::assembly::Assembly, ExitCode> {
    let bytes = match std::fs::read(&a.file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {}: {}", a.file, e);
            return Err(ExitCode::from(5));
        }
    };
    match rustydotnet::assembly::Assembly::load_bytes(bytes, &a.file) {
        Ok(asm) => Ok(asm),
        Err(e) => {
            emit_err(&e, a.json);
            Err(ExitCode::from(e.exit_code() as u8))
        }
    }
}

fn run_cmd(a: &Args) -> ExitCode {
    let asm = match load_assembly(a) {
        Ok(asm) => asm,
        Err(code) => return code,
    };
    let mut vm = Vm::new(
        asm,
        VmOptions {
            max_instructions: a.max_instr,
            max_objects: a.max_objects,
            max_alloc_bytes: a.max_alloc_bytes,
            max_string_bytes: 16 * 1024 * 1024,
            max_array_elements: 4 * 1024 * 1024,
            max_call_objects: 100_000,
            max_call_alloc_bytes: 64 * 1024 * 1024,
            trace: a.trace,
        },
    );
    match vm.run() {
        Ok((managed_code, _executed)) => {
            for ev in &vm.events.events {
                match ev {
                    Event::Stdout { text } => {
                        if a.json {
                            println!("{}", json!({"kind":"stdout","text":text}));
                        } else {
                            let _ = write!(io::stdout(), "{text}");
                        }
                    }
                    Event::Stderr { text } => {
                        if a.json {
                            println!("{}", json!({"kind":"stderr","text":text}));
                        } else {
                            let _ = write!(io::stderr(), "{text}");
                        }
                    }
                    Event::Trace {
                        il_offset,
                        op,
                        operand,
                        stack_depth,
                        stack_top,
                        method_rid: _,
                    } => {
                        let top = stack_top
                            .as_deref()
                            .map(|t| format!(" => {t}"))
                            .unwrap_or_default();
                        eprintln!(
                            "0x{il_offset:04X}  {op:<12} {operand:<24} ; stack={stack_depth}{top}"
                        );
                    }
                    Event::Exit { code } => {
                        if a.json {
                            println!("{}", json!({"kind":"exit","code":code}));
                        } else if managed_code != 0 {
                            eprintln!("[managed exit code: {managed_code}]");
                        }
                    }
                    Event::Exception { type_name, message } => {
                        if a.json {
                            println!(
                                "{}",
                                json!({"kind":"exception","type":type_name,"message":message})
                            );
                        }
                    }
                    Event::EngineError { kind, message } => {
                        if a.json {
                            println!(
                                "{}",
                                json!({"kind":"error","category":kind,"message":message})
                            );
                        }
                    }
                }
            }
            // Contract: the process exit code says whether the *engine*
            // succeeded; the managed program's exit code is data (see header).
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_err(&e, a.json);
            if !a.json {
                let _ = writeln!(io::stderr(), "error: {e}");
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

fn emit_err(e: &rustydotnet::Error, json_mode: bool) {
    if json_mode {
        match e {
            rustydotnet::Error::ManagedException(m) => {
                println!(
                    "{}",
                    json!({"kind":"exception","type":m.type_name,"message":m.message})
                );
            }
            rustydotnet::Error::UnsupportedOperation {
                operation,
                assembly,
                declaring_type,
                method_name,
                method_rid,
                opcode,
                il_offset,
            } => {
                println!(
                    "{}",
                    json!({
                        "kind": "error",
                        "category": "Unsupported",
                        "message": e.to_string(),
                        "operation": operation,
                        "assembly": assembly,
                        "declaring_type": declaring_type,
                        "method_name": method_name,
                        "method_rid": method_rid,
                        "opcode": opcode.map(|op| format!("{op:?}")),
                        "il_offset": il_offset,
                    })
                );
            }
            other => {
                println!(
                    "{}",
                    json!({"kind":"error","category":format!("{:?}", other.kind()),"message":other.to_string()})
                );
            }
        }
    } else {
        eprintln!("error: {e}");
    }
}

fn disasm_cmd(a: &Args) -> ExitCode {
    let asm = match load_assembly(a) {
        Ok(asm) => asm,
        Err(code) => return code,
    };
    let md = &asm.md;
    let n_md = md.rows(TableId::MethodDef);

    if a.json {
        // NDJSON stream of instructions + EH clauses.
        for rid in 1..=n_md {
            let row = match md.methoddef_row(&asm.pe, rid) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if row.rva == 0 {
                continue;
            }
            let body = match rustydotnet::il::MethodBody::decode(&asm.pe, row.rva) {
                Ok(b) => b,
                Err(_) => continue,
            };
            for ins in &body.instrs {
                println!(
                    "{}",
                    json!({
                        "kind":"instr","method_rid":rid,"name":row.name,
                        "il_offset":ins.offset,
                        "op":format!("{:?}", ins.op),
                        "operand":format!("{:?}", ins.operand),
                    })
                );
            }
            for clause in &body.eh {
                println!(
                    "{}",
                    json!({
                        "kind":"eh","method_rid":rid,"name":row.name,
                        "clause_kind":clause.kind,
                        "try_offset":clause.try_offset,"try_length":clause.try_length,
                        "handler_offset":clause.handler_offset,
                        "handler_length":clause.handler_length,
                        "class_token_or_filter":format!("0x{:08X}", clause.class_token_or_filter_offset),
                    })
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let mut out = String::new();
    for rid in 1..=n_md {
        let row = match md.methoddef_row(&asm.pe, rid) {
            Ok(r) => r,
            Err(_) => continue,
        };
        out.push_str(&format!(
            "\n.method rid={} rva=0x{:08X} name={}\n",
            rid, row.rva, row.name
        ));
        if row.rva != 0 {
            match rustydotnet::il::MethodBody::decode(&asm.pe, row.rva) {
                Ok(body) => {
                    for ins in &body.instrs {
                        out.push_str(&format!(
                            "  IL_{:04X}: {:<12?} {:?}\n",
                            ins.offset, ins.op, ins.operand
                        ));
                    }
                    for clause in &body.eh {
                        let kind = match clause.kind {
                            0 => "catch".to_string(),
                            1 => "filter".to_string(),
                            2 => "finally".to_string(),
                            4 => "fault".to_string(),
                            k => format!("kind{k}"),
                        };
                        out.push_str(&format!(
                            "  .try IL_{:04X}..IL_{:04X} {} handler IL_{:04X}..IL_{:04X} (0x{:08X})\n",
                            clause.try_offset,
                            clause.try_offset + clause.try_length,
                            kind,
                            clause.handler_offset,
                            clause.handler_offset + clause.handler_length,
                            clause.class_token_or_filter_offset,
                        ));
                    }
                }
                Err(e) => out.push_str(&format!("  <decode error: {e}>\n")),
            }
        } else {
            out.push_str("  <no IL body>\n");
        }
    }
    print!("{out}");
    ExitCode::SUCCESS
}

fn info_cmd(a: &Args) -> ExitCode {
    let asm = match load_assembly(a) {
        Ok(asm) => asm,
        Err(code) => return code,
    };
    let modname = &asm.name;
    let tdefs = asm.md.rows(TableId::TypeDef);
    let mdefs = asm.md.rows(TableId::MethodDef);
    let trefs = asm.md.rows(TableId::TypeRef);
    let mrefs = asm.md.rows(TableId::MemberRef);

    if a.json {
        println!(
            "{}",
            json!({
                "kind":"assembly","name":modname,"typedefs":tdefs,
                "methoddefs":mdefs,"typerefs":trefs,"memberrefs":mrefs,
            })
        );
        for rid in 1..=tdefs {
            if let Ok(row) = asm.md.typedef_row(&asm.pe, rid) {
                println!(
                    "{}",
                    json!({"kind":"type","rid":rid,"ns":row.namespace,"name":row.name})
                );
            }
        }
        for rid in 1..=mdefs {
            if let Ok(row) = asm.md.methoddef_row(&asm.pe, rid) {
                println!(
                    "{}",
                    json!({"kind":"method","rid":rid,"rva":row.rva,"name":row.name})
                );
            }
        }
    } else {
        println!("Assembly: {modname}");
        println!("TypeDefs:  {tdefs}");
        println!("MethodDefs:{mdefs}");
        println!("TypeRefs:  {trefs}");
        println!("MemberRefs:{mrefs}");

        for rid in 1..=tdefs {
            if let Ok(row) = asm.md.typedef_row(&asm.pe, rid) {
                println!("typedef [{rid}] {}.{}", row.namespace, row.name);
            }
        }
        for rid in 1..=mdefs {
            if let Ok(row) = asm.md.methoddef_row(&asm.pe, rid) {
                println!("method  [{rid}] rva=0x{:08X} {}", row.rva, row.name);
            }
        }
    }
    ExitCode::SUCCESS
}
