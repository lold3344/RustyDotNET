use rustydotnet::assembly::Assembly;
use rustydotnet::error::Error;
use rustydotnet::il::MethodBody;
use rustydotnet::interp::{Vm, VmOptions};
use rustydotnet::md_tables::token_rid;

#[test]
fn unsupported_opcode_reports_assembly_method_opcode_and_il_location() {
    let fixture = include_bytes!("fixtures/hello.dll");
    let mut asm = Assembly::load_bytes(fixture.to_vec(), "hello-fixture.dll").unwrap();
    let method_rid = token_rid(asm.entry_point_token());
    let method = asm.md.methoddef_row(&asm.pe, method_rid).unwrap();
    let body = MethodBody::decode(&asm.pe, method.rva).unwrap();
    assert!(
        body.code.len() >= 5,
        "fixture entry point must hold calli token bytes"
    );
    let file_offset = asm.pe.rva_to_offset(method.rva).unwrap();
    let header_byte = asm.pe.data[file_offset];
    let code_offset = match header_byte & 3 {
        2 => file_offset + 1,
        3 => {
            let flags_size =
                u16::from_le_bytes([asm.pe.data[file_offset], asm.pe.data[file_offset + 1]]);
            let dwords = (flags_size >> 12) as usize;
            file_offset + dwords * 4
        }
        _ => panic!("fixture method uses an unknown IL header"),
    };
    asm.pe.data[code_offset] = 0x29; // calli; the following four bytes are its signature token

    let mut vm = Vm::new(asm, VmOptions::default());
    let error = vm.run().unwrap_err();
    assert!(
        matches!(
            &error,
            Error::UnsupportedOperation {
                operation,
                assembly,
                declaring_type: Some(declaring_type),
                method_name: Some(method_name),
                method_rid: Some(rid),
                opcode: Some(rustydotnet::il::Op::Calli),
                il_offset: Some(0),
            } if operation == "Calli not supported"
                && assembly == "hello"
                && declaring_type == "P"
                && method_name == "Main"
                && *rid == method_rid
        ),
        "unexpected error: {error:?}"
    );
}
