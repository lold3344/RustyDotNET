use rustydotnet::{Error, assembly::Assembly};

#[test]
fn truncated_zero_and_ff_pe_inputs_fail_without_panicking() {
    for len in 0..512 {
        for fill in [0x00, 0xff] {
            let bytes = vec![fill; len];
            let result = std::panic::catch_unwind(|| Assembly::load_bytes(bytes, "hostile"));
            assert!(
                result.is_ok(),
                "parser panicked for len={len}, fill={fill:#04x}"
            );
            assert!(matches!(result.unwrap(), Err(Error::Format(_))));
        }
    }
}

#[test]
fn committed_assembly_mutations_never_panic() {
    let fixture = include_bytes!("fixtures/hello.dll");
    for offset in (0..fixture.len()).step_by(17) {
        for fill in [0x00, 0xff] {
            let mut bytes = fixture.to_vec();
            bytes[offset] = fill;
            let result =
                std::panic::catch_unwind(|| Assembly::load_bytes(bytes, "mutated fixture"));
            assert!(
                result.is_ok(),
                "parser panicked at byte {offset} with {fill:#04x}"
            );
        }
    }
}

#[test]
fn random_header_mutations_are_rejected_or_bounded() {
    let mut state = 0x6d2b_79f5u32;
    for len in 0..1024 {
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes.push(state as u8);
        }
        let result = std::panic::catch_unwind(|| Assembly::load_bytes(bytes, "mutated"));
        assert!(
            result.is_ok(),
            "parser panicked for deterministic mutation len={len}"
        );
        assert!(result.unwrap().is_err());
    }
}
