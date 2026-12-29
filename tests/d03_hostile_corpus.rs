use rustydotnet::{Error, metadata::MetadataFile, pe::PeImage};

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn metadata_root(streams: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut names = Vec::new();
    for (name, _) in &streams {
        let mut encoded = name.as_bytes().to_vec();
        encoded.push(0);
        while encoded.len() % 4 != 0 {
            encoded.push(0);
        }
        names.push(encoded);
    }
    let header_len = 4
        + 2
        + 2
        + 4
        + 4
        + 4
        + 2
        + 2
        + streams.len() * 8
        + names.iter().map(Vec::len).sum::<usize>();
    let mut root = Vec::new();
    push_u32(&mut root, 0x424a_5342);
    push_u16(&mut root, 1);
    push_u16(&mut root, 1);
    push_u32(&mut root, 0);
    push_u32(&mut root, 4);
    root.extend_from_slice(b"v4\0\0");
    push_u16(&mut root, 0);
    push_u16(&mut root, streams.len() as u16);
    let mut offset = header_len;
    for ((_, body), name) in streams.iter().zip(&names) {
        push_u32(&mut root, offset as u32);
        push_u32(&mut root, body.len() as u32);
        root.extend_from_slice(name);
        offset += body.len();
    }
    for (_, body) in streams {
        root.extend_from_slice(&body);
    }
    root
}

fn tables_stream(valid: u64, rows: &[(u8, u32, Vec<u8>)]) -> Vec<u8> {
    let mut stream = Vec::new();
    push_u32(&mut stream, 0);
    stream.extend_from_slice(&[2, 0, 0, 1]);
    push_u64(&mut stream, valid);
    push_u64(&mut stream, 0);
    for bit in 0..64 {
        if valid & (1u64 << bit) != 0 {
            let count = rows
                .iter()
                .find(|(id, _, _)| *id as usize == bit)
                .map_or(0, |(_, count, _)| *count);
            push_u32(&mut stream, count);
        }
    }
    for (_, _, body) in rows {
        stream.extend_from_slice(body);
    }
    stream
}

fn fake_image(data: Vec<u8>) -> PeImage {
    PeImage {
        cli: rustydotnet::pe::CliHeader {
            metadata_rva: 0,
            metadata_size: data.len() as u32,
            flags: 0,
            entry_point_token: 0,
        },
        sections: vec![rustydotnet::pe::Section {
            name: ".test".into(),
            virtual_size: data.len() as u32,
            virtual_address: 0,
            raw_size: data.len() as u32,
            raw_offset: 0,
        }],
        data,
        is_pe32_plus: false,
        machine: rustydotnet::pe::MachineKind::X86,
        image_base: 0,
        size_of_headers: 0,
    }
}

fn root_with_tables(tables: Vec<u8>, strings: Vec<u8>) -> Vec<u8> {
    metadata_root(vec![
        ("#~", tables),
        ("#Strings", strings),
        ("#US", vec![0]),
        ("#GUID", vec![0; 16]),
        ("#Blob", vec![0]),
    ])
}

fn assert_format<T>(result: rustydotnet::Result<T>) {
    assert!(
        matches!(result, Err(Error::Format(_))),
        "expected Error::Format"
    );
}

#[test]
fn duplicate_stream_names_are_rejected() {
    let root = metadata_root(vec![("#~", vec![0; 24]), ("#~", vec![0; 24])]);
    assert_format(MetadataFile::load(&fake_image(root)));
}

#[test]
fn overlapping_streams_are_rejected() {
    let mut root = root_with_tables(tables_stream(0, &[]), vec![0]);
    let first_stream_offset = 28;
    let second_stream_offset_field = first_stream_offset + 8 + 4;
    let tables_offset = u32::from_le_bytes(
        root[first_stream_offset..first_stream_offset + 4]
            .try_into()
            .unwrap(),
    );
    root[second_stream_offset_field..second_stream_offset_field + 4]
        .copy_from_slice(&tables_offset.to_le_bytes());
    assert_format(MetadataFile::load(&fake_image(root)));
}

#[test]
fn invalid_heap_and_coded_indexes_are_typed_errors() {
    let mut type_def_row = vec![0; 4];
    push_u16(&mut type_def_row, 1); // invalid #Strings index
    push_u16(&mut type_def_row, 0);
    push_u16(&mut type_def_row, 3); // reserved TypeDefOrRef tag
    push_u16(&mut type_def_row, 0);
    push_u16(&mut type_def_row, 0);
    let root = root_with_tables(tables_stream(1 << 2, &[(2, 1, type_def_row)]), vec![0]);
    let image = fake_image(root);
    let metadata = MetadataFile::load(&image).unwrap();
    assert_format(metadata.typedef_row(&image, 1));

    let mut type_def_row = vec![0; 4];
    push_u16(&mut type_def_row, 0);
    push_u16(&mut type_def_row, 0);
    push_u16(&mut type_def_row, 3); // reserved TypeDefOrRef tag
    push_u16(&mut type_def_row, 0);
    push_u16(&mut type_def_row, 0);
    let root = root_with_tables(
        tables_stream(1 << 2, &[(2, 1, type_def_row)]),
        vec![0, b'x', 0],
    );
    let image = fake_image(root);
    let metadata = MetadataFile::load(&image).unwrap();
    assert_format(metadata.typedef_row(&image, 1));
}

#[test]
fn malformed_heap_terminators_are_typed_errors() {
    let root = root_with_tables(tables_stream(0, &[]), vec![0, b'x']);
    let image = fake_image(root);
    let metadata = MetadataFile::load(&image).unwrap();
    assert_format(metadata.heap_string(&image, 1));

    let root = metadata_root(vec![
        ("#~", tables_stream(0, &[])),
        ("#Strings", vec![0]),
        ("#US", vec![0, 0xff]),
        ("#GUID", vec![0; 16]),
        ("#Blob", vec![0]),
    ]);
    let image = fake_image(root);
    let metadata = MetadataFile::load(&image).unwrap();
    assert_format(metadata.heap_us_string(&image, 1));
}

#[test]
fn extreme_table_counts_fail_without_large_allocation() {
    let tables = tables_stream(1, &[(0, u32::MAX, Vec::new())]);
    assert_format(MetadataFile::load(&fake_image(root_with_tables(
        tables,
        vec![0],
    ))));
}

fn pe_with_section_count(count: u16, bytes_after_header: usize) -> Vec<u8> {
    let mut data = vec![0; 0x80 + 24 + 224 + bytes_after_header];
    data[0..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    data[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    data[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    data[0x86..0x88].copy_from_slice(&count.to_le_bytes());
    data[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
    data[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    data[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    data[0x98 + 92..0x98 + 96].copy_from_slice(&16u32.to_le_bytes());
    let cli_dir = 0x98 + 96 + 14 * 8;
    data[cli_dir..cli_dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    data[cli_dir + 4..cli_dir + 8].copy_from_slice(&72u32.to_le_bytes());
    data
}

#[test]
fn huge_or_truncated_section_tables_fail_without_panicking() {
    for bytes in [
        pe_with_section_count(u16::MAX, 0),
        pe_with_section_count(2, 40),
    ] {
        let result = std::panic::catch_unwind(|| PeImage::load(bytes));
        assert!(result.is_ok(), "PE parser panicked");
        assert_format(result.unwrap());
    }
}

#[test]
fn overlapping_or_out_of_order_sections_are_rejected() {
    let mut bytes = pe_with_section_count(2, 80);
    let sections = 0x80 + 24 + 224;
    for (index, (rva, raw_offset)) in [(0x2000u32, 0x400u32), (0x1000, 0x600)]
        .into_iter()
        .enumerate()
    {
        let start = sections + index * 40;
        bytes[start..start + 8].copy_from_slice(b".test\0\0\0");
        bytes[start + 8..start + 12].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[start + 12..start + 16].copy_from_slice(&rva.to_le_bytes());
        bytes[start + 16..start + 20].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[start + 20..start + 24].copy_from_slice(&raw_offset.to_le_bytes());
    }
    let result = std::panic::catch_unwind(|| PeImage::load(bytes));
    assert!(result.is_ok(), "PE parser panicked");
    assert_format(result.unwrap());
}
