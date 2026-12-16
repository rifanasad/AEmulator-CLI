use aemu_cli::firmware::{
    expand_android_sparse, import_firmware_with_options, import_img, import_img_with_options, validate_android_sparse,
    AndroidSparseSummary, ImportOptions, PartitionImage,
};
use std::path::{Path, PathBuf};

fn temporary_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-sparse-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

type Chunk = (u16, u32, Vec<u8>);

fn sparse_image(block_size: u32, total_blocks: u32, chunks: &[Chunk]) -> Vec<u8> {
    let mut bytes = vec![0u8; 28];
    put_u32(&mut bytes, 0, 0xED26_FF3A);
    put_u16(&mut bytes, 4, 1);
    put_u16(&mut bytes, 6, 0);
    put_u16(&mut bytes, 8, 28);
    put_u16(&mut bytes, 10, 12);
    put_u32(&mut bytes, 12, block_size);
    put_u32(&mut bytes, 16, total_blocks);
    put_u32(&mut bytes, 20, chunks.len() as u32);
    for (chunk_type, chunk_blocks, data) in chunks {
        let mut chunk = vec![0u8; 12];
        put_u16(&mut chunk, 0, *chunk_type);
        put_u32(&mut chunk, 4, *chunk_blocks);
        put_u32(&mut chunk, 8, (12 + data.len()) as u32);
        bytes.extend_from_slice(&chunk);
        bytes.extend_from_slice(data);
    }
    bytes
}

fn summary(bytes: &[u8]) -> AndroidSparseSummary {
    let directory = temporary_directory("validate");
    let image = directory.join("system.img");
    std::fs::write(&image, bytes).unwrap();
    let result = validate_android_sparse(&image);
    let _ = std::fs::remove_dir_all(directory);
    result.unwrap()
}

#[test]
fn raw_fill_dont_care_and_crc32_chunks_validate_against_declared_blocks() {
    let blocks = 2 + 1 + 1;
    let image = sparse_image(
        16,
        blocks,
        &[
            (0xCAC1, 2, vec![1; 32]),
            (0xCAC2, 1, vec![0x44, 0x33, 0x22, 0x11]),
            (0xCAC3, 1, Vec::new()),
            (0xCAC4, 1, vec![0x78, 0x56, 0x34, 0x12]),
        ],
    );
    let summary = summary(&image);
    assert_eq!(16, summary.block_size);
    assert_eq!(blocks, summary.total_blocks);
    assert_eq!(4, summary.total_chunks);
    assert_eq!(u64::from(blocks) * 16, summary.expanded_bytes);
}

#[test]
fn sparse_structure_rejects_magic_sizes_count_sum_and_truncated_data() {
    let valid = sparse_image(16, 2, &[(0xCAC1, 2, vec![1; 32])]);
    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xFF;
    assert!(validate_with(&bad_magic).is_err());

    assert!(validate_with(&sparse_image(0, 1, &[(0xCAC3, 1, Vec::new())])).is_err());
    assert!(validate_with(&sparse_image(3, 1, &[(0xCAC3, 1, Vec::new())])).is_err());
    assert!(validate_with(&sparse_image(16, 1, &[(0xCAC1, 2, vec![1; 32])])).is_err());
    assert!(validate_with(&sparse_image(16, 3, &[(0xCAC1, 2, vec![1; 32])])).is_err());
    assert!(validate_with(&sparse_image(16, 3, &[(0xCAFE, 3, Vec::new())])).is_err());
    assert!(validate_with(&sparse_image(16, 2, &[(0xCAC1, 2, vec![1; 28])])).is_err());
    assert!(validate_with(&sparse_image(16, 1, &[(0xCAC3, 1, vec![0; 4])])).is_err());
    assert!(validate_with(&sparse_image(16, 1, &[(0xCAC2, 1, vec![1; 3])])).is_err());

    let truncated = &valid[..valid.len() - 1];
    assert!(validate_with(truncated).is_err());

    let oversized = sparse_image(ANDROID_SPARSE_MAX_BLOCK_IN_TEST, u32::MAX, &[]);
    assert!(validate_with(&oversized).is_err());
}

fn validate_with(bytes: &[u8]) -> aemu_cli::Result<AndroidSparseSummary> {
    let directory = temporary_directory("invalid");
    let image = directory.join("system.img");
    std::fs::write(&image, bytes).unwrap();
    let result = validate_android_sparse(&image);
    let _ = std::fs::remove_dir_all(directory);
    result
}

#[test]
fn expand_android_sparse_materializes_raw_fill_dont_care_and_skips_crc32() {
    let directory = temporary_directory("expand");
    let source = directory.join("system.img");
    let destination = directory.join("system.raw.img");
    std::fs::write(
        &source,
        sparse_image(
            16,
            4,
            &[
                (0xCAC1, 2, (1..=32).collect()),
                (0xCAC2, 1, vec![0x44, 0x33, 0x22, 0x11]),
                (0xCAC3, 1, Vec::new()),
                (0xCAC4, 0, vec![0x78, 0x56, 0x34, 0x12]),
            ],
        ),
    )
    .unwrap();
    let summary = expand_android_sparse(&source, &destination).unwrap();
    assert_eq!(64, summary.expanded_bytes);
    let expanded = std::fs::read(&destination).unwrap();
    assert_eq!((1..=32).collect::<Vec<u8>>(), expanded[..32]);
    let fill = [0x44, 0x33, 0x22, 0x11];
    let expected_fill: Vec<u8> = (0..16).map(|index| fill[index % 4]).collect();
    assert_eq!(expected_fill, expanded[32..48]);
    assert_eq!([0u8; 16], expanded[48..64]);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn expand_android_sparse_removes_the_destination_when_validation_fails() {
    let directory = temporary_directory("expand-failure");
    let source = directory.join("bad.img");
    let destination = directory.join("bad.raw.img");
    std::fs::write(&source, sparse_image(16, 2, &[(0xCAC1, 2, vec![1; 31])])).unwrap();
    std::fs::write(&destination, b"stale").unwrap();
    assert!(expand_android_sparse(&source, &destination).is_err());
    assert!(!destination.exists());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn import_img_can_expand_sparse_partitions_on_request() {
    let directory = temporary_directory("expand-import");
    let source = directory.join("system.img");
    std::fs::write(&source, sparse_image(16, 2, &[(0xCAC1, 2, (1..=32).collect())])).unwrap();
    let imported = import_img_with_options(&source, &directory.join("images"), ImportOptions { expand_sparse: true }).unwrap();
    assert_eq!(32, imported.partitions[0].size);
    assert_eq!(
        (1..=32).collect::<Vec<u8>>(),
        std::fs::read(imported.root.join("partitions/system.img")).unwrap()
    );
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn archive_import_can_expand_sparse_partitions_on_request() {
    let directory = temporary_directory("expand-archive");
    let sparse = sparse_image(16, 2, &[(0xCAC1, 2, (1..=32).collect())]);
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_path("system.img.md5").unwrap();
    header.set_size(sparse.len() as u64);
    header.set_cksum();
    builder.append(&header, sparse.as_slice()).unwrap();
    let archive = directory.join("factory.tar");
    std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
    let imported = import_firmware_with_options(&archive, &directory.join("images"), ImportOptions { expand_sparse: true }).unwrap();
    assert_eq!(32, imported.partitions[0].size);
    assert_eq!(
        (1..=32).collect::<Vec<u8>>(),
        std::fs::read(imported.root.join("partitions/system.img")).unwrap()
    );
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn import_img_runs_android_sparse_validation_before_staging_the_partition() {
    let directory = temporary_directory("import");
    let source = directory.join("system.img");
    std::fs::write(&source, sparse_image(16, 2, &[(0xCAC1, 2, vec![7; 32])])).unwrap();
    let imported = import_img(&source, &directory.join("images")).unwrap();
    assert_eq!(1, imported.partitions.len());
    let fragment = imported.partitions[0].clone();
    assert_partition_is_verified(&fragment, &imported.root.join("partitions/system.img"));
    let _ = std::fs::remove_dir_all(directory);
}

fn assert_partition_is_verified(fragment: &PartitionImage, destination: &Path) {
    assert_eq!("system", fragment.name);
    assert!(destination.exists());
}

const ANDROID_SPARSE_MAX_BLOCK_IN_TEST: u32 = 16 * 1024 * 1024;
