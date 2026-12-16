mod support;

use aemu_cli::ext4::{Ext4ExtractLimits, Ext4ExtractedFile, Ext4ExtractedSymlink, Ext4Volume};
use aemu_cli::firmware::{import_firmware, import_img};
use std::collections::HashSet;
use support::*;

fn file_paths(files: &[Ext4ExtractedFile]) -> Vec<&str> {
    files.iter().map(|file| file.path.as_str()).collect()
}

fn symlink_paths(links: &[Ext4ExtractedSymlink]) -> Vec<(&str, &str)> {
    links.iter().map(|link| (link.path.as_str(), link.target.as_str())).collect()
}

fn raw_dir_image(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_dir_blocks(2, blocks);
    builder.finish()
}

fn assert_extract_error(name: &str, image: &[u8], expected: &str) {
    let extracted = run_extract(name, image, "vendor", default_limits());
    let message = match &extracted.result {
        Ok(_) => {
            extracted.cleanup();
            panic!("{name}: extraction unexpectedly succeeded");
        }
        Err(error) => error.to_string(),
    };
    assert!(message.contains(expected), "{name}: unexpected error: {message}");
    extracted.cleanup();
}

#[test]
fn one_kib_blocks_and_legacy_direct_pointers_extract_system_files() {
    let mut builder = Ext4Builder::new(1024, 128);
    let build_prop = b"ro.product.device=one\n";
    let app = b"binary-app";
    builder.write_extent_file(7, app);
    builder.write_extent_file(4, b"init");
    let mut direct = [0u32; 12];
    direct[0] = builder.put_block(build_prop);
    let mut legacy = InodeSpec::file(build_prop.len() as u64);
    legacy.block = legacy_block(&direct, 0, 0, 0);
    builder.write_inode(5, &legacy);
    builder.write_dir(3, 2, &[(7, 1, "app")]);
    builder.write_dir(2, 2, &[(3, 2, "bin"), (5, 1, "build.prop"), (4, 1, "init")]);
    let image = builder.finish();
    let extracted = run_extract("one-kib", &image, "system", default_limits());
    let outcome = extracted.extraction();
    assert!(!outcome.system_as_root);
    assert_eq!(
        vec!["system/bin/app", "system/build.prop", "system/init"],
        file_paths(&outcome.files)
    );
    assert_eq!(app, extracted.read("system/bin/app").as_slice());
    assert_eq!(build_prop, extracted.read("system/build.prop").as_slice());
    assert!(outcome.symlinks.is_empty());
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    extracted.cleanup();
}

#[test]
fn four_kib_system_as_root_skips_ramdisk_entries() {
    let mut builder = Ext4Builder::new(4096, 256);
    let build_prop = b"ro.build.system_root_image=true\n";
    let app = b"system-app";
    let other = b"sbin-other";
    builder.write_extent_file(10, build_prop);
    builder.write_extent_file(11, app);
    builder.write_extent_file(4, b"init");
    builder.write_extent_file(5, b"adbd");
    builder.write_extent_file(6, b"ueventd");
    builder.write_extent_file(7, other);
    builder.write_symlink(12, b"/system/bin/mksh");
    builder.write_dir(8, 3, &[(11, 1, "app"), (12, 7, "sh")]);
    builder.write_dir(3, 2, &[(10, 1, "build.prop"), (8, 2, "bin")]);
    builder.write_dir(9, 2, &[(5, 1, "adbd"), (6, 1, "ueventd.rc"), (7, 1, "other")]);
    builder.write_dir(2, 2, &[(4, 1, "init"), (3, 2, "system"), (9, 2, "sbin")]);
    let image = builder.finish();
    let extracted = run_extract("four-kib-as-root", &image, "system", default_limits());
    let outcome = extracted.extraction();
    assert!(outcome.system_as_root);
    assert_eq!(
        vec!["sbin/other", "system/bin/app", "system/build.prop"],
        file_paths(&outcome.files)
    );
    assert_eq!(build_prop, extracted.read("system/build.prop").as_slice());
    assert_eq!(other, extracted.read("sbin/other").as_slice());
    assert_eq!(vec![("system/bin/sh", "/system/bin/mksh")], symlink_paths(&outcome.symlinks));
    assert!(std::fs::symlink_metadata(extracted.root.join("system/bin/sh")).is_err());
    assert!(!extracted.root.join("init").exists());
    assert!(!extracted.root.join("sbin/adbd").exists());
    assert!(!extracted.root.join("sbin/ueventd.rc").exists());
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    extracted.cleanup();
}

#[test]
fn system_as_root_accepts_init_symlink_and_framework_marker() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(4, b"/system/bin/init");
    builder.write_extent_file(7, b"fw");
    builder.write_dir(8, 3, &[(7, 1, "fw.bin")]);
    builder.write_dir(3, 2, &[(8, 2, "framework")]);
    builder.write_dir(2, 2, &[(4, 7, "init"), (3, 2, "system")]);
    let image = builder.finish();
    let extracted = run_extract("as-root-init-link", &image, "system", default_limits());
    let outcome = extracted.extraction();
    assert!(outcome.system_as_root);
    assert_eq!(vec!["system/framework/fw.bin"], file_paths(&outcome.files));
    assert!(outcome.symlinks.is_empty());
    assert!(!extracted.root.join("init").exists());
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    extracted.cleanup();
}

#[test]
fn non_system_as_root_keeps_init_file() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(4, b"initdata");
    builder.write_extent_file(5, b"plain");
    builder.write_dir(2, 2, &[(4, 1, "init"), (5, 1, "other.txt")]);
    let image = builder.finish();
    let extracted = run_extract("not-as-root", &image, "system", default_limits());
    let outcome = extracted.extraction();
    assert!(!outcome.system_as_root);
    assert_eq!(vec!["system/init", "system/other.txt"], file_paths(&outcome.files));
    assert_eq!(b"initdata", extracted.read("system/init").as_slice());
    extracted.cleanup();
}

#[test]
fn sixty_four_bit_descriptors_and_hi_fields_are_checked() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.enable_64bit();
    builder.write_extent_file(5, b"hi");
    builder.write_dir(2, 2, &[(5, 1, "file")]);
    let image = builder.finish();
    let valid = run_extract("64bit-valid", &image, "vendor", default_limits());
    assert_eq!(vec!["vendor/file"], file_paths(&valid.extraction().files));
    assert_eq!(b"hi", valid.read("vendor/file").as_slice());
    valid.cleanup();

    let mut bad_hi = image.clone();
    put_u32(&mut bad_hi, 4096 + 0x28, 1);
    assert_extract_error("64bit-hi", &bad_hi, "outside the filesystem");

    let mut bad_blocks_hi = image.clone();
    put_u32(&mut bad_blocks_hi, 1024 + 0x150, 1);
    assert_extract_error("64bit-blocks-hi", &bad_blocks_hi, "shorter than its declared block count");

    let mut zero_desc = image.clone();
    put_u16(&mut zero_desc, 1024 + 0xFE, 0);
    assert_extract_error("64bit-zero-desc", &zero_desc, "descriptor size is zero");

    let mut bad_desc = image.clone();
    put_u16(&mut bad_desc, 1024 + 0xFE, 36);
    assert_extract_error("64bit-bad-desc", &bad_desc, "descriptor size is unsupported");

    let mut small_desc = image;
    put_u16(&mut small_desc, 1024 + 0xFE, 16);
    assert_extract_error("64bit-small-desc", &small_desc, "descriptor size is unsupported");
}

#[test]
fn metadata_csum_is_accepted_and_recover_warns() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.ro_compat = 0x400;
    builder.write_extent_file(5, b"csum");
    builder.write_dir(2, 2, &[(5, 1, "file")]);
    let csum = run_extract("metadata-csum", &builder.finish(), "vendor", default_limits());
    assert_eq!(b"csum", csum.read("vendor/file").as_slice());
    assert!(csum.extraction().warnings.is_empty());
    csum.cleanup();

    let mut builder = Ext4Builder::new(4096, 256);
    builder.incompat = EXT4_FILETYPE | EXT4_RECOVER;
    builder.write_extent_file(5, b"recover");
    builder.write_dir(2, 2, &[(5, 1, "file")]);
    let recover = run_extract("recover", &builder.finish(), "vendor", default_limits());
    assert_eq!(b"recover", recover.read("vendor/file").as_slice());
    assert!(recover
        .extraction()
        .warnings
        .iter()
        .any(|warning| warning.contains("journal recovery")));
    recover.cleanup();
}

#[test]
fn unsupported_feature_flags_fail_closed() {
    let mut meta_bg = minimal_image(4096);
    put_u32(&mut meta_bg, 1024 + 0x60, EXT4_FILETYPE | 0x10);
    assert_extract_error("meta-bg", &meta_bg, "META_BG");

    let mut journal_dev = minimal_image(4096);
    put_u32(&mut journal_dev, 1024 + 0x60, EXT4_FILETYPE | 0x8);
    assert_extract_error("journal-dev", &journal_dev, "journal device");

    let mut bigalloc = minimal_image(4096);
    put_u32(&mut bigalloc, 1024 + 0x64, 0x200);
    assert_extract_error("bigalloc", &bigalloc, "bigalloc");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.incompat = EXT4_FILETYPE | EXT4_INCOMPAT_ENCRYPT;
    builder.write_inode(5, &InodeSpec::file(4).with_flag(EXT4_ENCRYPT_FL));
    builder.write_dir(2, 2, &[(5, 1, "secret")]);
    let encrypted = run_extract("encrypted", &builder.finish(), "vendor", default_limits());
    let outcome = encrypted.extraction();
    assert!(outcome.files.is_empty());
    assert!(outcome.warnings.iter().any(|warning| warning.contains("per-file encryption")));
    assert!(outcome
        .warnings
        .iter()
        .any(|warning| warning.contains("skipped encrypted ext4 entry vendor/secret")));
    encrypted.cleanup();
}

#[test]
fn zero_superblock_counts_and_inode_size_fail_closed() {
    for (name, offset) in [("zero-inodes", 0x0usize), ("zero-blocks-group", 0x20), ("zero-inodes-group", 0x28)] {
        let mut image = minimal_image(4096);
        put_u32(&mut image, 1024 + offset, 0);
        assert_extract_error(name, &image, "zero inode or group count");
    }
    let mut inode_size = minimal_image(4096);
    put_u16(&mut inode_size, 1024 + 0x58, 0);
    assert_extract_error("zero-inode-size", &inode_size, "inode size is unsupported");
}

#[test]
fn htree_dx_root_node_and_leaf_are_read() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(5, b"htree-payload");
    let dx_root = encode_dirents(4096, true, &[(2, 2, b"."), (2, 2, b"..")]);
    let dx_node = encode_dirents(4096, true, &[(0, 0xDE, b"")]);
    let leaf = encode_dirents(4096, true, &[(5, 1, b"htree-file")]);
    builder.write_dir_blocks(2, &[dx_root, dx_node, leaf]);
    let extracted = run_extract("htree", &builder.finish(), "vendor", default_limits());
    assert_eq!(vec!["vendor/htree-file"], file_paths(&extracted.extraction().files));
    assert_eq!(b"htree-payload", extracted.read("vendor/htree-file").as_slice());
    assert!(extracted.extraction().warnings.is_empty());
    extracted.cleanup();
}

#[test]
fn malformed_dirents_are_rejected() {
    let mut short = vec![0u8; 4096];
    put_u32(&mut short, 0, 5);
    put_u16(&mut short, 4, 4);
    assert_extract_error("dirent-short", &raw_dir_image(&[short]), "invalid rec_len");

    let mut unaligned = vec![0u8; 4096];
    put_u32(&mut unaligned, 0, 5);
    put_u16(&mut unaligned, 4, 9);
    assert_extract_error("dirent-unaligned", &raw_dir_image(&[unaligned]), "invalid rec_len");

    let mut long_name = vec![0u8; 4096];
    put_u32(&mut long_name, 0, 5);
    put_u16(&mut long_name, 4, 12);
    long_name[6] = 8;
    long_name[7] = 1;
    assert_extract_error("dirent-long-name", &raw_dir_image(&[long_name]), "name exceeds its record");

    let empty = encode_dirents(4096, true, &[(5, 1, b"")]);
    assert_extract_error("dirent-empty", &raw_dir_image(&[empty]), "empty name");

    let beyond = encode_dirents(4096, true, &[(65, 1, b"bad")]);
    assert_extract_error("dirent-beyond", &raw_dir_image(&[beyond]), "beyond the inode count");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_dir(2, 2, &[(5, 1, "dup"), (6, 1, "dup")]);
    assert_extract_error("dirent-duplicate", &builder.finish(), "duplicate entry name");

    let mut first = vec![0u8; 4096];
    put_u16(&mut first, 4, 12);
    put_u32(&mut first, 12, 5);
    put_u16(&mut first, 16, 4096);
    first[18] = 1;
    first[19] = 1;
    first[20] = b'x';
    let second = vec![0u8; 4096];
    assert_extract_error(
        "dirent-cross-block",
        &raw_dir_image(&[first, second]),
        "crosses a filesystem block boundary",
    );
}

#[test]
fn non_filetype_directories_use_u16_name_lengths() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.incompat = 0;
    builder.write_extent_file(5, b"plain");
    builder.write_dir(2, 2, &[(5, 1, "file")]);
    let extracted = run_extract("no-filetype", &builder.finish(), "vendor", default_limits());
    assert_eq!(b"plain", extracted.read("vendor/file").as_slice());
    extracted.cleanup();

    let mut block = vec![0u8; 4096];
    put_u32(&mut block, 0, 5);
    put_u16(&mut block, 4, 4096);
    put_u16(&mut block, 6, 256);
    let mut builder = Ext4Builder::new(4096, 256);
    builder.incompat = 0;
    builder.write_dir_blocks(2, &[block]);
    assert_extract_error("no-filetype-long-name", &builder.finish(), "name exceeds its record");
}

#[test]
fn extent_depth_two_reads_leaf_data() {
    let mut builder = Ext4Builder::new(4096, 256);
    let payload = b"depth-two-payload";
    let data = builder.put_block(payload);
    let leaf = builder.put_block(&extent_block(4096, 0, &[extent_leaf_bytes(0, 1, u64::from(data))]));
    let index = builder.put_block(&extent_block(4096, 1, &[extent_index_bytes(0, u64::from(leaf))]));
    let mut file = InodeSpec::file(payload.len() as u64).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(2, &[extent_index_bytes(0, u64::from(index))]);
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "depth")]);
    let extracted = run_extract("extent-depth-two", &builder.finish(), "vendor", default_limits());
    assert_eq!(payload, extracted.read("vendor/depth").as_slice());
    extracted.cleanup();
}

#[test]
fn extent_cycles_out_of_range_and_overlap_fail() {
    let mut builder = Ext4Builder::new(4096, 256);
    let child = builder.alloc_block();
    let child_bytes = extent_block(4096, 1, &[extent_index_bytes(0, u64::from(child))]);
    builder.put_block_at(child, &child_bytes);
    let mut file = InodeSpec::file(4096).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(2, &[extent_index_bytes(0, u64::from(child))]);
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "cycle")]);
    assert_extract_error("extent-cycle", &builder.finish(), "referenced more than once");

    let mut builder = Ext4Builder::new(4096, 256);
    let outside = u64::from(builder.blocks_total);
    let mut file = InodeSpec::file(4096).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(0, &[extent_leaf_bytes(0, 1, outside)]);
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "outside")]);
    assert_extract_error("extent-outside", &builder.finish(), "maps blocks outside the filesystem");

    let mut builder = Ext4Builder::new(4096, 256);
    let first = builder.put_block(&[1u8; 16]);
    let second = builder.put_block(&[2u8; 16]);
    let mut file = InodeSpec::file(8192).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(
        0,
        &[
            extent_leaf_bytes(0, 2, u64::from(first)),
            extent_leaf_bytes(1, 1, u64::from(second)),
        ],
    );
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "overlap")]);
    assert_extract_error("extent-overlap", &builder.finish(), "extents overlap");
}

#[test]
fn uninitialized_extents_zero_fill_and_boundary_checks() {
    let mut builder = Ext4Builder::new(4096, 256);
    let filled = vec![0x5Au8; 4096];
    let data = builder.put_block(&filled);
    let uninit = builder.put_block(&[0xCCu8; 16]);
    let mut file = InodeSpec::file(8192).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(
        0,
        &[
            extent_leaf_bytes(0, 1, u64::from(data)),
            extent_leaf_bytes(1, 0x8001, u64::from(uninit)),
        ],
    );
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "uninit")]);
    let extracted = run_extract("extent-uninit", &builder.finish(), "vendor", default_limits());
    let bytes = extracted.read("vendor/uninit");
    assert_eq!(8192, bytes.len());
    assert!(bytes[..4096].iter().all(|byte| *byte == 0x5A));
    assert!(bytes[4096..].iter().all(|byte| *byte == 0));
    extracted.cleanup();

    let mut builder = Ext4Builder::new(4096, 256);
    let data = builder.put_block(&filled);
    let uninit = builder.put_block(&[0xCCu8; 16]);
    let mut file = InodeSpec::file(4096).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(
        0,
        &[
            extent_leaf_bytes(0, 1, u64::from(data)),
            extent_leaf_bytes(5, 0x8001, u64::from(uninit)),
        ],
    );
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "preallocated")]);
    let extracted = run_extract("extent-preallocated", &builder.finish(), "vendor", default_limits());
    assert_eq!(filled, extracted.read("vendor/preallocated"));
    extracted.cleanup();

    let mut builder = Ext4Builder::new(4096, 256);
    let mut file = InodeSpec::file(4096).with_flag(EXT4_EXTENTS);
    file.block = extent_root_block(0, &[extent_leaf_bytes(0, 0x8000, 1)]);
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "boundary")]);
    assert_extract_error("extent-len-boundary", &builder.finish(), "exceeds the inode block count");
}

#[test]
fn legacy_indirect_blocks_and_holes_are_read() {
    let mut builder = Ext4Builder::new(1024, 128);
    let data = vec![0x7Eu8; 1024];
    let data_block = builder.put_block(&data);
    let indirect = builder.put_block(&legacy_pointer_block(1024, &[0, data_block]));
    let mut file = InodeSpec::file(14 * 1024);
    file.block = legacy_block(&[0u32; 12], indirect, 0, 0);
    builder.write_inode(5, &file);
    builder.write_dir(2, 2, &[(5, 1, "legacy")]);
    let extracted = run_extract("legacy-indirect", &builder.finish(), "system", default_limits());
    let bytes = extracted.read("system/legacy");
    assert_eq!(14 * 1024, bytes.len());
    assert!(bytes[..13 * 1024].iter().all(|byte| *byte == 0));
    assert_eq!(&data[..], &bytes[13 * 1024..]);
    extracted.cleanup();
}

#[test]
fn inline_data_and_inline_directories_are_handled() {
    let mut builder = Ext4Builder::new(4096, 256);
    let inline = InodeSpec::file(11).with_flag(EXT4_INLINE).with_block_bytes(b"inline-data");
    builder.write_inode(5, &inline);
    builder.write_dir(2, 2, &[(5, 1, "inline")]);
    let extracted = run_extract("inline-valid", &builder.finish(), "vendor", default_limits());
    assert_eq!(b"inline-data", extracted.read("vendor/inline").as_slice());
    extracted.cleanup();

    let mut builder = Ext4Builder::new(4096, 256);
    let inline = InodeSpec::file(61).with_flag(EXT4_INLINE).with_block_bytes(&[b'x'; 60]);
    builder.write_inode(5, &inline);
    builder.write_dir(2, 2, &[(5, 1, "inline")]);
    let extracted = run_extract("inline-too-large", &builder.finish(), "vendor", default_limits());
    assert!(extracted.error().contains("60-byte"));
    assert!(!extracted.root.join("vendor/inline").exists());
    extracted.cleanup();

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_inode(5, &InodeSpec::dir(4096).with_flag(EXT4_INLINE));
    builder.write_dir(2, 2, &[(5, 2, "dir")]);
    assert_extract_error("inline-directory", &builder.finish(), "inline directories are unsupported");
}

#[test]
fn fast_and_slow_symlinks_are_recorded_without_host_links() {
    let fast_target = format!("/{}", "a".repeat(58));
    let slow_target = format!("/{}", "b".repeat(59));
    assert_eq!(59, fast_target.len());
    assert_eq!(60, slow_target.len());
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, fast_target.as_bytes());
    builder.write_symlink(6, slow_target.as_bytes());
    builder.write_dir(2, 2, &[(5, 7, "fast"), (6, 7, "slow")]);
    let extracted = run_extract("symlinks", &builder.finish(), "vendor", default_limits());
    let outcome = extracted.extraction();
    assert_eq!(
        vec![("vendor/fast", fast_target.as_str()), ("vendor/slow", slow_target.as_str())],
        symlink_paths(&outcome.symlinks)
    );
    assert!(outcome.files.is_empty());
    assert!(std::fs::symlink_metadata(extracted.root.join("vendor/fast")).is_err());
    assert!(std::fs::symlink_metadata(extracted.root.join("vendor/slow")).is_err());
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    extracted.cleanup();
}

#[test]
fn legacy_short_slow_symlink_uses_block_pointer() {
    let mut builder = Ext4Builder::new(1024, 128);
    let target = b"short";
    let data = builder.put_block(target);
    let mut link = InodeSpec::symlink(target.len() as u64).with_blocks(2);
    link.block = legacy_block(&[data, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0, 0, 0);
    builder.write_inode(5, &link);
    builder.write_dir(2, 2, &[(5, 7, "slow-short")]);
    let extracted = run_extract("legacy-slow-short", &builder.finish(), "vendor", default_limits());
    assert_eq!(
        vec![("vendor/slow-short", "short")],
        symlink_paths(&extracted.extraction().symlinks)
    );
    extracted.cleanup();
}

#[test]
fn symlink_size_nul_and_utf8_limits_fail_closed() {
    let mut builder = Ext4Builder::new(4096, 256);
    let link = InodeSpec::symlink(4097).with_block_bytes(&[b'a'; 60]);
    builder.write_inode(5, &link);
    builder.write_dir(2, 2, &[(5, 7, "too-long")]);
    assert_extract_error("symlink-too-long", &builder.finish(), "4096");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"/bin/sh\0x");
    builder.write_dir(2, 2, &[(5, 7, "nul")]);
    assert_extract_error("symlink-nul", &builder.finish(), "contains NUL");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, &[0xFF, 0xFE, 0xFD]);
    builder.write_dir(2, 2, &[(5, 7, "utf8")]);
    assert_extract_error("symlink-utf8", &builder.finish(), "not valid UTF-8");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"");
    builder.write_dir(2, 2, &[(5, 7, "empty")]);
    assert_extract_error("symlink-empty", &builder.finish(), "target is empty");
}

#[test]
fn ext4_symlink_target_containment_matches_archive_rules() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"..\\escape");
    builder.write_dir(2, 2, &[(5, 7, "link")]);
    assert_extract_error("ext4-symlink-backslash", &builder.finish(), "unsafe control character");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"/bin/sh\nx");
    builder.write_dir(2, 2, &[(5, 7, "link")]);
    assert_extract_error("ext4-symlink-control", &builder.finish(), "unsafe control character");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"../../escape");
    builder.write_dir(2, 2, &[(5, 7, "link")]);
    assert_extract_error("ext4-symlink-escape", &builder.finish(), "escapes the guest root");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"../system/bin/mksh");
    builder.write_dir(2, 2, &[(5, 7, "link")]);
    let extracted = run_extract("ext4-symlink-relative", &builder.finish(), "vendor", default_limits());
    assert_eq!(
        vec![("vendor/link", "../system/bin/mksh")],
        symlink_paths(&extracted.extraction().symlinks)
    );
    assert!(extracted.extraction().warnings.is_empty(), "{:?}", extracted.extraction().warnings);
    extracted.cleanup();
}

#[test]
fn lost_found_and_care_map_skip_policy_is_scoped() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(4, b"ignored");
    builder.write_extent_file(5, b"root-care");
    builder.write_extent_file(7, b"nested-care");
    builder.write_extent_file(8, b"prop");
    builder.write_extent_file(11, b"kept");
    builder.write_extent_file(13, b"other-care");
    builder.write_dir(3, 2, &[(4, 1, "ignored.txt")]);
    builder.write_dir(6, 2, &[(7, 1, "care_map.pb"), (8, 1, "build.prop")]);
    builder.write_dir(10, 9, &[(11, 1, "kept.txt")]);
    builder.write_dir(9, 2, &[(10, 2, "lost+found")]);
    builder.write_dir(12, 2, &[(13, 1, "care_map.pb")]);
    builder.write_dir(
        2,
        2,
        &[
            (3, 2, "lost+found"),
            (5, 1, "Care_Map.PB"),
            (6, 2, "system"),
            (9, 2, "data"),
            (12, 2, "other"),
        ],
    );
    let extracted = run_extract("skip-policy", &builder.finish(), "system", default_limits());
    let outcome = extracted.extraction();
    assert_eq!(
        vec![
            "system/data/lost+found/kept.txt",
            "system/other/care_map.pb",
            "system/system/build.prop",
        ],
        file_paths(&outcome.files)
    );
    assert_eq!(b"kept", extracted.read("system/data/lost+found/kept.txt").as_slice());
    assert_eq!(b"other-care", extracted.read("system/other/care_map.pb").as_slice());
    assert!(!extracted.root.join("system/Care_Map.PB").exists());
    assert!(!extracted.root.join("system/lost+found").exists());
    assert!(!extracted.root.join("system/system/care_map.pb").exists());
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    extracted.cleanup();

    let vendor = image_with_root_file("care_map.pb", b"vendor-care");
    let extracted = run_extract("vendor-care-map", &vendor, "vendor", default_limits());
    assert_eq!(b"vendor-care", extracted.read("vendor/care_map.pb").as_slice());
    extracted.cleanup();
}

#[test]
fn global_staging_budget_is_shared_across_partitions() {
    let limits = Ext4ExtractLimits {
        max_entries: 1000,
        max_file_bytes: 4096,
        max_total_bytes: 10,
    };
    let system = image_with_root_file("a", b"123456");
    let vendor = image_with_root_file("b", b"12345");
    let first = run_extract("budget-system", &system, "system", limits);
    assert_eq!(6, first.staged_bytes);
    assert_eq!(b"123456", first.read("system/a").as_slice());
    let second = run_extract_state("budget-vendor", &vendor, "vendor", limits, first.staged_bytes, &HashSet::new());
    assert!(second.error().contains("staging limit"));
    assert_eq!(6, second.staged_bytes);
    first.cleanup();
    second.cleanup();
}

#[test]
fn zip_collision_archive_file_wins_and_directory_collision_aborts() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(5, b"image");
    builder.write_extent_file(6, b"other");
    builder.write_dir(2, 2, &[(5, 1, "build.prop"), (6, 1, "other")]);
    let image = builder.finish();
    let directory = temp_dir("zip-collision-file");
    let archive = zip_archive(&[("system/build.prop", b"archive"), ("system.img", image.as_slice())]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    let paths: Vec<&str> = imported.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(vec!["system/build.prop", "system/other"], paths);
    assert_eq!(
        b"archive",
        std::fs::read(imported.root.join("root/system/build.prop")).unwrap().as_slice()
    );
    assert_eq!(b"other", std::fs::read(imported.root.join("root/system/other")).unwrap().as_slice());
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("kept existing firmware entry system/build.prop")));
    let _ = std::fs::remove_dir_all(directory);

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(6, b"nested");
    builder.write_dir(5, 2, &[(6, 1, "nested")]);
    builder.write_dir(2, 2, &[(5, 2, "build.prop")]);
    let image = builder.finish();
    let directory = temp_dir("zip-collision-dir");
    let archive = zip_archive(&[("system/build.prop", b"archive"), ("system.img", image.as_slice())]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let error = import_firmware(&source, &directory.join("images")).unwrap_err().to_string();
    assert!(error.contains("firmware path collision at system/build.prop"), "{error}");
    assert_images_dir_is_empty(&directory);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn duplicate_archive_targets_abort_before_extraction() {
    let image = image_with_root_file("build.prop", b"image");
    let directory = temp_dir("duplicate-partition");
    let archive = zip_archive(&[("system.img", image.as_slice()), ("26.system.img.md5", image.as_slice())]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let error = import_firmware(&source, &directory.join("images")).unwrap_err().to_string();
    assert!(error.contains("duplicate firmware"), "{error}");
    assert_images_dir_is_empty(&directory);
    let _ = std::fs::remove_dir_all(directory);

    let directory = temp_dir("duplicate-rootfs");
    let archive = zip_archive(&[("build.prop", b"first"), ("system/build.prop", b"second")]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let error = import_firmware(&source, &directory.join("images")).unwrap_err().to_string();
    assert!(
        error.contains("duplicate firmware archive target root/system/build.prop"),
        "{error}"
    );
    assert_images_dir_is_empty(&directory);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn raw_img_symlink_build_prop_and_image_json_are_deterministic() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(4, b"ro.product.device=link\n");
    builder.write_symlink(5, b"/system/etc/build.prop");
    builder.write_dir(3, 2, &[(4, 1, "build.prop")]);
    builder.write_dir(2, 2, &[(3, 2, "etc"), (5, 7, "build.prop")]);
    let image = builder.finish();
    let directory = temp_dir("deterministic-img");
    let source = write_image_file(&directory, "system.img", &image);
    let first = import_img(&source, &directory.join("images-a")).unwrap();
    let second = import_img(&source, &directory.join("images-b")).unwrap();
    assert_eq!(first.files, second.files);
    assert_eq!(first.symlinks, second.symlinks);
    assert_eq!(first.partitions, second.partitions);
    assert_eq!(first.warnings, second.warnings);
    assert!(first.warnings.is_empty(), "{:?}", first.warnings);
    assert_eq!(1, first.files.len());
    assert_eq!("system/etc/build.prop", first.files[0].path);
    assert_eq!(1, first.symlinks.len());
    assert_eq!("system/build.prop", first.symlinks[0].path);
    assert_eq!("/system/etc/build.prop", first.symlinks[0].target);
    let first_json = std::fs::read(first.root.join("image.json")).unwrap();
    let second_json = std::fs::read(second.root.join("image.json")).unwrap();
    assert_eq!(first_json, second_json);
    let metadata: serde_json::Value = serde_json::from_slice(&first_json).unwrap();
    assert_eq!(Some(1), metadata["schema"].as_i64());
    assert_eq!(Some(false), metadata["bootable"].as_bool());
    assert_eq!(Some("system/etc/build.prop"), metadata["rootfs"][0]["path"].as_str());
    assert_eq!(Some("system/build.prop"), metadata["symlinks"][0]["path"].as_str());
    assert_eq!(Some("/system/etc/build.prop"), metadata["symlinks"][0]["target"].as_str());
    assert_eq!(Some("ext4"), metadata["partitions"][0]["format"].as_str());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn vendor_only_and_product_only_img_imports_validate_rootfs() {
    let directory = temp_dir("vendor-only");
    let source = write_image_file(&directory, "vendor.img", &image_with_root_file("care_map.pb", b"vendor"));
    let imported = import_img(&source, &directory.join("images")).unwrap();
    assert_eq!(1, imported.files.len());
    assert_eq!("vendor/care_map.pb", imported.files[0].path);
    assert_eq!(
        b"vendor",
        std::fs::read(imported.root.join("root/vendor/care_map.pb")).unwrap().as_slice()
    );
    assert!(imported.warnings.iter().any(|warning| warning.contains("no system/build.prop")));
    let _ = std::fs::remove_dir_all(directory);

    let directory = temp_dir("product-only");
    let source = write_image_file(&directory, "product.img", &image_with_root_file("app", b"product"));
    let imported = import_img(&source, &directory.join("images")).unwrap();
    assert_eq!(1, imported.files.len());
    assert_eq!("system/product/app", imported.files[0].path);
    assert_eq!("system/product", imported.partitions[0].name);
    assert_eq!("partitions/system/product.img", imported.partitions[0].path);
    assert_eq!(
        b"product",
        std::fs::read(imported.root.join("root/system/product/app")).unwrap().as_slice()
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn failed_ext4_import_cleans_staging_directory() {
    let mut image = minimal_image(4096);
    put_u32(&mut image, 1024 + 0x28, 0);
    let directory = temp_dir("failed-import-cleanup");
    let source = write_image_file(&directory, "system.img", &image);
    assert!(import_img(&source, &directory.join("images")).is_err());
    assert_images_dir_is_empty(&directory);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn ext4_and_firmware_warning_caps_are_bounded() {
    let names: Vec<String> = (0..101).map(|index| format!("x{index:03}")).collect();
    let children: Vec<(u32, u8, &str)> = names.iter().map(|name| (3, 0, name.as_str())).collect();
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_inode(3, &InodeSpec::special());
    builder.write_dir(2, 2, &children);
    let image = builder.finish();
    let extracted = run_extract("ext4-warning-cap", &image, "system", default_limits());
    let outcome = extracted.extraction();
    assert_eq!(101, outcome.entries);
    assert_eq!(101, outcome.warnings.len());
    assert!(outcome.warnings[100].contains("1 additional ext4 warnings omitted"));
    extracted.cleanup();

    let mut limited = default_limits();
    limited.max_entries = 100;
    let limited_result = run_extract("ext4-entry-cap", &image, "system", limited);
    assert!(limited_result.error().contains("more than 100 entries"));
    limited_result.cleanup();

    let directory = temp_dir("firmware-warning-cap");
    let source = write_image_file(&directory, "system.img", &image);
    let imported = import_img(&source, &directory.join("images")).unwrap();
    assert_eq!(101, imported.warnings.len());
    assert!(imported.warnings[100].contains("1 additional firmware import warnings omitted"));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn invalid_inodes_fail_closed_without_panicking() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_inode(5, &InodeSpec::file(1).with_links(0));
    builder.write_dir(2, 2, &[(5, 1, "bad")]);
    assert_extract_error("inode-zero-links", &builder.finish(), "zero links");

    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_raw_inode(5, &[0u8; 128]);
    builder.write_dir(2, 2, &[(5, 1, "bad")]);
    assert_extract_error("inode-unallocated", &builder.finish(), "unallocated");

    let directory = temp_dir("inode-bounds");
    let path = write_image_file(&directory, "image.img", &minimal_image(4096));
    let mut volume = Ext4Volume::open(&path).unwrap();
    assert!(volume.inode(0).is_err());
    assert!(volume.inode(65).is_err());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn directory_acl_field_is_not_size_high() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(5, b"payload");
    builder.write_dir(3, 2, &[(5, 1, "file")]);
    builder.write_dir(2, 2, &[(3, 2, "dir")]);
    let inode_offset = builder.inode_table_block as usize * builder.block_size + 2 * builder.inode_size + 0x6C;
    let mut image = builder.finish();
    put_u32(&mut image, inode_offset, 123);
    let extracted = run_extract("directory-acl", &image, "vendor", default_limits());
    assert_eq!(b"payload", extracted.read("vendor/dir/file").as_slice());
    extracted.cleanup();
}
