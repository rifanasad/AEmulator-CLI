use aemu_cli::firmware::{detect_image_format, import_img, normalize_archive_path, partition_for_name, verify_md5_source, ImageFormat};
use md5::Digest;
use std::path::PathBuf;

fn temporary_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-firmware-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn archive_paths_and_partition_names_are_normalized_without_escape() {
    assert_eq!("system/build.prop", normalize_archive_path("system//build.prop").unwrap());
    for invalid in ["../escape", "/absolute", "a\\b", "C:/drive", "", "a/../b"] {
        assert!(normalize_archive_path(invalid).is_err(), "accepted {invalid}");
    }
    assert_eq!(Some("system".to_string()), partition_for_name("26.system.img.md5"));
    assert_eq!(Some("system".to_string()), partition_for_name("system.ext4.win"));
    assert_eq!(Some("system/product".to_string()), partition_for_name("product.img"));
    assert_eq!(Some("preload".to_string()), partition_for_name("hidden.img"));
    assert_eq!(None, partition_for_name("userdata.img"));
}

#[test]
fn image_magic_distinguishes_ext4_sparse_boot_and_unknown() {
    let directory = temporary_directory("magic");
    let mut ext4 = vec![0u8; 1084];
    ext4[1080] = 0x53;
    ext4[1081] = 0xEF;
    std::fs::write(directory.join("ext4.img"), &ext4).unwrap();
    std::fs::write(directory.join("sparse.img"), [0x3A, 0xFF, 0x26, 0xED, 1, 0, 0, 0]).unwrap();
    std::fs::write(directory.join("boot.img"), b"ANDROID!boot").unwrap();
    std::fs::write(directory.join("other.img"), b"not a known image").unwrap();
    assert_eq!(ImageFormat::Ext4, detect_image_format(&directory.join("ext4.img")).unwrap());
    assert_eq!(
        ImageFormat::AndroidSparse,
        detect_image_format(&directory.join("sparse.img")).unwrap()
    );
    assert_eq!(ImageFormat::BootImage, detect_image_format(&directory.join("boot.img")).unwrap());
    assert_eq!(ImageFormat::Unknown, detect_image_format(&directory.join("other.img")).unwrap());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn md5_sidecar_is_verified_before_a_raw_img_is_staged() {
    let directory = temporary_directory("sidecar");
    let image = directory.join("rom.img");
    std::fs::write(&image, b"abc").unwrap();
    std::fs::write(directory.join("rom.img.md5"), "900150983cd24fb0d6963f7d28e17f72  rom.img\n").unwrap();
    let (archive, limit, note) = verify_md5_source(&directory.join("rom.img.md5")).unwrap();
    assert_eq!(image, archive);
    assert_eq!(None, limit);
    assert_eq!(Some("MD5 sidecar verified".to_string()), note);

    let imported = import_img(&image, &directory.join("images")).unwrap();
    assert_eq!(1, imported.partitions.len());
    assert_eq!("system", imported.partitions[0].name);
    assert_eq!("partitions/system.img", imported.partitions[0].path);
    assert_eq!(
        b"abc",
        std::fs::read(imported.root.join("partitions/system.img")).unwrap().as_slice()
    );
    let metadata = std::fs::read_to_string(imported.root.join("image.json")).unwrap();
    assert!(metadata.contains("\"bootable\": false"));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn odin_md5_trailer_limits_the_tar_stream_and_rejects_mismatches() {
    let directory = temporary_directory("trailer");
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    let digest = format!("{:x}", md5::Md5::digest(&tar));
    let archive = directory.join("factory.tar.md5");
    let mut with_digest = tar.clone();
    with_digest.extend_from_slice(digest.as_bytes());
    std::fs::write(&archive, with_digest).unwrap();
    let (_, limit, note) = verify_md5_source(&archive).unwrap();
    assert_eq!(Some(512), limit);
    assert_eq!(Some("MD5 trailer verified".to_string()), note);

    let mut damaged = std::fs::read(&archive).unwrap();
    let last = damaged.len() - 1;
    damaged[last] = if damaged[last] == b'0' { b'1' } else { b'0' };
    std::fs::write(&archive, damaged).unwrap();
    assert!(verify_md5_source(&archive).is_err());
    let _ = std::fs::remove_dir_all(directory);
}
