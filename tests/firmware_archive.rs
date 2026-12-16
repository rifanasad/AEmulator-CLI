use aemu_cli::firmware::import_firmware;
use md5::{Digest, Md5};
use std::io::{Cursor, Write};
use std::path::PathBuf;

fn temporary_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-archive-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn custom_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, contents) in entries {
        writer.start_file(name, options).unwrap();
        writer.write_all(contents).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn tar_with_system_img() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_path("system.img.md5").unwrap();
    header.set_size(3);
    header.set_cksum();
    builder.append(&mut header, &b"abc"[..]).unwrap();
    builder.into_inner().unwrap()
}

#[test]
fn custom_zip_extracts_rootfs_and_partition_images() {
    let directory = temporary_directory("zip");
    let archive = custom_zip(&[
        ("system/build.prop", b"ro.product.device=pixel\n"),
        ("system/bin/app", b"binary"),
        ("vendor.img", b"vendor"),
        (
            "META-INF/com/google/android/updater-script",
            b"symlink(/system/bin/app, /system/bin/tool);",
        ),
    ]);
    std::fs::write(directory.join("custom.zip"), archive).unwrap();
    let imported = import_firmware(&directory.join("custom.zip"), &directory.join("images")).unwrap();
    assert_eq!(2, imported.files.len());
    assert_eq!(1, imported.partitions.len());
    assert_eq!("vendor", imported.partitions[0].name);
    assert_eq!(
        b"binary",
        std::fs::read(imported.root.join("root/system/bin/app")).unwrap().as_slice()
    );
    assert_eq!(
        b"vendor",
        std::fs::read(imported.root.join("partitions/vendor.img")).unwrap().as_slice()
    );
    let metadata = std::fs::read_to_string(imported.root.join("image.json")).unwrap();
    assert!(metadata.contains("system/build.prop"));
    assert!(metadata.contains("\"bootable\": false"));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn zip_traversal_aborts_and_removes_the_partial_image() {
    let directory = temporary_directory("zip-traversal");
    let archive = custom_zip(&[("../escape", b"bad")]);
    std::fs::write(directory.join("bad.zip"), archive).unwrap();
    assert!(import_firmware(&directory.join("bad.zip"), &directory.join("images")).is_err());
    let images = directory.join("images");
    assert!(!images.exists() || std::fs::read_dir(images).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn odin_member_md5_suffix_becomes_a_system_image() {
    let directory = temporary_directory("tar");
    std::fs::write(directory.join("factory.tar"), tar_with_system_img()).unwrap();
    let imported = import_firmware(&directory.join("factory.tar"), &directory.join("images")).unwrap();
    assert!(imported.files.is_empty());
    assert_eq!(1, imported.partitions.len());
    assert_eq!("system", imported.partitions[0].name);
    assert_eq!(
        b"abc",
        std::fs::read(imported.root.join("partitions/system.img")).unwrap().as_slice()
    );
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn md5_sidecar_flows_from_verification_into_tar_import() {
    let directory = temporary_directory("tar-sidecar");
    let tar = tar_with_system_img();
    let archive = directory.join("factory.tar");
    std::fs::write(&archive, &tar).unwrap();
    let digest = format!("{:x}", Md5::digest(&tar));
    let sidecar = directory.join("factory.tar.md5");
    std::fs::write(&sidecar, format!("{digest}  factory.tar\n")).unwrap();
    let imported = import_firmware(&sidecar, &directory.join("images")).unwrap();
    assert_eq!(1, imported.partitions.len());
    assert_eq!(
        b"abc",
        std::fs::read(imported.root.join("partitions/system.img")).unwrap().as_slice()
    );
    let _ = std::fs::remove_dir_all(directory);
}
