mod support;

use aemu_cli::firmware::{import_firmware, ImportedFile, ImportedFirmware, ImportedSymlink, MAX_FIRMWARE_UPDATER_SCRIPT_BYTES};
use std::os::unix::fs::PermissionsExt;
use support::*;

fn imported_file_paths(firmware: &ImportedFirmware) -> Vec<&str> {
    firmware.files.iter().map(|file: &ImportedFile| file.path.as_str()).collect()
}

fn imported_symlink_paths(firmware: &ImportedFirmware) -> Vec<(&str, &str)> {
    firmware
        .symlinks
        .iter()
        .map(|link: &ImportedSymlink| (link.path.as_str(), link.target.as_str()))
        .collect()
}

#[test]
fn zip_symlink_entries_are_staged_as_metadata_without_host_links() {
    let directory = temp_dir("zip-symlink-entries");
    let archive = zip_archive_with_symlinks(
        &[("system/build.prop", b"ro.product.device=links\n")],
        &[("system/bin/sh", b"/system/bin/mksh"), ("system/etc/alt", b"../bin/sh")],
    );
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec!["system/build.prop"], imported_file_paths(&imported));
    assert_eq!(
        vec![("system/bin/sh", "/system/bin/mksh"), ("system/etc/alt", "../bin/sh")],
        imported_symlink_paths(&imported)
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    assert!(std::fs::symlink_metadata(imported.root.join("root/system/bin/sh")).is_err());
    assert!(!imported.root.join("root/system/bin/sh").exists());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn updater_script_symlink_statements_are_parsed_with_comments_and_permissions() {
    let directory = temp_dir("updater-symlink-basic");
    let script = concat!(
        "# create shell links\n",
        "symlink(\"/system/bin/mksh\", \"/system/bin/sh\", \"/system/xbin/sh\");\n",
        "set_perm(0, 0, 0755, \"/system/bin/sh\");\n",
    );
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_bytes()),
        ("system/build.prop", b"ro.product.device=updater\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec!["system/build.prop"], imported_file_paths(&imported));
    assert_eq!(
        vec![("system/bin/sh", "/system/bin/mksh"), ("system/xbin/sh", "/system/bin/mksh")],
        imported_symlink_paths(&imported)
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    assert!(!imported.root.join("root/META-INF").exists());
    assert!(std::fs::symlink_metadata(imported.root.join("root/system/bin/sh")).is_err());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn updater_script_modes_are_applied_to_staged_regular_files_only() {
    let directory = temp_dir("updater-mode-application");
    let script = concat!(
        "set_perm(0, 0, 0755, \"/system/bin/tool\");\n",
        "set_metadata(\"/system/build.prop\", \"uid\", 0, \"gid\", 0, \"mode\", 0711);\n",
        "set_perm_recursive(0, 0, 0755, 0600, \"/system/etc\");\n",
    );
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_bytes()),
        ("system/bin/tool", b"tool\n"),
        ("system/build.prop", b"ro.product.device=modes\n"),
        ("system/etc/config", b"config\n"),
        ("system/etc/sub/nested", b"nested\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(
        vec!["system/bin/tool", "system/build.prop", "system/etc/config", "system/etc/sub/nested"],
        imported_file_paths(&imported)
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let root = imported.root.join("root");
    let mode = |relative: &str| std::fs::metadata(root.join(relative)).unwrap().permissions().mode();
    assert_eq!(0o100755, mode("system/bin/tool"));
    assert_eq!(0o100755, mode("system/build.prop"));
    assert_eq!(0o100644, mode("system/etc/config"));
    assert_eq!(0o100644, mode("system/etc/sub/nested"));
    assert!(std::fs::symlink_metadata(root.join("system/bin/sh")).is_err());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn updater_script_modes_ignore_missing_targets() {
    let directory = temp_dir("updater-mode-missing");
    let script = concat!(
        "set_perm(0, 0, 0755, \"/system/missing\", \"/system/bin/tool\");\n",
        "set_metadata_recursive(\"/system/also-missing\", \"fmode\", 0755);\n",
    );
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_bytes()),
        ("system/build.prop", b"ro.product.device=missing-targets\n"),
        ("system/bin/tool", b"tool\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let mode = std::fs::metadata(imported.root.join("root/system/bin/tool"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(0o100755, mode);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn updater_script_duplicate_symlink_paths_use_the_last_target() {
    let directory = temp_dir("updater-symlink-last-wins");
    let script = concat!(
        "symlink(\"/a\", \"system/link\"); # old\n",
        "symlink( \"/b\" , \"system/link\" );\n",
        "symlink(\"/c\", \"system/other\");\n",
    );
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_bytes()),
        ("system/build.prop", b"ro.product.device=last\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(
        vec![("system/link", "/b"), ("system/other", "/c")],
        imported_symlink_paths(&imported)
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn updater_script_unsafe_targets_are_skipped_with_warnings() {
    let directory = temp_dir("updater-symlink-unsafe");
    let script = concat!(
        "symlink(\"\", \"system/empty\");\n",
        "symlink(\"../../escape\", \"system/escape\");\n",
        "symlink(\"/system/bin/mksh\", \"/system/../bin/sh\");\n",
        "symlink(\"/system/bin/mksh\", \"system/valid\");\n",
    );
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_bytes()),
        ("system/build.prop", b"ro.product.device=safe\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec![("system/valid", "/system/bin/mksh")], imported_symlink_paths(&imported));
    assert_eq!(3, imported.warnings.len(), "{:?}", imported.warnings);
    assert!(imported
        .warnings
        .iter()
        .all(|warning| warning.contains("skipped updater-script symlink")));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn explicit_archive_symlink_wins_over_updater_script_symlink() {
    let directory = temp_dir("archive-symlink-wins-updater");
    let script = b"symlink(\"/from-script\", \"system/link\");\n";
    let archive = zip_archive_with_symlinks(
        &[
            ("META-INF/com/google/android/updater-script", script),
            ("system/build.prop", b"ro.product.device=explicit\n"),
        ],
        &[("system/link", b"/from-archive")],
    );
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec![("system/link", "/from-archive")], imported_symlink_paths(&imported));
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("over updater-script symlink")));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn archive_symlink_wins_over_colliding_ext4_file() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(5, b"ext4-sh");
    builder.write_extent_file(6, b"ext4-prop");
    builder.write_dir(3, 2, &[(5, 1, "sh")]);
    builder.write_dir(2, 2, &[(3, 2, "bin"), (6, 1, "build.prop")]);
    let image = builder.finish();
    let directory = temp_dir("archive-symlink-wins-ext4");
    let archive = zip_archive_with_symlinks(
        &[("system/other", b"other"), ("system.img", image.as_slice())],
        &[("system/bin/sh", b"/system/bin/mksh")],
    );
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec!["system/build.prop", "system/other"], imported_file_paths(&imported));
    assert_eq!(vec![("system/bin/sh", "/system/bin/mksh")], imported_symlink_paths(&imported));
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("kept existing firmware entry system/bin/sh over ext4 copy")));
    assert!(std::fs::symlink_metadata(imported.root.join("root/system/bin/sh")).is_err());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn archive_file_wins_over_colliding_ext4_symlink() {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_symlink(5, b"/system/bin/mksh");
    builder.write_extent_file(6, b"ext4-prop");
    builder.write_dir(2, 2, &[(5, 7, "link"), (6, 1, "build.prop")]);
    let image = builder.finish();
    let directory = temp_dir("archive-file-wins-ext4-symlink");
    let archive = zip_archive(&[
        ("system/link", b"archive-file"),
        ("system/build.prop", b"archive-prop"),
        ("system.img", image.as_slice()),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec!["system/build.prop", "system/link"], imported_file_paths(&imported));
    assert!(imported.symlinks.is_empty());
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("kept existing firmware entry system/link over ext4 copy")));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn duplicate_archive_file_and_symlink_targets_abort() {
    let directory = temp_dir("duplicate-archive-link-target");
    let archive = zip_archive_with_symlinks(&[("build.prop", b"data")], &[("system/build.prop", b"/system/target")]);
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
fn partition_image_symlink_is_not_staged_as_rootfs_metadata() {
    let directory = temp_dir("partition-symlink");
    let archive = zip_archive_with_symlinks(&[("system/build.prop", b"prop")], &[("system.img", b"/target")]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert!(imported.symlinks.is_empty());
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("skipped symlink for partition image system.img")));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn explicit_archive_symlink_escape_aborts() {
    let directory = temp_dir("archive-link-escape");
    let archive = zip_archive_with_symlinks(&[("system/build.prop", b"prop")], &[("system/link", b"../../escape")]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let error = import_firmware(&source, &directory.join("images")).unwrap_err().to_string();
    assert!(error.contains("escapes the guest root"), "{error}");
    assert_images_dir_is_empty(&directory);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn oversized_updater_script_is_skipped_without_failing_import() {
    let directory = temp_dir("oversized-updater");
    let script = vec![b'#'; MAX_FIRMWARE_UPDATER_SCRIPT_BYTES as usize + 1];
    let archive = zip_archive(&[
        ("META-INF/com/google/android/updater-script", script.as_slice()),
        ("system/build.prop", b"ro.product.device=oversize\n"),
    ]);
    let source = write_image_file(&directory, "firmware.zip", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert!(imported
        .warnings
        .iter()
        .any(|warning| warning.contains("skipped updater-script larger than")));
    assert!(imported.symlinks.is_empty());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn tar_symlink_and_updater_entries_are_staged_as_metadata() {
    let directory = temp_dir("tar-symlink-links");
    let script = b"symlink(\"/system/bin/mksh\", \"/system/bin/sh\");\n";
    let archive = tar_archive_with_links(
        &[
            ("META-INF/com/google/android/updater-script", script),
            ("system/build.prop", b"ro.product.device=tar\n"),
        ],
        &[("system/bin/tool", "/system/bin/mksh")],
    );
    let source = write_image_file(&directory, "firmware.tar", &archive);
    let imported = import_firmware(&source, &directory.join("images")).unwrap();
    assert_eq!(vec!["system/build.prop"], imported_file_paths(&imported));
    assert_eq!(
        vec![("system/bin/sh", "/system/bin/mksh"), ("system/bin/tool", "/system/bin/mksh")],
        imported_symlink_paths(&imported)
    );
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    assert!(std::fs::symlink_metadata(imported.root.join("root/system/bin/tool")).is_err());
    let _ = std::fs::remove_dir_all(directory);
}
