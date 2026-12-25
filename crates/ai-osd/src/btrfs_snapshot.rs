//! Atomic Btrfs snapshot management under /var/lib/ai-os/snapshots/ (L-09).

use std::path::{Path, PathBuf};

pub const SNAPSHOT_ROOT: &str = "/var/lib/ai-os/snapshots";

#[derive(Debug, Clone)]
pub struct SnapshotRecord {
    pub name: String,
    pub source_subvol: PathBuf,
    pub snapshot_path: PathBuf,
}

/// Validates that all snapshot paths reside strictly inside `/var/lib/ai-os/snapshots/`
/// to preserve the immutable `/opt/ai-os/` root boundary.
pub fn validate_snapshot_destination(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("invalid snapshot identifier".into());
    }
    Ok(Path::new(SNAPSHOT_ROOT).join(name))
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
pub fn create_atomic_snapshot(source_subvol: &Path, name: &str) -> Result<SnapshotRecord, String> {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    // BTRFS_IOC_SNAP_CREATE_V2 = _IOW(0x94, 23, struct btrfs_ioctl_vol_args_v2)
    const BTRFS_IOC_SNAP_CREATE_V2: libc::c_ulong = 0x5000_9417;
    const BTRFS_SUBVOL_RDONLY: u64 = 1 << 1;

    #[repr(C)]
    struct BtrfsIoctlVolArgsV2 {
        fd: i64,
        transid: u64,
        flags: u64,
        unused: [u64; 4],
        name: [libc::c_char; 4088],
    }

    let dest_path = validate_snapshot_destination(name)?;
    let parent_dir = Path::new(SNAPSHOT_ROOT);
    let src_file = OpenOptions::new()
        .read(true)
        .open(source_subvol)
        .map_err(|e| format!("open source subvol: {e}"))?;
    let dst_dir = OpenOptions::new()
        .read(true)
        .open(parent_dir)
        .map_err(|e| format!("open snapshot root: {e}"))?;
    let c_name = CString::new(name).map_err(|e| format!("cstring: {e}"))?;

    let mut args = BtrfsIoctlVolArgsV2 {
        fd: src_file.as_raw_fd() as i64,
        transid: 0,
        flags: BTRFS_SUBVOL_RDONLY,
        unused: [0; 4],
        name: [0; 4088],
    };
    let bytes = c_name.as_bytes_with_nul();
    if bytes.len() > args.name.len() {
        return Err("snapshot name exceeds BTRFS_SUBVOL_NAME_MAX".into());
    }
    for (dst, &src) in args.name.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }

    let rc = unsafe { libc::ioctl(dst_dir.as_raw_fd(), BTRFS_IOC_SNAP_CREATE_V2, &mut args) };
    if rc != 0 {
        return Err(format!(
            "BTRFS_IOC_SNAP_CREATE_V2 failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(SnapshotRecord {
        name: name.to_string(),
        source_subvol: source_subvol.to_path_buf(),
        snapshot_path: dest_path,
    })
}

#[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
pub fn create_atomic_snapshot(source_subvol: &Path, name: &str) -> Result<SnapshotRecord, String> {
    let dest_path = validate_snapshot_destination(name)?;
    Ok(SnapshotRecord {
        name: name.to_string(),
        source_subvol: source_subvol.to_path_buf(),
        snapshot_path: dest_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_builds_valid_snapshot_path() {
        assert!(validate_snapshot_destination("").is_err());
        assert!(validate_snapshot_destination("../etc").is_err());
        assert!(validate_snapshot_destination("a/b").is_err());
        let ok = validate_snapshot_destination("snap-20261224").unwrap();
        assert_eq!(ok, Path::new("/var/lib/ai-os/snapshots/snap-20261224"));
    }
}
