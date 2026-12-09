//! Expanding the selection into a list of files (port of HashCalcPrepare),
//! and storage detection.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const BSLASH: u16 = b'\\' as u16;
const DRIVE_REMOTE: u32 = 4;

pub struct FileItem {
    pub path: Vec<u16>,
    /// Path relative to the common prefix of the selection
    pub display: String,
    pub size: u64,
}

impl FileItem {
    pub fn path_buf(&self) -> PathBuf {
        PathBuf::from(OsString::from_wide(&self.path))
    }
}

fn is_double_slash(path: &[u16]) -> bool {
    path.len() >= 2 && path[0] == BSLASH && path[1] == BSLASH
}

/// Number of leading UTF-16 units shared by all selected paths that can be
/// hidden in the display. Paths must not have trailing backslashes.
pub fn common_prefix(roots: &[Vec<u16>]) -> usize {
    let mut prefix = 0usize;

    for (n, current) in roots.iter().enumerate() {
        if n == 0 {
            prefix = current.iter().rposition(|&c| c == BSLASH).map_or(0, |i| i + 1);
            // For "\\" paths, we cannot cut off any of the first two slashes
            if prefix == 2 && is_double_slash(current) {
                prefix = 0;
            }
        } else {
            let prev = &roots[n - 1];
            let (mut j, mut k) = (0, 0);
            for i in 0..current.len().min(prefix) {
                if current.get(i) != prev.get(i) {
                    break;
                }
                if current[i] == BSLASH {
                    j = i + 1;
                    k += 1;
                }
            }
            // "\\server\share\" has four backslashes; never hide only part of it
            prefix = if is_double_slash(current) && k < 4 { 0 } else { j };
        }
    }

    prefix
}

/// Expands directories recursively. `found(size)` is called for each file.
/// Returns `None` if cancelled.
pub fn scan(
    roots: Vec<Vec<u16>>,
    cancelled: &dyn Fn() -> bool,
    found: &dyn Fn(u64),
) -> Option<Vec<FileItem>> {
    let roots: Vec<Vec<u16>> = roots
        .into_iter()
        .map(|mut p| {
            if p.last() == Some(&BSLASH) && p.len() > 3 {
                p.pop();
            }
            p
        })
        .filter(|p| !p.is_empty())
        .collect();

    let mut files = Vec::new();

    for root in &roots {
        if cancelled() {
            return None;
        }
        let path = PathBuf::from(OsString::from_wide(root));
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => walk(&path, &mut files, cancelled, found),
            // Explicitly selected files are always included; if they cannot be
            // read, the error shows up in the results
            meta => {
                let size = meta.map(|m| m.len()).unwrap_or(0);
                found(size);
                files.push((root.clone(), size));
            }
        }
    }

    if cancelled() {
        return None;
    }

    // Based on the files found, so that a folder shared by all of them (for
    // example the single selected folder) is not repeated on every row
    let paths: Vec<Vec<u16>> = files.iter().map(|(path, _)| path.clone()).collect();
    let prefix = common_prefix(&paths);

    Some(
        files
            .into_iter()
            .map(|(path, size)| {
                let display = String::from_utf16_lossy(&path[prefix.min(path.len())..]);
                FileItem { path, display, size }
            })
            .collect(),
    )
}

fn walk(
    dir: &Path,
    files: &mut Vec<(Vec<u16>, u64)>,
    cancelled: &dyn Fn() -> bool,
    found: &dyn Fn(u64),
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if cancelled() {
            return;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Symlinks and junctions are skipped to avoid cycles
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            walk(&path, files, cancelled, found);
        } else if let Ok(meta) = entry.metadata() {
            // Skip offline files and cloud placeholders, which would be
            // downloaded when read
            if meta.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0 {
                found(meta.len());
                files.push((path.as_os_str().encode_wide().collect(), meta.len()));
            }
        }
    }
}

/// Whether reading several files at once is likely to be faster: true for
/// SSDs and network shares, false for hard disks or if unknown.
pub fn allows_parallel_reads(path: &[u16]) -> bool {
    let mut path: Vec<u16> = path.to_vec();
    path.push(0);

    unsafe {
        let mut volume = vec![0u16; 1024];
        if GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) == 0 {
            return false;
        }
        if GetDriveTypeW(volume.as_ptr()) == DRIVE_REMOTE {
            return true;
        }

        let mut guid = vec![0u16; 64];
        if GetVolumeNameForVolumeMountPointW(volume.as_ptr(), guid.as_mut_ptr(), guid.len() as u32) == 0 {
            return false;
        }
        // "\\?\Volume{...}\" -> "\\?\Volume{...}" to open the volume itself
        let len = guid.iter().position(|&c| c == 0).unwrap_or(guid.len());
        if len > 0 && guid[len - 1] == BSLASH {
            guid[len - 1] = 0;
        }

        let handle = CreateFileW(
            guid.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut desc: DEVICE_SEEK_PENALTY_DESCRIPTOR = std::mem::zeroed();
        let mut returned = 0u32;
        let ok = DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const _,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut desc as *mut _ as *mut _,
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        );
        CloseHandle(handle);

        ok != 0
            && returned as usize >= std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()
            && desc.IncursSeekPenalty == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn prefix_single_file() {
        assert_eq!(common_prefix(&[w(r"C:\dir\file.txt")]), 7);
    }

    #[test]
    fn prefix_siblings() {
        assert_eq!(common_prefix(&[w(r"C:\dir\a.txt"), w(r"C:\dir\b.txt")]), 7);
    }

    #[test]
    fn prefix_unc_keeps_server() {
        assert_eq!(common_prefix(&[w(r"\\server\share\a.txt"), w(r"\\server\other\b.txt")]), 0);
        assert_eq!(common_prefix(&[w(r"\\server\share\a.txt"), w(r"\\server\share\b.txt")]), 15);
    }

    #[test]
    fn scan_directory() {
        let base = std::env::temp_dir().join(format!("hashcheck-scan-{}", std::process::id()));
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(base.join("a.txt"), b"12345").unwrap();
        std::fs::write(sub.join("b.txt"), b"123").unwrap();

        let root: Vec<u16> = base.as_os_str().encode_wide().collect();
        let count = std::cell::Cell::new(0u64);
        let mut files = scan(vec![root], &|| false, &|size| count.set(count.get() + size)).unwrap();
        files.sort_by(|a, b| a.display.cmp(&b.display));

        assert_eq!(files.len(), 2);
        assert_eq!(files[0].display, "a.txt");
        assert_eq!(files[1].display, r"sub\b.txt");
        assert_eq!(count.get(), 8);

        std::fs::remove_dir_all(base).unwrap();
    }
}
