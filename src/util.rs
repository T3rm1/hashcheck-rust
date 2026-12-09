//! Small helpers shared across modules.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::core::GUID;

pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Null-terminated UTF-16 string.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// The system's description of an I/O error, without Rust's " (os error N)"
/// suffix, e.g. "Access is denied."
pub fn io_error_message(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") {
        Some(i) => text[..i].trim_end().to_string(),
        None => text,
    }
}
