//! Parsing checksums entered by the user, and text output formats.

use crate::hash::{Algo, Hashes};

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Empty,
    Invalid,
    Valid(Algo, String),
}

const PREFIXES: &[(&str, Algo)] = &[
    ("sha256", Algo::Sha256),
    ("sha-256", Algo::Sha256),
    ("md5", Algo::Md5),
    ("crc32", Algo::Crc32),
    ("crc-32", Algo::Crc32),
];

fn algo_for_len(len: usize) -> Option<Algo> {
    Algo::ALL.into_iter().find(|a| a.hex_len() == len)
}

fn as_hex(s: &str) -> Option<(Algo, String)> {
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    algo_for_len(s.len()).map(|algo| (algo, s.to_ascii_lowercase()))
}

/// Parses a checksum as typed or pasted by the user.
///
/// Accepts upper or lower case, an optional `sha256:` / `md5:` / `crc32:`
/// prefix, whitespace between groups of digits, `sha256sum`-style lines
/// (`<hash>  <filename>`) and BSD-style lines (`SHA256 (file) = <hash>`).
pub fn parse(input: &str) -> Parsed {
    let mut text = input.trim();
    if text.is_empty() {
        return Parsed::Empty;
    }

    let mut expected = None;
    for (prefix, algo) in PREFIXES {
        if text.len() > prefix.len()
            && text.is_char_boundary(prefix.len())
            && text[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            let rest = text[prefix.len()..].trim_start();
            if let Some(rest) = rest.strip_prefix([':', '=']) {
                text = rest.trim();
                expected = Some(*algo);
                break;
            }
        }
    }

    let joined: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let found = as_hex(&joined).or_else(|| text.split_whitespace().find_map(as_hex));

    match found {
        Some((algo, hex)) if expected.is_none_or(|e| e == algo) => Parsed::Valid(algo, hex),
        _ => Parsed::Invalid,
    }
}

/// Human-readable block for one file.
pub fn text_block(name: &str, result: Result<&Hashes, &str>) -> String {
    match result {
        Ok(h) => format!(
            "   File: {name}\r\n CRC-32: {}\r\n    MD5: {}\r\nSHA-256: {}\r\n\r\n",
            h.crc32, h.md5, h.sha256
        ),
        Err(error) => format!("   File: {name}\r\n  Error: {error}\r\n\r\n"),
    }
}

/// A line as produced by `sha256sum` / `md5sum` in binary mode. Paths use
/// forward slashes so the output can be checked with the GNU tools.
pub fn sum_line(hash: &str, name: &str) -> String {
    format!("{hash} *{}\r\n", name.replace('\\', "/"))
}

pub fn format_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

    #[test]
    fn plain_values() {
        assert_eq!(parse(SHA), Parsed::Valid(Algo::Sha256, SHA.into()));
        assert_eq!(parse(MD5), Parsed::Valid(Algo::Md5, MD5.into()));
        assert_eq!(parse("DEADBEEF"), Parsed::Valid(Algo::Crc32, "deadbeef".into()));
    }

    #[test]
    fn whitespace_and_case() {
        assert_eq!(parse(&format!("  {}\r\n", SHA.to_uppercase())), Parsed::Valid(Algo::Sha256, SHA.into()));
        let grouped = "d41d8cd9 8f00b204 e9800998 ecf8427e";
        assert_eq!(parse(grouped), Parsed::Valid(Algo::Md5, MD5.into()));
    }

    #[test]
    fn prefixes() {
        assert_eq!(parse(&format!("sha256:{SHA}")), Parsed::Valid(Algo::Sha256, SHA.into()));
        assert_eq!(parse(&format!("SHA-256: {SHA}")), Parsed::Valid(Algo::Sha256, SHA.into()));
        assert_eq!(parse(&format!("md5={MD5}")), Parsed::Valid(Algo::Md5, MD5.into()));
        // Prefix does not match the length
        assert_eq!(parse(&format!("md5:{SHA}")), Parsed::Invalid);
    }

    #[test]
    fn sum_file_lines() {
        assert_eq!(parse(&format!("{SHA} *ubuntu.iso")), Parsed::Valid(Algo::Sha256, SHA.into()));
        assert_eq!(parse(&format!("{MD5}  file name.txt")), Parsed::Valid(Algo::Md5, MD5.into()));
        assert_eq!(parse(&format!("SHA256 (ubuntu.iso) = {SHA}")), Parsed::Valid(Algo::Sha256, SHA.into()));
    }

    #[test]
    fn invalid_and_empty() {
        assert_eq!(parse("   "), Parsed::Empty);
        assert_eq!(parse("hello world"), Parsed::Invalid);
        assert_eq!(parse("abc123"), Parsed::Invalid);
        assert_eq!(parse(&SHA[..63]), Parsed::Invalid);
    }

    #[test]
    fn output_formats() {
        assert_eq!(sum_line(MD5, r"dir\file.txt"), format!("{MD5} *dir/file.txt\r\n"));
        assert_eq!(format_duration(4), "0:04");
        assert_eq!(format_duration(125), "2:05");
        assert_eq!(format_duration(3723), "1:02:03");
    }
}
