//! File hashing (CRC-32, MD5, SHA-256).
//!
//! Two strategies:
//! - [`Pipeline`]: one reader thread plus one thread per algorithm, with a
//!   small pool of large buffers. Reading overlaps with hashing and the three
//!   algorithms run in parallel. Used for large files and for sequential mode.
//! - [`hash_simple`]: everything on the calling thread. Used for small files
//!   when several files are hashed in parallel.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use md5::{Digest, Md5};
use sha2::Sha256;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use crate::util::io_error_message;

/// Block size used by the pipeline.
const PIPELINE_BLOCK_SIZE: usize = 1 << 20;
/// Number of blocks in flight; allows reading ahead while hashing.
const PIPELINE_BUFFERS: usize = 4;
/// Buffer size for [`hash_simple`].
pub const SIMPLE_BUFFER_SIZE: usize = 256 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Crc32,
    Md5,
    Sha256,
}

impl Algo {
    pub const ALL: [Algo; 3] = [Algo::Crc32, Algo::Md5, Algo::Sha256];

    pub fn name(self) -> &'static str {
        match self {
            Algo::Crc32 => "CRC-32",
            Algo::Md5 => "MD5",
            Algo::Sha256 => "SHA-256",
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Algo::Crc32 => 8,
            Algo::Md5 => 32,
            Algo::Sha256 => 64,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hashes {
    pub crc32: String,
    pub md5: String,
    pub sha256: String,
}

impl Hashes {
    pub fn get(&self, algo: Algo) -> &str {
        match algo {
            Algo::Crc32 => &self.crc32,
            Algo::Md5 => &self.md5,
            Algo::Sha256 => &self.sha256,
        }
    }
}

#[derive(Debug)]
pub enum HashError {
    Cancelled,
    Io(String),
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0xF) as usize] as char);
    }
    s
}

fn open_for_reading(path: &Path) -> Result<File, HashError> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
        .map_err(|e| HashError::Io(io_error_message(&e)))
}

/// Reads until `buf` is full or the end of the file is reached.
fn read_full(file: &mut File, buf: &mut [u8]) -> Result<usize, HashError> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(HashError::Io(io_error_message(&e))),
        }
    }
    Ok(filled)
}

/*============================================================================*\
    Per-algorithm state
\*============================================================================*/

enum State {
    Crc32(crc32fast::Hasher),
    Md5(Md5),
    Sha256(Sha256),
}

impl State {
    fn new(algo: Algo) -> State {
        match algo {
            Algo::Crc32 => State::Crc32(crc32fast::Hasher::new()),
            Algo::Md5 => State::Md5(Md5::new()),
            Algo::Sha256 => State::Sha256(Sha256::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            State::Crc32(h) => h.update(data),
            State::Md5(h) => h.update(data),
            State::Sha256(h) => h.update(data),
        }
    }

    fn finish(self) -> String {
        match self {
            State::Crc32(h) => format!("{:08x}", h.finalize()),
            State::Md5(h) => to_hex(&h.finalize()),
            State::Sha256(h) => to_hex(&h.finalize()),
        }
    }
}

/*============================================================================*\
    Single-threaded hashing
\*============================================================================*/

/// Hashes a file on the calling thread. `checkpoint` is called before every
/// read (returning `false` cancels); `progress` receives the bytes read.
pub fn hash_simple(
    path: &Path,
    buffer: &mut [u8],
    checkpoint: &dyn Fn() -> bool,
    progress: &dyn Fn(u64),
) -> Result<Hashes, HashError> {
    let mut file = open_for_reading(path)?;
    let mut states = Algo::ALL.map(State::new);

    loop {
        if !checkpoint() {
            return Err(HashError::Cancelled);
        }
        let n = read_full(&mut file, buffer)?;
        if n == 0 {
            break;
        }
        for state in &mut states {
            state.update(&buffer[..n]);
        }
        progress(n as u64);
    }

    let [crc32, md5, sha256] = states.map(State::finish);
    Ok(Hashes { crc32, md5, sha256 })
}

/*============================================================================*\
    Pipelined hashing
\*============================================================================*/

struct Block {
    buf: Vec<u8>,
    len: usize,
}

enum Msg {
    Data(Arc<Block>),
    Finish(Sender<(Algo, String)>),
    Reset,
}

pub struct Pipeline {
    senders: Vec<Sender<Msg>>,
    free_tx: Sender<Vec<u8>>,
    free_rx: Receiver<Vec<u8>>,
}

fn hasher_loop(algo: Algo, rx: Receiver<Msg>, free_tx: Sender<Vec<u8>>) {
    let mut state = State::new(algo);
    for msg in rx {
        match msg {
            Msg::Data(block) => {
                state.update(&block.buf[..block.len]);
                // The last hasher to finish with a block returns its buffer
                if let Some(block) = Arc::into_inner(block) {
                    let _ = free_tx.send(block.buf);
                }
            }
            Msg::Finish(reply) => {
                let done = std::mem::replace(&mut state, State::new(algo));
                let _ = reply.send((algo, done.finish()));
            }
            Msg::Reset => state = State::new(algo),
        }
    }
}

/// Runs `f` with a pipeline whose helper threads live for the duration of
/// the call.
pub fn with_pipeline<R>(f: impl FnOnce(&mut Pipeline) -> R) -> R {
    std::thread::scope(|scope| {
        let (free_tx, free_rx) = channel();
        for _ in 0..PIPELINE_BUFFERS {
            let _ = free_tx.send(vec![0u8; PIPELINE_BLOCK_SIZE]);
        }

        let mut senders = Vec::with_capacity(Algo::ALL.len());
        for algo in Algo::ALL {
            let (tx, rx) = channel();
            let free_tx = free_tx.clone();
            scope.spawn(move || hasher_loop(algo, rx, free_tx));
            senders.push(tx);
        }

        let mut pipeline = Pipeline { senders, free_tx, free_rx };
        let result = f(&mut pipeline);
        // Dropping the senders ends the hasher threads; the scope joins them
        drop(pipeline);
        result
    })
}

impl Pipeline {
    fn reset(&self) {
        for tx in &self.senders {
            let _ = tx.send(Msg::Reset);
        }
    }

    pub fn hash(
        &mut self,
        path: &Path,
        checkpoint: &dyn Fn() -> bool,
        progress: &dyn Fn(u64),
    ) -> Result<Hashes, HashError> {
        let mut file = open_for_reading(path)?;

        loop {
            if !checkpoint() {
                self.reset();
                return Err(HashError::Cancelled);
            }

            // We always hold a sender, so this cannot fail
            let mut buf = self.free_rx.recv().expect("buffer pool closed");
            let n = match read_full(&mut file, &mut buf) {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.free_tx.send(buf);
                    self.reset();
                    return Err(e);
                }
            };
            if n == 0 {
                let _ = self.free_tx.send(buf);
                break;
            }
            progress(n as u64);

            // Only the hashers may hold references, otherwise the buffer
            // would never make it back into the pool
            let block = Arc::new(Block { buf, len: n });
            let (last, rest) = self.senders.split_last().expect("no hashers");
            for tx in rest {
                let _ = tx.send(Msg::Data(Arc::clone(&block)));
            }
            let _ = last.send(Msg::Data(block));
        }

        let (reply_tx, reply_rx) = channel();
        for tx in &self.senders {
            let _ = tx.send(Msg::Finish(reply_tx.clone()));
        }
        drop(reply_tx);

        let mut hashes = Hashes { crc32: String::new(), md5: String::new(), sha256: String::new() };
        for (algo, hex) in reply_rx {
            match algo {
                Algo::Crc32 => hashes.crc32 = hex,
                Algo::Md5 => hashes.md5 = hex,
                Algo::Sha256 => hashes.sha256 = hex,
            }
        }
        Ok(hashes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(name: &str, data: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("hashcheck-test-{}-{name}", std::process::id()));
        std::fs::File::create(&path).unwrap().write_all(data).unwrap();
        path
    }

    fn expected_abc() -> Hashes {
        Hashes {
            crc32: "352441c2".into(),
            md5: "900150983cd24fb0d6963f7d28e17f72".into(),
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        }
    }

    #[test]
    fn simple_known_vectors() {
        let path = temp_file("abc", b"abc");
        let mut buf = vec![0u8; SIMPLE_BUFFER_SIZE];
        let h = hash_simple(&path, &mut buf, &|| true, &|_| {}).unwrap();
        assert_eq!(h, expected_abc());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn empty_file() {
        let path = temp_file("empty", b"");
        let h = with_pipeline(|p| p.hash(&path, &|| true, &|_| {})).unwrap();
        assert_eq!(h.crc32, "00000000");
        assert_eq!(h.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(h.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn pipeline_matches_simple_on_multi_block_file() {
        let data: Vec<u8> = (0..(PIPELINE_BLOCK_SIZE * 5 + 12345)).map(|i| (i * 31 % 251) as u8).collect();
        let path = temp_file("big", &data);

        let mut buf = vec![0u8; SIMPLE_BUFFER_SIZE];
        let simple = hash_simple(&path, &mut buf, &|| true, &|_| {}).unwrap();

        let total = std::sync::atomic::AtomicU64::new(0);
        let piped = with_pipeline(|p| {
            // Hash twice to make sure state is reset between files
            p.hash(&path, &|| true, &|_| {}).unwrap();
            p.hash(&path, &|| true, &|n| {
                total.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            })
        })
        .unwrap();

        assert_eq!(simple, piped);
        assert_eq!(total.into_inner(), data.len() as u64);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn pipeline_cancel_then_continue() {
        let data = vec![7u8; PIPELINE_BLOCK_SIZE * 3];
        let path = temp_file("cancel", &data);
        let abc = temp_file("abc2", b"abc");

        with_pipeline(|p| {
            let calls = std::cell::Cell::new(0);
            let r = p.hash(&path, &|| { calls.set(calls.get() + 1); calls.get() < 2 }, &|_| {});
            assert!(matches!(r, Err(HashError::Cancelled)));
            assert_eq!(p.hash(&abc, &|| true, &|_| {}).unwrap(), expected_abc());
        });

        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(abc).unwrap();
    }

    #[test]
    fn missing_file_is_io_error() {
        let path = std::env::temp_dir().join("hashcheck-test-does-not-exist");
        let mut buf = vec![0u8; 16];
        assert!(matches!(hash_simple(&path, &mut buf, &|| true, &|_| {}), Err(HashError::Io(_))));
    }
}
