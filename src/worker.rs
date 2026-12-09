//! Background work: scanning the selection and hashing the files.
//!
//! The worker thread holds its own reference to the DLL and releases it with
//! `FreeLibraryAndExitThread`, so the property page can close immediately
//! without waiting for it.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, FreeLibrary, HANDLE, HMODULE, HWND,
};
use windows_sys::Win32::System::LibraryLoader::{
    FreeLibraryAndExitThread, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, THREAD_TERMINATE,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

use crate::hash::{self, HashError, Hashes};
use crate::module;
use crate::scan::{self, FileItem};

pub const HM_SCANNED: u32 = WM_APP + 1;
pub const HM_DONE: u32 = WM_APP + 2;

/// Ask before hashing more than this many files...
pub const CONFIRM_FILES: u64 = 1000;
/// ...or more than this many bytes.
pub const CONFIRM_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Files smaller than this are hashed in parallel on fast storage.
const SMALL_FILE: u64 = 4 << 20;
const MAX_PARALLEL_FILES: usize = 4;

pub fn needs_confirmation(files: u64, bytes: u64) -> bool {
    files > CONFIRM_FILES || bytes > CONFIRM_BYTES
}

#[derive(Clone, Debug)]
pub enum RowState {
    Pending,
    Hashing,
    Done(Hashes),
    Failed(String),
}

pub struct Shared {
    hwnd: isize,
    /// Set when the page is destroyed; nothing must be posted afterwards
    closed: AtomicBool,
    cancel: AtomicBool,
    confirmed: AtomicBool,
    paused: Mutex<bool>,
    wake: Condvar,

    pub scan_files: AtomicU64,
    pub scan_bytes: AtomicU64,
    pub files: OnceLock<Arc<Vec<FileItem>>>,

    pub bytes_done: AtomicU64,
    results: Mutex<Vec<(usize, RowState)>>,

    io_threads: Mutex<Vec<(u32, isize)>>,
}

impl Shared {
    pub fn new(hwnd: HWND) -> Arc<Shared> {
        Arc::new(Shared {
            hwnd: hwnd as isize,
            closed: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
            paused: Mutex::new(false),
            wake: Condvar::new(),
            scan_files: AtomicU64::new(0),
            scan_bytes: AtomicU64::new(0),
            files: OnceLock::new(),
            bytes_done: AtomicU64::new(0),
            results: Mutex::new(Vec::new()),
            io_threads: Mutex::new(Vec::new()),
        })
    }

    fn post(&self, msg: u32) {
        if !self.closed.load(Ordering::SeqCst) {
            unsafe { PostMessageW(self.hwnd as HWND, msg, 0, 0) };
        }
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn is_confirmed(&self) -> bool {
        self.confirmed.load(Ordering::SeqCst)
    }

    /// Blocks while paused. Returns `false` if the work should stop.
    fn checkpoint(&self) -> bool {
        let mut paused = self.paused.lock().unwrap();
        while *paused && !self.cancelled() {
            paused = self.wake.wait(paused).unwrap();
        }
        !self.cancelled()
    }

    /// Blocks until the user confirms. Returns `false` if cancelled instead.
    fn wait_confirmed(&self) -> bool {
        let mut guard = self.paused.lock().unwrap();
        while !self.is_confirmed() && !self.cancelled() {
            guard = self.wake.wait(guard).unwrap();
        }
        !self.cancelled()
    }

    pub fn set_paused(&self, value: bool) {
        *self.paused.lock().unwrap() = value;
        self.wake.notify_all();
    }

    pub fn confirm(&self) {
        let _guard = self.paused.lock().unwrap();
        self.confirmed.store(true, Ordering::SeqCst);
        self.wake.notify_all();
    }

    pub fn stop(&self) {
        {
            let mut paused = self.paused.lock().unwrap();
            self.cancel.store(true, Ordering::SeqCst);
            *paused = false;
            self.wake.notify_all();
        }
        // Abort reads that are stuck, e.g. on an unresponsive network share
        for &(_, handle) in self.io_threads.lock().unwrap().iter() {
            unsafe { CancelSynchronousIo(handle as HANDLE) };
        }
    }

    /// Called when the page goes away; the worker finishes on its own.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.stop();
    }

    pub fn take_results(&self) -> Vec<(usize, RowState)> {
        std::mem::take(&mut *self.results.lock().unwrap())
    }

    fn push_result(&self, index: usize, state: RowState) {
        self.results.lock().unwrap().push((index, state));
    }
}

/// Registers the current thread so its blocking I/O can be cancelled.
struct IoRegistration<'a> {
    shared: &'a Shared,
    id: u32,
}

impl<'a> IoRegistration<'a> {
    fn new(shared: &'a Shared) -> IoRegistration<'a> {
        unsafe {
            let id = GetCurrentThreadId();
            let mut handle: HANDLE = std::ptr::null_mut();
            let ok = DuplicateHandle(
                GetCurrentProcess(),
                GetCurrentThread(),
                GetCurrentProcess(),
                &mut handle,
                THREAD_TERMINATE,
                0,
                0,
            );
            if ok != 0 {
                shared.io_threads.lock().unwrap().push((id, handle as isize));
            }
            IoRegistration { shared, id }
        }
    }
}

impl Drop for IoRegistration<'_> {
    fn drop(&mut self) {
        let mut threads = self.shared.io_threads.lock().unwrap();
        if let Some(pos) = threads.iter().position(|&(id, _)| id == self.id) {
            let (_, handle) = threads.swap_remove(pos);
            unsafe { CloseHandle(handle as HANDLE) };
        }
    }
}

/*============================================================================*\
    Thread management
\*============================================================================*/

struct Args {
    shared: Arc<Shared>,
    roots: Vec<Vec<u16>>,
}

/// Starts the worker thread. Returns `false` if it could not be created.
pub fn start(shared: Arc<Shared>, roots: Vec<Vec<u16>>) -> bool {
    unsafe {
        // Keep the DLL loaded for as long as the thread runs
        let mut hmod: HMODULE = std::ptr::null_mut();
        if GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            thread_entry as *const () as *const u16,
            &mut hmod,
        ) == 0
        {
            return false;
        }

        let args = Box::into_raw(Box::new(Args { shared, roots }));
        let thread = CreateThread(
            std::ptr::null(),
            0,
            Some(thread_entry),
            args as *const c_void,
            0,
            std::ptr::null_mut(),
        );

        if thread.is_null() {
            drop(Box::from_raw(args));
            FreeLibrary(hmod);
            false
        } else {
            CloseHandle(thread);
            true
        }
    }
}

unsafe extern "system" fn thread_entry(param: *mut c_void) -> u32 {
    let args = Box::from_raw(param as *mut Args);
    run(args.shared, args.roots);
    // Everything owned by this thread has been dropped at this point; this
    // call does not return
    FreeLibraryAndExitThread(module() as HMODULE, 0);
    #[allow(unreachable_code)]
    0
}

fn run(shared: Arc<Shared>, roots: Vec<Vec<u16>>) {
    {
        let _io = IoRegistration::new(&shared);
        let scanned = scan::scan(roots, &|| shared.cancelled(), &|size| {
            shared.scan_files.fetch_add(1, Ordering::Relaxed);
            shared.scan_bytes.fetch_add(size, Ordering::Relaxed);
        });

        if let Some(files) = scanned {
            let files = Arc::new(files);
            let _ = shared.files.set(Arc::clone(&files));
            shared.post(HM_SCANNED);

            let bytes = files.iter().map(|f| f.size).sum();
            let proceed = !needs_confirmation(files.len() as u64, bytes) || shared.wait_confirmed();
            if proceed {
                hash_all(&shared, &files);
            }
        }
    }

    shared.post(HM_DONE);
}

/*============================================================================*\
    Hashing
\*============================================================================*/

fn hash_all(shared: &Shared, files: &[FileItem]) {
    if files.is_empty() {
        return;
    }

    let parallel = files.len() > 1 && scan::allows_parallel_reads(&files[0].path);

    let (small, large): (Vec<usize>, Vec<usize>) = if parallel {
        (0..files.len()).partition(|&i| files[i].size < SMALL_FILE)
    } else {
        (Vec::new(), (0..files.len()).collect())
    };

    let lanes = if small.len() > 1 {
        std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, MAX_PARALLEL_FILES)
    } else {
        0
    };
    // With no parallel lanes, everything goes through the pipeline
    let (small, large) = if lanes == 0 {
        let mut all = large;
        all.extend(small);
        all.sort_unstable();
        (Vec::new(), all)
    } else {
        (small, large)
    };

    let next_small = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..lanes {
            scope.spawn(|| {
                let _io = IoRegistration::new(shared);
                let mut buffer = vec![0u8; hash::SIMPLE_BUFFER_SIZE];
                loop {
                    let k = next_small.fetch_add(1, Ordering::SeqCst);
                    if k >= small.len() || shared.cancelled() {
                        break;
                    }
                    let i = small[k];
                    let path = files[i].path_buf();
                    hash_one(shared, files, i, |check, progress| {
                        hash::hash_simple(&path, &mut buffer, check, progress)
                    });
                }
            });
        }

        hash::with_pipeline(|pipeline| {
            for &i in &large {
                if shared.cancelled() {
                    break;
                }
                let path = files[i].path_buf();
                hash_one(shared, files, i, |check, progress| pipeline.hash(&path, check, progress));
            }
        });
    });
}

fn hash_one(
    shared: &Shared,
    files: &[FileItem],
    index: usize,
    f: impl FnOnce(&dyn Fn() -> bool, &dyn Fn(u64)) -> Result<Hashes, HashError>,
) {
    shared.push_result(index, RowState::Hashing);

    let read = AtomicU64::new(0);
    let result = f(&|| shared.checkpoint(), &|n| {
        read.fetch_add(n, Ordering::Relaxed);
        shared.bytes_done.fetch_add(n, Ordering::Relaxed);
    });

    let state = match result {
        Ok(hashes) => RowState::Done(hashes),
        Err(HashError::Cancelled) => RowState::Pending,
        // A read aborted by Stop is not a real error
        Err(HashError::Io(_)) if shared.cancelled() => RowState::Pending,
        Err(HashError::Io(message)) => {
            // Keep the overall progress consistent with the expected total
            let rest = files[index].size.saturating_sub(read.load(Ordering::Relaxed));
            shared.bytes_done.fetch_add(rest, Ordering::Relaxed);
            RowState::Failed(message)
        }
    };
    shared.push_result(index, state);
}
