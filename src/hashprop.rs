//! The "Checksums" property sheet page.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GlobalFree, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, GetDC, GetDeviceCaps, GetStockObject, GetSysColor,
    GetTextExtentPoint32W, InvalidateRect, MapWindowPoints, ReleaseDC, SelectObject, SetBkMode,
    SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, COLOR_WINDOWTEXT, DEFAULT_CHARSET,
    FF_MODERN, FIXED_PITCH, FW_NORMAL,
    HDC, HFONT, LOGPIXELSY, NULL_BRUSH, OUT_DEFAULT_PRECIS, TRANSPARENT,
};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    ActivateActCtx, CreateActCtxW, DeactivateActCtx, ACTCTXW,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::{
    BCN_DROPDOWN, EM_GETMARGINS, LVCFMT_LEFT, LVCFMT_RIGHT, LVCF_FMT, LVCF_TEXT, LVCF_WIDTH,
    LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED, LVITEMW, LVM_ENSUREVISIBLE,
    LVM_GETCOLUMNWIDTH, LVM_GETNEXTITEM, LVM_GETSELECTEDCOUNT, LVM_INSERTCOLUMNW,
    LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVM_SETITEMSTATE,
    LVNI_SELECTED, LVN_COLUMNCLICK, LVN_GETDISPINFOW, LVN_KEYDOWN, LVSICF_NOSCROLL,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_LABELTIP, NMHDR, NMLISTVIEW,
    NMLVDISPINFOW, NMLVKEYDOWN, NM_RCLICK, PBM_SETMARQUEE, PBM_SETPOS, PBM_SETRANGE32,
    PBM_SETSTATE, PBST_NORMAL, PBST_PAUSED, PBS_MARQUEE, PBS_SMOOTH, PROPSHEETPAGEW,
    PSPCB_CREATE, PSPCB_MESSAGE, PSPCB_RELEASE, PSP_USECALLBACK, PSP_USEFUSIONCONTEXT,
    PSP_USEREFPARENT, PSP_USETITLE, InitCommonControlsEx, ICC_LINK_CLASS, ICC_LISTVIEW_CLASSES,
    ICC_PROGRESS_CLASS, INITCOMMONCONTROLSEX, NMLINK, NM_CLICK, NM_RETURN,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetKeyState, VK_CONTROL, VK_RETURN};
use windows_sys::Win32::UI::Shell::{
    DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, ShellExecuteW, StrFormatByteSizeEx,
    SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetClientRect, GetCursorPos, GetDlgCtrlID,
    GetDlgItem, GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, KillTimer, SendMessageW, SetDlgItemTextW, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW, TrackPopupMenu,
    EN_CHANGE, GWL_STYLE, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    SPI_GETHIGHCONTRAST, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_SHOW, TPM_LEFTALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_GETDLGCODE, WM_INITDIALOG, WM_KEYFIRST, WM_KEYLAST, WM_NOTIFY, WM_SETFONT, WM_SHOWWINDOW,
    WM_TIMER, DLGC_WANTALLKEYS, SW_SHOWNORMAL,
};

use crate::checksum::{self, format_duration, sum_line, text_block, Parsed};
use crate::hash::{Algo, Hashes};
use crate::scan::FileItem;
use crate::util::wide;
use crate::worker::{self, needs_confirmation, RowState, Shared, HM_DONE, HM_SCANNED};
use crate::{module, DLL_REFS};

// Resource IDs (must match res/hashcheck.rc)
const IDC_PROG_TOTAL: i32 = 101;
const IDC_PAUSE: i32 = 103;
const IDC_STOP: i32 = 104;
const IDD_HASHPROP: u16 = 300;
const IDC_LIST: i32 = 301;
const IDC_STATUSBOX: i32 = 302;
const IDC_STATUS_TEXT: i32 = 303;
const IDC_VERIFY_LABEL: i32 = 304;
const IDC_VERIFY_EDIT: i32 = 305;
const IDC_VERIFY_RESULT: i32 = 306;
const IDC_COPY: i32 = 307;
const IDC_FILE_LABEL: i32 = 310;
const IDC_FILE_NAME: i32 = 311;
const IDC_SIZE_LABEL: i32 = 312;
const IDC_FILE_SIZE: i32 = 313;
const IDC_CRC_LABEL: i32 = 320;
const IDC_CRC_EDIT: i32 = 321;
const IDC_CRC_COPY: i32 = 322;
const IDC_MD5_LABEL: i32 = 323;
const IDC_MD5_EDIT: i32 = 324;
const IDC_MD5_COPY: i32 = 325;
const IDC_SHA_LABEL: i32 = 326;
const IDC_SHA_EDIT: i32 = 327;
const IDC_SHA_COPY: i32 = 328;
const IDC_WARN_TEXT: i32 = 330;
const IDC_WARN_START: i32 = 331;
const IDC_VERSION: i32 = 340;
const IDC_LINK: i32 = 341;

const SINGLE_CONTROLS: [i32; 13] = [
    IDC_FILE_LABEL, IDC_FILE_NAME, IDC_SIZE_LABEL, IDC_FILE_SIZE,
    IDC_CRC_LABEL, IDC_CRC_EDIT, IDC_CRC_COPY,
    IDC_MD5_LABEL, IDC_MD5_EDIT, IDC_MD5_COPY,
    IDC_SHA_LABEL, IDC_SHA_EDIT, IDC_SHA_COPY,
];

// Copy menu commands
const CMD_COPY_SHA256: u32 = 1;
const CMD_COPY_MD5: u32 = 2;
const CMD_COPY_CRC32: u32 = 3;
const CMD_COPY_TEXT: u32 = 4;
const CMD_COPY_SHA256SUM: u32 = 5;
const CMD_COPY_MD5SUM: u32 = 6;
const CMD_SELECT_ALL: u32 = 7;

const DWLP_USER: i32 = (std::mem::size_of::<isize>() * 2) as i32;
const WM_DPICHANGED_AFTERPARENT: u32 = 0x02E3;
const TIMER_ID: usize = 1;
const VERIFY_SUBCLASS_ID: usize = 1;
const TIMER_MS: u32 = 250;
const MARQUEE_INTERVAL: usize = 30;
const PROGRESS_RANGE: u64 = 10_000;

const COLOR_GOOD: u32 = 0x0000_8000; // RGB(0, 128, 0)
const COLOR_BAD: u32 = 0x0000_00C0; // RGB(192, 0, 0)

const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x008;
const ACTCTX_FLAG_HMODULE_VALID: u32 = 0x080;
const MANIFEST_RESOURCE_ID: usize = 2;

/// List columns: title, width at 96 DPI, right-aligned
const COLUMNS: [(&str, i32, bool); 6] = [
    ("File", 160, false),
    ("Size", 70, true),
    ("CRC-32", 70, false),
    ("MD5", 230, false),
    ("SHA-256", 440, false),
    ("Status", 120, false),
];

const fn ascii_w<const N: usize>(s: &str) -> [u16; N] {
    let b = s.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < b.len() {
        out[i] = b[i] as u16;
        i += 1;
    }
    out
}

static TITLE: [u16; 10] = ascii_w("Checksums");

/*============================================================================*\
    Page creation
\*============================================================================*/

type FileList = Vec<Vec<u16>>;

/// Activation context for Common Controls v6, created once per process.
fn activation_context() -> HANDLE {
    static CTX: AtomicIsize = AtomicIsize::new(0);

    let cached = CTX.load(Ordering::Acquire);
    if cached != 0 {
        return cached as HANDLE;
    }

    let mut path = vec![0u16; 32768];
    let len = unsafe { GetModuleFileNameW(module(), path.as_mut_ptr(), path.len() as u32) };
    let handle = if len == 0 {
        INVALID_HANDLE_VALUE
    } else {
        let mut ctx: ACTCTXW = unsafe { std::mem::zeroed() };
        ctx.cbSize = std::mem::size_of::<ACTCTXW>() as u32;
        ctx.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_HMODULE_VALID;
        ctx.lpSource = path.as_ptr();
        ctx.lpResourceName = MANIFEST_RESOURCE_ID as *const u16;
        ctx.hModule = module();
        unsafe { CreateActCtxW(&ctx) }
    };

    match CTX.compare_exchange(0, handle as isize, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => handle,
        Err(existing) => existing as HANDLE,
    }
}

/// Builds the PROPSHEETPAGE for the given selection. Ownership of `files` is
/// transferred to the page and released in `PSPCB_RELEASE`.
pub fn make_page(files: FileList) -> PROPSHEETPAGEW {
    let mut psp: PROPSHEETPAGEW = unsafe { std::mem::zeroed() };
    psp.dwSize = std::mem::size_of::<PROPSHEETPAGEW>() as u32;
    psp.dwFlags = PSP_USECALLBACK | PSP_USEREFPARENT | PSP_USETITLE;
    psp.hInstance = module();
    psp.Anonymous1.pszTemplate = IDD_HASHPROP as usize as *const u16;
    psp.pszTitle = TITLE.as_ptr();
    psp.pfnDlgProc = Some(dlg_proc);
    psp.lParam = Box::into_raw(Box::new(files)) as LPARAM;
    psp.pfnCallback = Some(page_callback);
    psp.pcRefParent = DLL_REFS.as_ptr();

    let ctx = activation_context();
    if ctx != INVALID_HANDLE_VALUE && !ctx.is_null() {
        psp.dwFlags |= PSP_USEFUSIONCONTEXT;
        psp.hActCtx = ctx;
    }
    psp
}

unsafe extern "system" fn page_callback(
    _hwnd: HWND,
    msg: PSPCB_MESSAGE,
    ppsp: *mut PROPSHEETPAGEW,
) -> u32 {
    match msg {
        PSPCB_CREATE => {
            // Explorer doesn't necessarily register the SysLink class
            let ctx = activation_context();
            let mut cookie = 0usize;
            let activated = ctx != INVALID_HANDLE_VALUE && !ctx.is_null() && ActivateActCtx(ctx, &mut cookie) != 0;
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LINK_CLASS | ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS,
            };
            InitCommonControlsEx(&icc);
            if activated {
                DeactivateActCtx(0, cookie);
            }
            1
        }
        PSPCB_RELEASE => {
            if !ppsp.is_null() && (*ppsp).lParam != 0 {
                drop(Box::from_raw((*ppsp).lParam as *mut FileList));
                (*ppsp).lParam = 0;
            }
            0
        }
        _ => 0,
    }
}

/*============================================================================*\
    Page state
\*============================================================================*/

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Scanning,
    Confirm,
    Hashing,
    Finished,
    Stopped,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Normal,
    Good,
    Bad,
}

struct Page {
    hwnd: HWND,
    shared: Arc<Shared>,
    single: bool,
    phase: Phase,
    paused: bool,
    resized: bool,
    warning_visible: bool,
    marquee: bool,

    hash_font: HFONT,
    dpi: u32,

    files: Arc<Vec<FileItem>>,
    rows: Vec<RowState>,
    /// Display order of rows in the list (indices into `rows`)
    order: Vec<usize>,
    sort: Option<(usize, bool)>,
    ok: usize,
    failed: usize,
    total_bytes: u64,

    // Speed / time measurement
    sample: (Instant, u64),
    speed: f64,
    active: Duration,
    active_since: Option<Instant>,

    status_tone: Tone,
    verify_tone: Tone,
    last_matches: Vec<usize>,
    disp_buf: Vec<u16>,
}

unsafe fn page_from(hwnd: HWND) -> Option<&'static mut Page> {
    (GetWindowLongPtrW(hwnd, DWLP_USER) as *mut Page).as_mut()
}

/*============================================================================*\
    Small helpers
\*============================================================================*/

fn item(hwnd: HWND, id: i32) -> HWND {
    unsafe { GetDlgItem(hwnd, id) }
}

fn set_item_text(hwnd: HWND, id: i32, text: &str) {
    let text = wide(text);
    unsafe { SetDlgItemTextW(hwnd, id, text.as_ptr()) };
}

fn show(hwnd: HWND, id: i32, visible: bool) {
    unsafe { ShowWindow(item(hwnd, id), if visible { SW_SHOW } else { SW_HIDE }) };
}

fn enable(hwnd: HWND, id: i32, enabled: bool) {
    unsafe { EnableWindow(item(hwnd, id), enabled as i32) };
}

fn window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..copied.max(0) as usize])
    }
}

pub fn format_bytes(bytes: u64) -> String {
    let mut buf = [0u16; 64];
    let hr = unsafe {
        StrFormatByteSizeEx(
            bytes,
            SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if hr < 0 {
        return format!("{bytes} bytes");
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn high_contrast() -> bool {
    unsafe {
        let mut hc: HIGHCONTRASTW = std::mem::zeroed();
        hc.cbSize = std::mem::size_of::<HIGHCONTRASTW>() as u32;
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, hc.cbSize, &mut hc as *mut _ as *mut _, 0) != 0
            && hc.dwFlags & HCF_HIGHCONTRASTON != 0
    }
}

/// DPI of the window (per monitor) or of the system on very old builds.
fn window_dpi(hwnd: HWND) -> u32 {
    type GetDpiForWindowFn = unsafe extern "system" fn(HWND) -> u32;
    static FUNC: OnceLock<Option<GetDpiForWindowFn>> = OnceLock::new();

    let func = FUNC.get_or_init(|| unsafe {
        let user32 = GetModuleHandleW(wide("user32.dll").as_ptr());
        if user32.is_null() {
            return None;
        }
        GetProcAddress(user32, c"GetDpiForWindow".as_ptr() as *const u8)
            .map(|f| std::mem::transmute::<_, GetDpiForWindowFn>(f))
    });

    let dpi = match func {
        Some(f) => unsafe { f(hwnd) },
        None => 0,
    };
    if dpi != 0 {
        return dpi;
    }

    unsafe {
        let hdc = GetDC(hwnd);
        let dpi = if hdc.is_null() { 96 } else { GetDeviceCaps(hdc, LOGPIXELSY as _) };
        if !hdc.is_null() {
            ReleaseDC(hwnd, hdc);
        }
        dpi.max(96) as u32
    }
}

fn scale(value: i32, dpi: u32) -> i32 {
    (value as i64 * dpi as i64 / 96) as i32
}

unsafe fn create_fixed_font(height: i32) -> HFONT {
    let face = wide("Consolas");
    CreateFontW(
        -height,
        0,
        0,
        0,
        FW_NORMAL as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (FIXED_PITCH | FF_MODERN) as u32,
        face.as_ptr(),
    )
}

/// Sets the text of a static control that is drawn transparently, making
/// sure the old text is erased.
unsafe fn set_static_text(hwnd: HWND, id: i32, text: &str) {
    let ctrl = item(hwnd, id);
    if window_text(ctrl) == text {
        return;
    }
    let text = wide(text);
    SetWindowTextW(ctrl, text.as_ptr());
    let mut rc: RECT = std::mem::zeroed();
    GetWindowRect(ctrl, &mut rc);
    MapWindowPoints(std::ptr::null_mut(), hwnd, &mut rc as *mut RECT as *mut POINT, 2);
    InvalidateRect(hwnd, &rc, 1);
    InvalidateRect(ctrl, std::ptr::null(), 1);
}

fn set_clipboard_text(hwnd: HWND, text: &str) {
    if text.is_empty() {
        return;
    }
    let data: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2);
        if !hmem.is_null() {
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                GlobalFree(hmem);
            } else {
                std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
                GlobalUnlock(hmem);
                if SetClipboardData(CF_UNICODETEXT as u32, hmem as HANDLE).is_null() {
                    GlobalFree(hmem);
                }
            }
        }
        CloseClipboard();
    }
}

/*============================================================================*\
    Dialog procedure
\*============================================================================*/

unsafe extern "system" fn dlg_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            let psp = lparam as *const PROPSHEETPAGEW;
            let roots = ((*psp).lParam as *const FileList).as_ref().cloned().unwrap_or_default();
            init_dialog(hwnd, roots);
            1
        }

        WM_SHOWWINDOW => {
            if let Some(page) = page_from(hwnd) {
                // Wait for WM_SHOWWINDOW, since the reported size may not be
                // accurate during WM_INITDIALOG
                if wparam != 0 && !page.resized {
                    fit_dialog(page);
                    page.resized = true;
                    fit_hash_font(page);
                }
            }
            0
        }

        WM_DPICHANGED_AFTERPARENT => {
            if let Some(page) = page_from(hwnd) {
                dpi_changed(page);
            }
            0
        }

        WM_DESTROY => {
            destroy(hwnd);
            0
        }

        WM_TIMER if wparam == TIMER_ID => {
            if let Some(page) = page_from(hwnd) {
                tick(page);
            }
            1
        }

        HM_SCANNED => {
            if let Some(page) = page_from(hwnd) {
                scanned(page);
            }
            1
        }

        HM_DONE => {
            if let Some(page) = page_from(hwnd) {
                done(page);
            }
            1
        }

        WM_CTLCOLORSTATIC => {
            let Some(page) = page_from(hwnd) else { return 0 };
            let tone = match GetDlgCtrlID(lparam as HWND) {
                IDC_VERIFY_RESULT => page.verify_tone,
                IDC_STATUS_TEXT => page.status_tone,
                _ => return 0,
            };
            if high_contrast() {
                return 0;
            }
            let hdc = wparam as HDC;
            SetTextColor(
                hdc,
                match tone {
                    Tone::Normal => GetSysColor(COLOR_WINDOWTEXT),
                    Tone::Good => COLOR_GOOD,
                    Tone::Bad => COLOR_BAD,
                },
            );
            SetBkMode(hdc, TRANSPARENT as i32);
            GetStockObject(NULL_BRUSH) as isize
        }

        WM_COMMAND => {
            let Some(page) = page_from(hwnd) else { return 0 };
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as u32;

            match id {
                IDC_VERIFY_EDIT if code == EN_CHANGE => update_verify(page),
                IDC_PAUSE => toggle_pause(page),
                IDC_STOP => stop(page),
                IDC_WARN_START => start_confirmed(page),
                IDC_COPY => copy_command(page, CMD_COPY_TEXT),
                IDC_CRC_COPY => copy_command(page, CMD_COPY_CRC32),
                IDC_MD5_COPY => copy_command(page, CMD_COPY_MD5),
                IDC_SHA_COPY => copy_command(page, CMD_COPY_SHA256),
                _ => return 0,
            }
            1
        }

        WM_NOTIFY => {
            let Some(page) = page_from(hwnd) else { return 0 };
            let hdr = &*(lparam as *const NMHDR);
            match (hdr.idFrom as i32, hdr.code) {
                (IDC_LIST, LVN_GETDISPINFOW) => {
                    list_dispinfo(page, &mut *(lparam as *mut NMLVDISPINFOW));
                    1
                }
                (IDC_LIST, LVN_COLUMNCLICK) => {
                    let nm = &*(lparam as *const NMLISTVIEW);
                    sort_by_column(page, nm.iSubItem as usize);
                    1
                }
                (IDC_LIST, LVN_KEYDOWN) => {
                    let nm = &*(lparam as *const NMLVKEYDOWN);
                    let ctrl = GetKeyState(VK_CONTROL as i32) < 0;
                    if ctrl && nm.wVKey == b'A' as u16 {
                        copy_command(page, CMD_SELECT_ALL);
                    } else if ctrl && nm.wVKey == b'C' as u16 {
                        copy_command(page, CMD_COPY_TEXT);
                    }
                    1
                }
                (IDC_LIST, NM_RCLICK) => {
                    let mut pt: POINT = std::mem::zeroed();
                    GetCursorPos(&mut pt);
                    show_copy_menu(page, pt);
                    1
                }
                (IDC_LINK, NM_CLICK | NM_RETURN) => {
                    let link = &*(lparam as *const NMLINK);
                    ShellExecuteW(
                        hwnd,
                        wide("open").as_ptr(),
                        link.item.szUrl.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        SW_SHOWNORMAL,
                    );
                    1
                }
                (IDC_COPY, BCN_DROPDOWN) => {
                    let mut rc: RECT = std::mem::zeroed();
                    GetWindowRect(item(hwnd, IDC_COPY), &mut rc);
                    show_copy_menu(page, POINT { x: rc.left, y: rc.bottom });
                    1
                }
                _ => 0,
            }
        }

        _ => 0,
    }
}

/*============================================================================*\
    Setup and teardown
\*============================================================================*/

unsafe fn init_dialog(hwnd: HWND, roots: FileList) {
    let single = roots.len() == 1 && {
        use std::os::windows::ffi::OsStringExt;
        !std::path::PathBuf::from(std::ffi::OsString::from_wide(&roots[0])).is_dir()
    };

    for id in SINGLE_CONTROLS {
        show(hwnd, id, single);
    }
    show(hwnd, IDC_LIST, !single);

    let shared = Shared::new(hwnd);
    let page = Box::into_raw(Box::new(Page {
        hwnd,
        shared: Arc::clone(&shared),
        single,
        phase: Phase::Scanning,
        paused: false,
        resized: false,
        warning_visible: false,
        marquee: false,
        hash_font: std::ptr::null_mut(),
        dpi: window_dpi(hwnd),
        files: Arc::new(Vec::new()),
        rows: Vec::new(),
        order: Vec::new(),
        sort: None,
        ok: 0,
        failed: 0,
        total_bytes: 0,
        sample: (Instant::now(), 0),
        speed: 0.0,
        active: Duration::ZERO,
        active_since: None,
        status_tone: Tone::Normal,
        verify_tone: Tone::Normal,
        last_matches: Vec::new(),
        disp_buf: Vec::new(),
    }));
    SetWindowLongPtrW(hwnd, DWLP_USER, page as isize);
    let page = &mut *page;

    if single {
        let name = roots[0].rsplit(|&c| c == b'\\' as u16).next().unwrap_or(&roots[0]);
        set_item_text(hwnd, IDC_FILE_NAME, &String::from_utf16_lossy(name));
    } else {
        init_list(page);
    }

    set_marquee(page, true);
    set_static_text(hwnd, IDC_STATUS_TEXT, "Scanning…");

    SetTimer(hwnd, TIMER_ID, TIMER_MS, None);

    // Enter in the Verify box must not trigger the sheet's OK button
    SetWindowSubclass(item(hwnd, IDC_VERIFY_EDIT), Some(verify_edit_proc), VERIFY_SUBCLASS_ID, 0);

    if !worker::start(shared, roots) {
        page.phase = Phase::Stopped;
        set_marquee(page, false);
        page.status_tone = Tone::Bad;
        set_static_text(hwnd, IDC_STATUS_TEXT, "Could not start hashing.");
        enable(hwnd, IDC_PAUSE, false);
        enable(hwnd, IDC_STOP, false);
    }
}

unsafe fn init_list(page: &mut Page) {
    let list = item(page.hwnd, IDC_LIST);
    let ex = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
    SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);

    for (i, (title, width, right)) in COLUMNS.iter().enumerate() {
        let text = wide(title);
        let mut col: LVCOLUMNW = std::mem::zeroed();
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
        col.fmt = if *right { LVCFMT_RIGHT } else { LVCFMT_LEFT };
        col.cx = scale(*width, page.dpi);
        col.pszText = text.as_ptr() as *mut u16;
        SendMessageW(list, LVM_INSERTCOLUMNW, i, &col as *const _ as LPARAM);
    }
}

unsafe fn destroy(hwnd: HWND) {
    let page = GetWindowLongPtrW(hwnd, DWLP_USER) as *mut Page;
    if page.is_null() {
        return;
    }
    SetWindowLongPtrW(hwnd, DWLP_USER, 0);
    let page = Box::from_raw(page);

    KillTimer(hwnd, TIMER_ID);
    RemoveWindowSubclass(item(hwnd, IDC_VERIFY_EDIT), Some(verify_edit_proc), VERIFY_SUBCLASS_ID);
    // The worker notices this and exits on its own; no need to wait for it
    page.shared.close();

    if !page.hash_font.is_null() {
        DeleteObject(page.hash_font);
    }
}

unsafe extern "system" fn verify_edit_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _ref: usize,
) -> LRESULT {
    if wparam == VK_RETURN as WPARAM {
        if msg == WM_GETDLGCODE {
            return DLGC_WANTALLKEYS as LRESULT;
        }
        if (WM_KEYFIRST..=WM_KEYLAST).contains(&msg) {
            return 0;
        }
    }
    DefSubclassProc(hwnd, msg, wparam, lparam)
}

/*============================================================================*\
    Layout
\*============================================================================*/

unsafe fn rect_in_dialog(hwnd: HWND, ctrl: HWND) -> RECT {
    let mut rc: RECT = std::mem::zeroed();
    GetWindowRect(ctrl, &mut rc);
    MapWindowPoints(std::ptr::null_mut(), hwnd, &mut rc as *mut RECT as *mut POINT, 2);
    rc
}

/// Grows the controls to fill the property page.
unsafe fn fit_dialog(page: &Page) {
    let hwnd = page.hwnd;
    let mut rc_dlg: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut rc_dlg);
    let rc_top = rect_in_dialog(hwnd, item(hwnd, IDC_LIST));
    let rc_bottom = rect_in_dialog(hwnd, item(hwnd, IDC_LINK));

    let dy = (rc_dlg.bottom - rc_bottom.bottom) - (rc_top.top - rc_dlg.top);
    let dx = (rc_dlg.right - rc_top.right) - (rc_top.left - rc_dlg.left);

    let move_by = |id: i32, dx: i32, dy: i32| {
        let ctrl = item(hwnd, id);
        let rc = rect_in_dialog(hwnd, ctrl);
        SetWindowPos(ctrl, std::ptr::null_mut(), rc.left + dx, rc.top + dy, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    };
    let grow_by = |id: i32, dx: i32, dy: i32| {
        let ctrl = item(hwnd, id);
        let rc = rect_in_dialog(hwnd, ctrl);
        SetWindowPos(
            ctrl,
            std::ptr::null_mut(),
            0,
            0,
            rc.right - rc.left + dx,
            rc.bottom - rc.top + dy,
            SWP_NOMOVE | SWP_NOZORDER,
        );
    };

    if dy > 0 {
        // In single-file mode the Verify box stays right below the checksums
        if !page.single {
            for id in [IDC_VERIFY_LABEL, IDC_VERIFY_EDIT, IDC_VERIFY_RESULT] {
                move_by(id, 0, dy);
            }
            grow_by(IDC_LIST, 0, dy);
        }
        for id in [
            IDC_STATUSBOX, IDC_PROG_TOTAL, IDC_STATUS_TEXT, IDC_COPY, IDC_PAUSE, IDC_STOP, IDC_VERSION,
            IDC_LINK,
        ] {
            move_by(id, 0, dy);
        }
    }

    if dx > 0 {
        for id in [
            IDC_LIST, IDC_WARN_TEXT, IDC_FILE_NAME, IDC_FILE_SIZE, IDC_CRC_EDIT, IDC_MD5_EDIT,
            IDC_SHA_EDIT, IDC_VERIFY_EDIT, IDC_VERIFY_RESULT, IDC_STATUSBOX, IDC_PROG_TOTAL,
            IDC_STATUS_TEXT,
        ] {
            grow_by(id, dx, 0);
        }
        for id in [IDC_CRC_COPY, IDC_MD5_COPY, IDC_SHA_COPY, IDC_PAUSE, IDC_STOP, IDC_LINK] {
            move_by(id, dx, 0);
        }
    }
}

/// Picks the largest fixed-width font (up to ~10pt) that shows an MD5 value,
/// or half a SHA-256 value, without scrolling.
unsafe fn fit_hash_font(page: &mut Page) {
    if !page.single {
        return;
    }
    let edit = item(page.hwnd, IDC_MD5_EDIT);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(edit, &mut rc);
    let margins = SendMessageW(edit, EM_GETMARGINS, 0, 0) as u32;
    let available = rc.right - rc.left - (margins & 0xFFFF) as i32 - (margins >> 16) as i32 - 4;

    let sample: Vec<u16> = "0".repeat(32).encode_utf16().collect();
    let hdc = GetDC(edit);
    let min = scale(8, page.dpi);
    let mut height = scale(13, page.dpi);
    let font = loop {
        let font = create_fixed_font(height);
        if font.is_null() || hdc.is_null() || height <= min {
            break font;
        }
        let old = SelectObject(hdc, font);
        let mut size: SIZE = std::mem::zeroed();
        GetTextExtentPoint32W(hdc, sample.as_ptr(), sample.len() as i32, &mut size);
        SelectObject(hdc, old);
        if size.cx <= available {
            break font;
        }
        DeleteObject(font);
        height -= 1;
    };
    if !hdc.is_null() {
        ReleaseDC(edit, hdc);
    }

    if !font.is_null() {
        for id in [IDC_CRC_EDIT, IDC_MD5_EDIT, IDC_SHA_EDIT] {
            SendMessageW(item(page.hwnd, id), WM_SETFONT, font as WPARAM, 1);
        }
        if !page.hash_font.is_null() {
            DeleteObject(page.hash_font);
        }
        page.hash_font = font;
    }
}

unsafe fn dpi_changed(page: &mut Page) {
    let old = page.dpi;
    page.dpi = window_dpi(page.hwnd);
    if old == page.dpi {
        return;
    }
    if page.single {
        fit_hash_font(page);
    } else {
        let list = item(page.hwnd, IDC_LIST);
        for i in 0..COLUMNS.len() {
            let width = SendMessageW(list, LVM_GETCOLUMNWIDTH, i, 0) as i32;
            let width = (width as i64 * page.dpi as i64 / old as i64) as isize;
            SendMessageW(list, LVM_SETCOLUMNWIDTH, i, width);
        }
    }
}

/*============================================================================*\
    Progress and status
\*============================================================================*/

unsafe fn set_marquee(page: &mut Page, on: bool) {
    let pb = item(page.hwnd, IDC_PROG_TOTAL);
    let mut style = GetWindowLongPtrW(pb, GWL_STYLE) as u32;
    style = if on { (style & !PBS_SMOOTH) | PBS_MARQUEE } else { (style | PBS_SMOOTH) & !PBS_MARQUEE };
    SetWindowLongPtrW(pb, GWL_STYLE, style as isize);
    SendMessageW(pb, PBM_SETMARQUEE, (on && !page.paused) as WPARAM, MARQUEE_INTERVAL as LPARAM);
    if !on {
        SendMessageW(pb, PBM_SETRANGE32, 0, PROGRESS_RANGE as LPARAM);
    }
    page.marquee = on;
}

unsafe fn set_status(page: &mut Page, text: &str, tone: Tone) {
    if page.status_tone != tone {
        page.status_tone = tone;
        set_static_text(page.hwnd, IDC_STATUS_TEXT, "");
    }
    set_static_text(page.hwnd, IDC_STATUS_TEXT, text);
}

fn elapsed_active(page: &Page) -> Duration {
    page.active + page.active_since.map_or(Duration::ZERO, |t| t.elapsed())
}

/// Periodic update: drain results, update progress, speed and status text.
unsafe fn tick(page: &mut Page) {
    apply_results(page);

    match page.phase {
        Phase::Scanning | Phase::Confirm => {
            let files = page.shared.scan_files.load(Ordering::Relaxed);
            let bytes = page.shared.scan_bytes.load(Ordering::Relaxed);
            let counting = page.shared.files.get().is_none();

            if page.phase == Phase::Scanning && !page.shared.is_confirmed() && needs_confirmation(files, bytes) {
                page.phase = Phase::Confirm;
                show_warning(page, true);
            }

            let found = format!("{}, {}", plural(files as usize, "file"), format_bytes(bytes));
            if page.warning_visible {
                let more = if counting { " so far (still counting)" } else { "" };
                set_static_text(
                    page.hwnd,
                    IDC_WARN_TEXT,
                    &format!(
                        "This selection is large: {found}{more}.\r\n\r\n\
                         Hashing it may take a long time. Click Start hashing to \
                         continue, or Stop to cancel."
                    ),
                );
                set_status(page, "Waiting for confirmation…", Tone::Normal);
            } else if counting {
                set_status(page, &format!("Scanning… {found} found"), Tone::Normal);
            }
        }

        Phase::Hashing => {
            let done = page.shared.bytes_done.load(Ordering::Relaxed).min(page.total_bytes);
            let pos = if page.total_bytes == 0 { 0 } else { done * PROGRESS_RANGE / page.total_bytes };
            SendMessageW(item(page.hwnd, IDC_PROG_TOTAL), PBM_SETPOS, pos as WPARAM, 0);

            let now = Instant::now();
            let (then, before) = page.sample;
            let secs = now.duration_since(then).as_secs_f64();
            if !page.paused && secs > 0.0 {
                let current = done.saturating_sub(before) as f64 / secs;
                page.speed = if page.speed == 0.0 { current } else { page.speed * 0.7 + current * 0.3 };
            }
            page.sample = (now, done);

            let percent = if page.total_bytes == 0 { 0 } else { done * 100 / page.total_bytes };
            let mut parts = Vec::new();
            if page.paused {
                parts.push("Paused".to_string());
            }
            if !page.single {
                let handled = page.ok + page.failed;
                parts.push(format!("{handled} of {}", plural(page.rows.len(), "file")));
            }
            parts.push(format!("{percent}%"));
            if !page.paused && page.speed >= 1.0 {
                parts.push(format!("{}/s", format_bytes(page.speed as u64)));
                let remaining = page.total_bytes.saturating_sub(done) as f64 / page.speed;
                // Avoid a jumpy estimate right at the start
                if elapsed_active(page) > Duration::from_secs(2) {
                    parts.push(format!("{} left", format_duration(remaining.ceil() as u64)));
                }
            }
            set_status(page, &parts.join(" · "), Tone::Normal);
        }

        Phase::Finished | Phase::Stopped => {}
    }
}

unsafe fn show_warning(page: &mut Page, visible: bool) {
    let hwnd = page.hwnd;
    page.warning_visible = visible;
    show(hwnd, IDC_WARN_TEXT, visible);
    show(hwnd, IDC_WARN_START, visible);
    if page.single {
        for id in SINGLE_CONTROLS {
            show(hwnd, id, !visible);
        }
    } else {
        show(hwnd, IDC_LIST, !visible);
    }
    enable(hwnd, IDC_PAUSE, !visible);
}

unsafe fn start_confirmed(page: &mut Page) {
    page.shared.confirm();
    show_warning(page, false);
    if page.shared.files.get().is_some() {
        begin_hashing(page);
    } else {
        page.phase = Phase::Scanning;
    }
}

/// The worker has finished scanning.
unsafe fn scanned(page: &mut Page) {
    let Some(files) = page.shared.files.get() else { return };
    page.files = Arc::clone(files);
    page.rows = vec![RowState::Pending; files.len()];
    page.order = (0..files.len()).collect();
    page.total_bytes = files.iter().map(|f| f.size).sum();

    if page.single {
        if let Some(file) = files.first() {
            set_item_text(page.hwnd, IDC_FILE_SIZE, &format_bytes(file.size));
        }
    } else {
        SendMessageW(item(page.hwnd, IDC_LIST), LVM_SETITEMCOUNT, files.len(), LVSICF_NOSCROLL as LPARAM);
    }

    if needs_confirmation(files.len() as u64, page.total_bytes) && !page.shared.is_confirmed() {
        if !page.warning_visible {
            page.phase = Phase::Confirm;
            show_warning(page, true);
        }
        tick(page);
    } else if page.phase != Phase::Stopped {
        begin_hashing(page);
    }
}

unsafe fn begin_hashing(page: &mut Page) {
    if page.phase == Phase::Hashing {
        return;
    }
    page.phase = Phase::Hashing;
    set_marquee(page, false);
    page.sample = (Instant::now(), page.shared.bytes_done.load(Ordering::Relaxed));
    page.speed = 0.0;
    if !page.paused {
        page.active_since = Some(Instant::now());
    }
    tick(page);
}

/// The worker has finished (or was stopped).
unsafe fn done(page: &mut Page) {
    let hwnd = page.hwnd;
    apply_results(page);

    if let Some(since) = page.active_since.take() {
        page.active += since.elapsed();
    }
    if page.paused {
        page.paused = false;
        set_item_text(hwnd, IDC_PAUSE, "&Pause");
        set_progress_state(page);
    }
    if page.warning_visible {
        show_warning(page, false);
    }

    let stopped = page.shared.cancelled();
    page.phase = if stopped { Phase::Stopped } else { Phase::Finished };
    // Resetting the range would restart the bar's fill animation from zero
    if page.marquee {
        set_marquee(page, false);
    }
    if !stopped {
        SendMessageW(item(hwnd, IDC_PROG_TOTAL), PBM_SETPOS, PROGRESS_RANGE as WPARAM, 0);
    }

    enable(hwnd, IDC_PAUSE, false);
    enable(hwnd, IDC_STOP, false);
    enable(hwnd, IDC_COPY, page.ok > 0);

    let total = page.rows.len();
    let time = format_duration(page.active.as_secs_f64().round() as u64);
    let (text, tone) = if stopped && total == 0 {
        ("Stopped.".to_string(), Tone::Normal)
    } else if stopped {
        (format!("Stopped · {} of {} hashed", page.ok, plural(total, "file")), Tone::Normal)
    } else if total == 0 {
        ("No files found.".to_string(), Tone::Normal)
    } else if page.single {
        match &page.rows[0] {
            RowState::Failed(error) => (format!("Could not read the file: {error}"), Tone::Bad),
            _ => (format!("Done · {} in {time}", format_bytes(page.total_bytes)), Tone::Normal),
        }
    } else if page.failed > 0 {
        (
            format!(
                "{} of {} hashed · {} could not be read",
                page.ok,
                plural(total, "file"),
                page.failed
            ),
            Tone::Bad,
        )
    } else {
        (
            format!("{} hashed · {} in {time}", plural(total, "file"), format_bytes(page.total_bytes)),
            Tone::Normal,
        )
    };
    set_status(page, &text, tone);
    update_verify(page);
}

unsafe fn apply_results(page: &mut Page) {
    let results = page.shared.take_results();
    if results.is_empty() {
        return;
    }

    let mut new_hashes = false;
    for (index, state) in results {
        let Some(row) = page.rows.get_mut(index) else { continue };
        match &state {
            RowState::Done(_) => {
                page.ok += 1;
                new_hashes = true;
            }
            RowState::Failed(_) => page.failed += 1,
            _ => {}
        }
        *row = state;
    }

    if page.single {
        if let Some(RowState::Done(h)) = page.rows.first() {
            let sha = format!("{}\r\n{}", &h.sha256[..32], &h.sha256[32..]);
            set_item_text(page.hwnd, IDC_CRC_EDIT, &h.crc32);
            set_item_text(page.hwnd, IDC_MD5_EDIT, &h.md5);
            set_item_text(page.hwnd, IDC_SHA_EDIT, &sha);
            for id in [IDC_CRC_COPY, IDC_MD5_COPY, IDC_SHA_COPY] {
                enable(page.hwnd, id, true);
            }
        }
    } else {
        InvalidateRect(item(page.hwnd, IDC_LIST), std::ptr::null(), 0);
    }

    if page.ok > 0 {
        enable(page.hwnd, IDC_COPY, true);
    }
    if new_hashes {
        update_verify(page);
    }
}

unsafe fn set_progress_state(page: &Page) {
    let pb = item(page.hwnd, IDC_PROG_TOTAL);
    let state = if page.paused { PBST_PAUSED } else { PBST_NORMAL };
    SendMessageW(pb, PBM_SETSTATE, state as WPARAM, 0);
    if page.marquee {
        SendMessageW(pb, PBM_SETMARQUEE, (!page.paused) as WPARAM, MARQUEE_INTERVAL as LPARAM);
    }
}

unsafe fn toggle_pause(page: &mut Page) {
    if matches!(page.phase, Phase::Finished | Phase::Stopped) {
        return;
    }
    page.paused = !page.paused;
    page.shared.set_paused(page.paused);
    set_item_text(page.hwnd, IDC_PAUSE, if page.paused { "&Resume" } else { "&Pause" });
    set_progress_state(page);

    if page.paused {
        if let Some(since) = page.active_since.take() {
            page.active += since.elapsed();
        }
    } else if page.phase == Phase::Hashing {
        page.active_since = Some(Instant::now());
        page.sample = (Instant::now(), page.shared.bytes_done.load(Ordering::Relaxed));
    }
    tick(page);
}

unsafe fn stop(page: &mut Page) {
    page.shared.stop();
    enable(page.hwnd, IDC_PAUSE, false);
    enable(page.hwnd, IDC_STOP, false);
    set_status(page, "Stopping…", Tone::Normal);
}

/*============================================================================*\
    Verify
\*============================================================================*/

unsafe fn set_verify(page: &mut Page, text: &str, tone: Tone) {
    if page.verify_tone != tone {
        page.verify_tone = tone;
        // Force a repaint even if only the color changes
        set_static_text(page.hwnd, IDC_VERIFY_RESULT, "");
    }
    set_static_text(page.hwnd, IDC_VERIFY_RESULT, text);
}

unsafe fn update_verify(page: &mut Page) {
    let input = window_text(item(page.hwnd, IDC_VERIFY_EDIT));
    let (algo, hex) = match checksum::parse(&input) {
        Parsed::Empty => {
            page.last_matches.clear();
            return set_verify(page, "", Tone::Normal);
        }
        Parsed::Invalid => {
            page.last_matches.clear();
            return set_verify(page, "Not a valid CRC-32, MD5 or SHA-256 checksum.", Tone::Bad);
        }
        Parsed::Valid(algo, hex) => (algo, hex),
    };

    let matches: Vec<usize> = page
        .rows
        .iter()
        .enumerate()
        .filter_map(|(i, row)| match row {
            RowState::Done(h) if h.get(algo) == hex => Some(i),
            _ => None,
        })
        .collect();

    let finished = matches!(page.phase, Phase::Finished | Phase::Stopped);
    let name = algo.name();

    let (text, tone) = if !matches.is_empty() {
        let text = if page.single {
            format!("Match: the file's {name} checksum is identical.")
        } else if matches.len() == 1 {
            format!("Match: {name} of {}", page.files[matches[0]].display)
        } else {
            format!("Match: {name} of {}", plural(matches.len(), "file"))
        };
        (text, Tone::Good)
    } else if !finished {
        ("Waiting for hashing to finish…".to_string(), Tone::Normal)
    } else if page.single {
        (format!("No match: the file's {name} checksum is different."), Tone::Bad)
    } else {
        (format!("No match: no file has this {name} checksum."), Tone::Bad)
    };
    set_verify(page, &text, tone);

    if !page.single && matches != page.last_matches && !matches.is_empty() {
        select_rows(page, &matches);
    }
    page.last_matches = matches;
}

/*============================================================================*\
    List view
\*============================================================================*/

unsafe fn set_item_state(list: HWND, index: isize, state: u32, mask: u32) {
    let mut lvi: LVITEMW = std::mem::zeroed();
    lvi.mask = LVIF_STATE;
    lvi.state = state;
    lvi.stateMask = mask;
    SendMessageW(list, LVM_SETITEMSTATE, index as WPARAM, &lvi as *const _ as LPARAM);
}

unsafe fn select_rows(page: &Page, rows: &[usize]) {
    let list = item(page.hwnd, IDC_LIST);
    set_item_state(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    let wanted: std::collections::HashSet<usize> = rows.iter().copied().collect();
    let mut first = None;
    for (view, row) in page.order.iter().enumerate() {
        if wanted.contains(row) {
            set_item_state(list, view as isize, LVIS_SELECTED, LVIS_SELECTED);
            first.get_or_insert(view);
        }
    }
    if let Some(view) = first {
        set_item_state(list, view as isize, LVIS_FOCUSED, LVIS_FOCUSED);
        SendMessageW(list, LVM_ENSUREVISIBLE, view, 0);
    }
}

fn row_status(row: &RowState) -> &str {
    match row {
        RowState::Pending => "",
        RowState::Hashing => "Hashing…",
        RowState::Done(_) => "OK",
        RowState::Failed(error) => error,
    }
}

fn row_hashes(row: &RowState) -> Option<&Hashes> {
    match row {
        RowState::Done(h) => Some(h),
        _ => None,
    }
}

unsafe fn list_dispinfo(page: &mut Page, info: &mut NMLVDISPINFOW) {
    if info.item.mask & LVIF_TEXT == 0 || info.item.pszText.is_null() || info.item.cchTextMax <= 0 {
        return;
    }
    let Some(&row) = page.order.get(info.item.iItem as usize) else { return };
    let file = &page.files[row];
    let state = &page.rows[row];

    let size_text;
    let text: &str = match info.item.iSubItem {
        0 => &file.display,
        1 => {
            size_text = format_bytes(file.size);
            &size_text
        }
        2 => row_hashes(state).map_or("", |h| &h.crc32),
        3 => row_hashes(state).map_or("", |h| &h.md5),
        4 => row_hashes(state).map_or("", |h| &h.sha256),
        5 => row_status(state),
        _ => "",
    };

    page.disp_buf.clear();
    page.disp_buf.extend(text.encode_utf16().take(info.item.cchTextMax as usize - 1));
    page.disp_buf.push(0);
    std::ptr::copy_nonoverlapping(page.disp_buf.as_ptr(), info.item.pszText, page.disp_buf.len());
}

unsafe fn sort_by_column(page: &mut Page, column: usize) {
    let ascending = match page.sort {
        Some((c, asc)) if c == column => !asc,
        _ => true,
    };
    page.sort = Some((column, ascending));

    // Selection is index-based in a virtual list; remember it by file
    let selected = selected_rows(page);

    let files = &page.files;
    let rows = &page.rows;
    let hash_of = |i: usize, algo: Algo| row_hashes(&rows[i]).map_or("", |h| h.get(algo));
    page.order.sort_by(|&a, &b| {
        let ord = match column {
            0 => files[a].display.to_lowercase().cmp(&files[b].display.to_lowercase()),
            1 => files[a].size.cmp(&files[b].size),
            2 => hash_of(a, Algo::Crc32).cmp(hash_of(b, Algo::Crc32)),
            3 => hash_of(a, Algo::Md5).cmp(hash_of(b, Algo::Md5)),
            4 => hash_of(a, Algo::Sha256).cmp(hash_of(b, Algo::Sha256)),
            _ => row_status(&rows[a]).cmp(row_status(&rows[b])),
        };
        if ascending { ord } else { ord.reverse() }
    });

    let list = item(page.hwnd, IDC_LIST);
    set_item_state(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if !selected.is_empty() {
        select_rows(page, &selected);
    }
    InvalidateRect(list, std::ptr::null(), 0);
}

/// Rows (not view positions) that are selected in the list.
unsafe fn selected_rows(page: &Page) -> Vec<usize> {
    let list = item(page.hwnd, IDC_LIST);
    let mut rows = Vec::new();
    let mut view = -1isize;
    loop {
        view = SendMessageW(list, LVM_GETNEXTITEM, view as WPARAM, LVNI_SELECTED as LPARAM);
        if view < 0 {
            break;
        }
        if let Some(&row) = page.order.get(view as usize) {
            rows.push(row);
        }
    }
    rows
}

/// Rows the copy commands apply to: the selection, or everything.
unsafe fn target_rows(page: &Page) -> Vec<usize> {
    if page.single {
        return (0..page.rows.len()).collect();
    }
    let rows = selected_rows(page);
    if rows.is_empty() {
        page.order.clone()
    } else {
        rows
    }
}

/*============================================================================*\
    Copy
\*============================================================================*/

unsafe fn show_copy_menu(page: &mut Page, pt: POINT) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }

    let has_results = page.ok > 0;
    let selected = !page.single
        && SendMessageW(item(page.hwnd, IDC_LIST), LVM_GETSELECTEDCOUNT, 0, 0) > 0;
    let scope = if page.single { "" } else if selected { " (selected files)" } else { " (all files)" };

    let add = |id: u32, text: String, enabled: bool| {
        let text = wide(text);
        let flags = MF_STRING | if enabled { 0 } else { MF_GRAYED };
        AppendMenuW(menu, flags, id as usize, text.as_ptr());
    };
    add(CMD_COPY_SHA256, format!("Copy SHA-256{scope}"), has_results);
    add(CMD_COPY_MD5, format!("Copy MD5{scope}"), has_results);
    add(CMD_COPY_CRC32, format!("Copy CRC-32{scope}"), has_results);
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    add(CMD_COPY_TEXT, format!("Copy as text{scope}"), page.ok + page.failed > 0);
    add(CMD_COPY_SHA256SUM, format!("Copy in sha256sum format{scope}"), has_results);
    add(CMD_COPY_MD5SUM, format!("Copy in md5sum format{scope}"), has_results);
    if !page.single {
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        add(CMD_SELECT_ALL, "Select all\tCtrl+A".to_string(), !page.rows.is_empty());
    }

    let cmd = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
        pt.x,
        pt.y,
        0,
        page.hwnd,
        std::ptr::null(),
    );
    DestroyMenu(menu);

    if cmd > 0 {
        copy_command(page, cmd as u32);
    }
}

unsafe fn copy_command(page: &mut Page, cmd: u32) {
    if cmd == CMD_SELECT_ALL {
        if !page.single {
            set_item_state(item(page.hwnd, IDC_LIST), -1, LVIS_SELECTED, LVIS_SELECTED);
        }
        return;
    }

    let rows = target_rows(page);
    let mut out = String::new();

    let hashes = |algo: Algo, out: &mut String| {
        let values: Vec<&str> = rows.iter().filter_map(|&i| row_hashes(&page.rows[i])).map(|h| h.get(algo)).collect();
        *out = values.join("\r\n");
    };

    match cmd {
        CMD_COPY_SHA256 => hashes(Algo::Sha256, &mut out),
        CMD_COPY_MD5 => hashes(Algo::Md5, &mut out),
        CMD_COPY_CRC32 => hashes(Algo::Crc32, &mut out),
        CMD_COPY_TEXT => {
            for &i in &rows {
                let name = &page.files[i].display;
                match &page.rows[i] {
                    RowState::Done(h) => out.push_str(&text_block(name, Ok(h))),
                    RowState::Failed(e) => out.push_str(&text_block(name, Err(e))),
                    _ => {}
                }
            }
            out.truncate(out.trim_end().len());
        }
        CMD_COPY_SHA256SUM | CMD_COPY_MD5SUM => {
            let algo = if cmd == CMD_COPY_SHA256SUM { Algo::Sha256 } else { Algo::Md5 };
            for &i in &rows {
                if let Some(h) = row_hashes(&page.rows[i]) {
                    out.push_str(&sum_line(h.get(algo), &page.files[i].display));
                }
            }
        }
        _ => return,
    }

    set_clipboard_text(page.hwnd, &out);
}
