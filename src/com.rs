//! Hand-written COM plumbing: class factory and the shell extension object
//! implementing `IShellExtInit` and `IShellPropSheetExt`.

use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{
    BOOL, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, LPARAM,
    S_OK,
};
use windows_sys::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, STGMEDIUM, TYMED_HGLOBAL};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::{ReleaseStgMedium, CF_HDROP};
use windows_sys::Win32::System::Registry::HKEY;
use windows_sys::Win32::UI::Controls::{
    CreatePropertySheetPageW, DestroyPropertySheetPage, HPROPSHEETPAGE, LPFNSVADDPROPSHEETPAGE,
};
use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};

use crate::util::guid_eq;
use crate::{dll_add_ref, dll_release, hashprop};

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const IID_ICLASSFACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
const IID_ISHELLEXTINIT: GUID = GUID::from_u128(0x000214e8_0000_0000_c000_000000000046);
const IID_ISHELLPROPSHEETEXT: GUID = GUID::from_u128(0x000214e9_0000_0000_c000_000000000046);

type QueryInterfaceFn = unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT;
type AddRefFn = unsafe extern "system" fn(*mut c_void) -> u32;
type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;

/*============================================================================*\
    IDataObject (only the part we call)
\*============================================================================*/

#[repr(C)]
struct IDataObjectVtbl {
    query_interface: QueryInterfaceFn,
    add_ref: AddRefFn,
    release: ReleaseFn,
    get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
}

/*============================================================================*\
    Class factory (a static singleton)
\*============================================================================*/

#[repr(C)]
struct IClassFactoryVtbl {
    query_interface: QueryInterfaceFn,
    add_ref: AddRefFn,
    release: ReleaseFn,
    create_instance:
        unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

#[repr(C)]
struct ClassFactory {
    vtbl: &'static IClassFactoryVtbl,
}

static CLASS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: cf_query_interface,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

static CLASS_FACTORY: ClassFactory = ClassFactory { vtbl: &CLASS_FACTORY_VTBL };

pub unsafe fn class_factory_query_interface(riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    cf_query_interface(&CLASS_FACTORY as *const _ as *mut c_void, riid, ppv)
}

unsafe extern "system" fn cf_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if guid_eq(&*riid, &IID_IUNKNOWN) || guid_eq(&*riid, &IID_ICLASSFACTORY) {
        *ppv = this;
        cf_add_ref(this);
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_add_ref(_this: *mut c_void) -> u32 {
    dll_add_ref();
    1
}

unsafe extern "system" fn cf_release(_this: *mut c_void) -> u32 {
    dll_release();
    1
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }

    let obj = ShellExt::new();
    let hr = se_query_interface(obj as *mut c_void, riid, ppv);
    se_release(obj as *mut c_void); // drop the initial reference
    hr
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, lock: BOOL) -> HRESULT {
    if lock != 0 {
        dll_add_ref();
    } else {
        dll_release();
    }
    S_OK
}

/*============================================================================*\
    Shell extension object
\*============================================================================*/

#[repr(C)]
struct IShellExtInitVtbl {
    query_interface: QueryInterfaceFn,
    add_ref: AddRefFn,
    release: ReleaseFn,
    initialize: unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, HKEY) -> HRESULT,
}

#[repr(C)]
struct IShellPropSheetExtVtbl {
    query_interface: QueryInterfaceFn,
    add_ref: AddRefFn,
    release: ReleaseFn,
    add_pages: unsafe extern "system" fn(*mut c_void, LPFNSVADDPROPSHEETPAGE, LPARAM) -> HRESULT,
    replace_page:
        unsafe extern "system" fn(*mut c_void, u32, LPFNSVADDPROPSHEETPAGE, LPARAM) -> HRESULT,
}

#[repr(C)]
struct ShellExt {
    init_vtbl: &'static IShellExtInitVtbl,
    prop_vtbl: &'static IShellPropSheetExtVtbl,
    refs: AtomicU32,
    /// Selected paths as UTF-16 (without terminator). Shell extensions are
    /// apartment threaded, so no locking is needed beyond this cell.
    files: std::cell::UnsafeCell<Vec<Vec<u16>>>,
}

static SHELL_EXT_INIT_VTBL: IShellExtInitVtbl = IShellExtInitVtbl {
    query_interface: sei_query_interface,
    add_ref: sei_add_ref,
    release: sei_release,
    initialize: sei_initialize,
};

static SHELL_PROP_SHEET_EXT_VTBL: IShellPropSheetExtVtbl = IShellPropSheetExtVtbl {
    query_interface: pse_query_interface,
    add_ref: pse_add_ref,
    release: pse_release,
    add_pages: pse_add_pages,
    replace_page: pse_replace_page,
};

impl ShellExt {
    fn new() -> *mut ShellExt {
        dll_add_ref();
        Box::into_raw(Box::new(ShellExt {
            init_vtbl: &SHELL_EXT_INIT_VTBL,
            prop_vtbl: &SHELL_PROP_SHEET_EXT_VTBL,
            refs: AtomicU32::new(1),
            files: std::cell::UnsafeCell::new(Vec::new()),
        }))
    }
}

impl Drop for ShellExt {
    fn drop(&mut self) {
        dll_release();
    }
}

#[inline]
unsafe fn from_prop(this: *mut c_void) -> *mut c_void {
    (this as *mut u8).sub(offset_of!(ShellExt, prop_vtbl)) as *mut c_void
}

unsafe extern "system" fn se_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut ShellExt;
    let riid = &*riid;

    *ppv = if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_ISHELLEXTINIT) {
        std::ptr::addr_of_mut!((*obj).init_vtbl) as *mut c_void
    } else if guid_eq(riid, &IID_ISHELLPROPSHEETEXT) {
        std::ptr::addr_of_mut!((*obj).prop_vtbl) as *mut c_void
    } else {
        *ppv = std::ptr::null_mut();
        return E_NOINTERFACE;
    };

    se_add_ref(this);
    S_OK
}

unsafe extern "system" fn se_add_ref(this: *mut c_void) -> u32 {
    (*(this as *mut ShellExt)).refs.fetch_add(1, Ordering::SeqCst) + 1
}

unsafe extern "system" fn se_release(this: *mut c_void) -> u32 {
    let obj = this as *mut ShellExt;
    let remaining = (*obj).refs.fetch_sub(1, Ordering::SeqCst) - 1;
    if remaining == 0 {
        drop(Box::from_raw(obj));
    }
    remaining
}

// IShellExtInit (vtable pointer is the first field, so `this` == object)

unsafe extern "system" fn sei_query_interface(this: *mut c_void, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    se_query_interface(this, riid, ppv)
}

unsafe extern "system" fn sei_add_ref(this: *mut c_void) -> u32 {
    se_add_ref(this)
}

unsafe extern "system" fn sei_release(this: *mut c_void) -> u32 {
    se_release(this)
}

unsafe extern "system" fn sei_initialize(
    this: *mut c_void,
    _pidl_folder: *const c_void,
    data_object: *mut c_void,
    _hkey_prog_id: HKEY,
) -> HRESULT {
    let obj = &*(this as *mut ShellExt);
    let files = &mut *obj.files.get();
    files.clear();

    if data_object.is_null() {
        return E_INVALIDARG;
    }

    let vtbl = *(data_object as *const *const IDataObjectVtbl);
    let format = FORMATETC {
        cfFormat: CF_HDROP,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT,
        lindex: -1,
        tymed: TYMED_HGLOBAL as u32,
    };
    let mut medium: STGMEDIUM = std::mem::zeroed();

    if ((*vtbl).get_data)(data_object, &format, &mut medium) != S_OK {
        return E_INVALIDARG;
    }

    let hglobal = medium.u.hGlobal;
    let hdrop = GlobalLock(hglobal) as HDROP;
    if !hdrop.is_null() {
        let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
        for i in 0..count {
            let len = DragQueryFileW(hdrop, i, std::ptr::null_mut(), 0);
            if len == 0 {
                continue;
            }
            let mut buf = vec![0u16; len as usize + 1];
            let copied = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32);
            if copied == len {
                buf.truncate(len as usize);
                files.push(buf);
            }
        }
        GlobalUnlock(hglobal);
    }
    ReleaseStgMedium(&mut medium);

    if files.is_empty() {
        E_INVALIDARG
    } else {
        S_OK
    }
}

// IShellPropSheetExt (vtable pointer is the second field)

unsafe extern "system" fn pse_query_interface(this: *mut c_void, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    se_query_interface(from_prop(this), riid, ppv)
}

unsafe extern "system" fn pse_add_ref(this: *mut c_void) -> u32 {
    se_add_ref(from_prop(this))
}

unsafe extern "system" fn pse_release(this: *mut c_void) -> u32 {
    se_release(from_prop(this))
}

unsafe extern "system" fn pse_add_pages(
    this: *mut c_void,
    add_page: LPFNSVADDPROPSHEETPAGE,
    lparam: LPARAM,
) -> HRESULT {
    let obj = &*(from_prop(this) as *mut ShellExt);
    let files = std::mem::take(&mut *obj.files.get());

    let Some(add_page) = add_page else {
        return E_INVALIDARG;
    };
    if files.is_empty() {
        return S_OK;
    }

    let mut psp = hashprop::make_page(files);
    let hpage: HPROPSHEETPAGE = CreatePropertySheetPageW(&mut psp);
    if !hpage.is_null() && add_page(hpage, lparam) == 0 {
        // Triggers PSPCB_RELEASE, which frees the file list
        DestroyPropertySheetPage(hpage);
    }

    S_OK
}

unsafe extern "system" fn pse_replace_page(
    _this: *mut c_void,
    _page_id: u32,
    _replace_with: LPFNSVADDPROPSHEETPAGE,
    _lparam: LPARAM,
) -> HRESULT {
    E_NOTIMPL
}
