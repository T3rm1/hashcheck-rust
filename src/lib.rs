//! HashCheck shell extension (Rust port) – "Checksums" property sheet page.
//!
//! Exposes a COM in-process server implementing `IShellExtInit` and
//! `IShellPropSheetExt`. Register with `regsvr32 hashcheck.dll`.

#![cfg(windows)]

mod checksum;
mod com;
mod hash;
mod hashprop;
mod register;
mod scan;
mod util;
mod worker;

use std::ffi::c_void;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{
    BOOL, CLASS_E_CLASSNOTAVAILABLE, E_INVALIDARG, E_POINTER, HINSTANCE, S_FALSE, S_OK, TRUE,
};
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;

/// {248254FE-C778-4263-9DCB-5CE71CC8783F}
pub const CLSID_HASHCHECK: GUID = GUID::from_u128(0x248254fe_c778_4263_9dcb_5ce71cc8783f);
pub const CLSID_STR_HASHCHECK: &str = "{248254FE-C778-4263-9DCB-5CE71CC8783F}";
pub const CLSNAME_STR_HASHCHECK: &str = "HashCheck Rust Shell Extension";
pub const HANDLER_KEY_NAME: &str = "HashCheckRust";

static MODULE: AtomicIsize = AtomicIsize::new(0);

/// DLL reference count; also handed to comctl32 as the page's `pcRefParent`.
pub static DLL_REFS: AtomicU32 = AtomicU32::new(0);

pub fn module() -> HINSTANCE {
    MODULE.load(Ordering::Relaxed) as HINSTANCE
}

pub fn dll_add_ref() {
    DLL_REFS.fetch_add(1, Ordering::SeqCst);
}

pub fn dll_release() {
    DLL_REFS.fetch_sub(1, Ordering::SeqCst);
}

#[no_mangle]
extern "system" fn DllMain(hinst: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(hinst as isize, Ordering::Relaxed);
        unsafe { DisableThreadLibraryCalls(hinst) };
    }
    TRUE
}

#[no_mangle]
extern "system" fn DllCanUnloadNow() -> HRESULT {
    if DLL_REFS.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[no_mangle]
unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();

    if !util::guid_eq(&*rclsid, &CLSID_HASHCHECK) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    com::class_factory_query_interface(riid, ppv)
}

#[no_mangle]
extern "system" fn DllRegisterServer() -> HRESULT {
    register::register(register::Scope::User)
}

#[no_mangle]
extern "system" fn DllUnregisterServer() -> HRESULT {
    register::unregister(register::Scope::User)
}

/// `regsvr32 [/u] /n /i:machine` (all users) or `/i:user` (current user).
#[no_mangle]
unsafe extern "system" fn DllInstall(install: BOOL, cmdline: *const u16) -> HRESULT {
    let cmdline = if cmdline.is_null() {
        String::new()
    } else {
        let len = (0..).take_while(|&i| *cmdline.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(cmdline, len))
    };
    let Some(scope) = register::Scope::from_cmdline(&cmdline) else {
        return E_INVALIDARG;
    };
    if install != 0 {
        register::register(scope)
    } else {
        register::unregister(scope)
    }
}
