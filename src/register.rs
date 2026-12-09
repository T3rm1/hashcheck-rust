//! Self-registration.
//!
//! - `regsvr32 hashcheck.dll`                   registers for the current user
//! - `regsvr32 /u hashcheck.dll`                unregisters for the current user
//! - `regsvr32 /n /i:machine hashcheck.dll`     registers for all users (admin)
//! - `regsvr32 /u /n /i:machine hashcheck.dll`  unregisters for all users (admin)

use std::ptr::null_mut;

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, E_ACCESSDENIED, MAX_PATH, S_OK,
    WIN32_ERROR,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Ole::SELFREG_E_CLASS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

use crate::util::wide;
use crate::{module, CLSID_STR_HASHCHECK, CLSNAME_STR_HASHCHECK, HANDLER_KEY_NAME};

const APPROVED_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    User,
    Machine,
}

impl Scope {
    /// Parses the `/i:` argument of regsvr32; defaults to the current user.
    pub fn from_cmdline(cmdline: &str) -> Option<Scope> {
        match cmdline.trim().to_ascii_lowercase().as_str() {
            "" | "user" => Some(Scope::User),
            "machine" | "all" => Some(Scope::Machine),
            _ => None,
        }
    }

    fn root(self) -> HKEY {
        match self {
            Scope::User => HKEY_CURRENT_USER,
            Scope::Machine => HKEY_LOCAL_MACHINE,
        }
    }
}

fn module_path() -> Option<String> {
    let mut buf = vec![0u16; MAX_PATH as usize];
    loop {
        let len = unsafe { GetModuleFileNameW(module(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() {
            return Some(String::from_utf16_lossy(&buf[..len]));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

struct Key(HKEY);

impl Key {
    fn create(root: HKEY, path: &str) -> Result<Key, WIN32_ERROR> {
        let path = wide(path);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                path.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null_mut(),
                &mut hkey,
                null_mut(),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(Key(hkey))
        } else {
            Err(rc)
        }
    }

    fn set_sz(&self, name: Option<&str>, value: &str) -> Result<(), WIN32_ERROR> {
        let name = name.map(wide);
        let value = wide(value);
        let rc = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
                0,
                REG_SZ,
                value.as_ptr() as *const u8,
                (value.len() * 2) as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(rc)
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn set(root: HKEY, path: &str, name: Option<&str>, value: &str) -> Result<(), WIN32_ERROR> {
    Key::create(root, path)?.set_sz(name, value)
}

fn delete_tree(root: HKEY, path: &str) -> Result<(), WIN32_ERROR> {
    let path = wide(path);
    match unsafe { RegDeleteTreeW(root, path.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        rc => Err(rc),
    }
}

fn to_hresult(rc: WIN32_ERROR) -> HRESULT {
    if rc == ERROR_ACCESS_DENIED {
        E_ACCESSDENIED
    } else {
        SELFREG_E_CLASS
    }
}

fn notify_shell() {
    unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, std::ptr::null(), std::ptr::null()) };
}

pub fn register(scope: Scope) -> HRESULT {
    let Some(dll) = module_path() else {
        return SELFREG_E_CLASS;
    };
    let root = scope.root();

    let clsid_key = format!(r"Software\Classes\CLSID\{CLSID_STR_HASHCHECK}");
    let inproc_key = format!(r"{clsid_key}\InprocServer32");
    let handler_key = format!(
        r"Software\Classes\AllFileSystemObjects\ShellEx\PropertySheetHandlers\{HANDLER_KEY_NAME}"
    );

    let result = set(root, &clsid_key, None, CLSNAME_STR_HASHCHECK)
        .and_then(|_| set(root, &inproc_key, None, &dll))
        .and_then(|_| set(root, &inproc_key, Some("ThreadingModel"), "Apartment"))
        .and_then(|_| set(root, &handler_key, None, CLSID_STR_HASHCHECK));

    if let Err(rc) = result {
        return to_hresult(rc);
    }

    // Approval is only enforced under certain policies; failure is not fatal
    let _ = set(root, APPROVED_KEY, Some(CLSID_STR_HASHCHECK), CLSNAME_STR_HASHCHECK);

    notify_shell();
    S_OK
}

pub fn unregister(scope: Scope) -> HRESULT {
    let root = scope.root();

    let result = delete_tree(root, &format!(r"Software\Classes\CLSID\{CLSID_STR_HASHCHECK}")).and(
        delete_tree(
            root,
            &format!(r"Software\Classes\AllFileSystemObjects\ShellEx\PropertySheetHandlers\{HANDLER_KEY_NAME}"),
        ),
    );

    let approved = wide(APPROVED_KEY);
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(root, approved.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) } == ERROR_SUCCESS {
        let key = Key(hkey);
        let name = wide(CLSID_STR_HASHCHECK);
        unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    }

    notify_shell();

    match result {
        Ok(()) => S_OK,
        Err(rc) => to_hresult(rc),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parsing() {
        assert_eq!(Scope::from_cmdline(""), Some(Scope::User));
        assert_eq!(Scope::from_cmdline("User"), Some(Scope::User));
        assert_eq!(Scope::from_cmdline(" machine "), Some(Scope::Machine));
        assert_eq!(Scope::from_cmdline("bogus"), None);
    }
}
