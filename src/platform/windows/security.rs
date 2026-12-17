use std::{
    ffi::c_void,
    fs, io,
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            SE_FILE_OBJECT, SetSecurityInfo,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
        SECURITY_MAX_SID_SIZE, SetKernelObjectSecurity, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, SYNCHRONIZE, WRITE_DAC},
    System::{
        Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX, SetErrorMode},
        ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags},
        Threading::{GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE},
    },
};

pub(super) fn check(result: i32) -> io::Result<()> {
    if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub(super) struct Descriptor(*mut c_void);

impl Descriptor {
    pub(super) fn new(sddl: &str) -> io::Result<Self> {
        let text: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: the string is terminated. On success the caller owns a LocalAlloc block.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ))?;
        }
        Ok(Self(descriptor))
    }

    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor owns the allocation until here.
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn user_sid() -> io::Result<String> {
    #[repr(C)]
    struct User {
        token: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    // SAFETY: GetTokenInformation writes an aligned TOKEN_USER and the SID in the same
    // buffer. ConvertSidToStringSidW returns a terminated string that needs LocalFree.
    unsafe {
        let mut handle = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle))?;
        let token = OwnedHandle::from_raw_handle(handle);
        let mut user: User = std::mem::zeroed();
        let mut size = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            (&raw mut user).cast(),
            size_of::<User>() as u32,
            &mut size,
        ))?;
        let mut text = null_mut();
        check(ConvertSidToStringSidW(user.token.User.Sid, &mut text))?;
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid)
    }
}

pub fn protect_memory() -> Result<(), String> {
    // OWNER RIGHTS prevents the owner from getting implicit WRITE_DAC. Keep only the
    // rights a user needs to inspect the state of the task and stop it.
    let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE;
    let acl = Descriptor::new(&format!(
        "D:P(A;;0x{rights:x};;;OW)(A;;0x{rights:x};;;{})",
        user_sid().map_err(|e| e.to_string())?
    ))
    .map_err(|e| e.to_string())?;
    // SAFETY: only this process changes. The descriptor stays live through the call.
    unsafe {
        check(SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, acl.as_ptr()))
            .map_err(|e| format!("Cannot restrict access to the process: {e}"))?;
        SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX);
        let status = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        if status < 0 {
            return Err(format!("Cannot exclude the heap from Windows Error Reporting: {status:#x}"));
        }
    }
    Ok(())
}

fn restrict(file: &fs::File, inherit: &str) -> io::Result<()> {
    let descriptor = Descriptor::new(&format!("D:P(A;{inherit};FA;;;{})", user_sid()?))?;
    let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
    // SAFETY: this handle has WRITE_DAC. Use it instead of reopening a path that can change.
    unsafe {
        check(GetSecurityDescriptorDacl(descriptor.as_ptr(), &mut present, &mut acl, &mut defaulted))?;
        if present == 0 || acl.is_null() {
            return Err(io::Error::other("Missing file access list."));
        }
        let status = SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        );
        if status == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(status as i32)) }
    }
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() || path.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(path)?;
    make_private_dir(path)
}

pub fn make_private_dir(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
    // access_mode overrides read(true). SetSecurityInfo must also enumerate children
    // to propagate the inheritable access rules.
    let dir = fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("Cannot open directory for access control: {e}")))?;
    restrict(&dir, "OICI").map_err(|e| io::Error::new(e.kind(), format!("Cannot set directory access rules: {e}")))
}

pub fn open_private(path: &Path, append: bool) -> io::Result<fs::File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_WRITE_DATA};
    let access = if append { FILE_GENERIC_WRITE & !FILE_WRITE_DATA } else { FILE_GENERIC_WRITE };
    let file = fs::OpenOptions::new()
        .write(!append)
        .append(append)
        .create(append)
        .create_new(!append)
        .access_mode(access | WRITE_DAC)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    restrict(&file, "")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_a_new_directory_and_reopen_it_with_existing_data() {
        let dir = std::env::temp_dir().join(format!("agent-vault-{}", crate::files::random_id()));
        create_private_dir(&dir).unwrap();
        let path = dir.join("state");
        crate::files::replace_private(&path, b"first").unwrap();
        make_private_dir(&dir).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        crate::files::replace_private(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        fs::remove_dir_all(dir).unwrap();
    }
}
