use std::{
    fs,
    io::{self, Write as _},
    mem::ManuallyDrop,
    os::windows::io::{AsRawHandle as _, FromRawHandle as _},
    ptr::null_mut,
    sync::atomic::{AtomicPtr, AtomicU32, Ordering},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    System::Console::{
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, GetConsoleMode, GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE,
        SetConsoleCtrlHandler, SetConsoleMode,
    },
};

use super::{read_line, security::check};

static INPUT: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());
static SAVED_MODE: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn interrupted(_: u32) -> i32 {
    let input = INPUT.load(Ordering::Acquire);
    if !input.is_null() {
        // SAFETY: the CLI keeps the console open while the handler is installed.
        unsafe {
            SetConsoleMode(input, SAVED_MODE.load(Ordering::Relaxed));
        }
    }
    0
}

fn console_line(input: HANDLE, echo: bool) -> io::Result<String> {
    let mut mode = 0;
    // SAFETY: only the CLI thread reads the console. Keep the original mode available
    // to the control handler until ReadConsoleW ends and the console is restored.
    unsafe {
        check(GetConsoleMode(input, &mut mode))?;
        SAVED_MODE.store(mode, Ordering::Relaxed);
        INPUT.store(input, Ordering::Release);
        check(SetConsoleCtrlHandler(Some(interrupted), 1))?;
        let flags = if echo { mode | ENABLE_ECHO_INPUT } else { mode & !ENABLE_ECHO_INPUT };
        let mut line = [0u16; 8192];
        let mut count = 0;
        let read = check(SetConsoleMode(input, flags | ENABLE_LINE_INPUT)).and_then(|()| {
            check(ReadConsoleW(input, line.as_mut_ptr().cast(), line.len() as u32, &mut count, null_mut()))
        });
        let restored = check(SetConsoleMode(input, mode));
        INPUT.store(null_mut(), Ordering::Release);
        SetConsoleCtrlHandler(Some(interrupted), 0);
        let result = read.and(restored).and_then(|()| {
            let text = line[..count as usize]
                .strip_suffix(&[10])
                .ok_or_else(|| io::Error::other("Incomplete console line."))?;
            String::from_utf16(text.strip_suffix(&[13]).unwrap_or(text)).map_err(io::Error::other)
        });
        line.fill(0);
        std::hint::black_box(&line);
        result
    }
}

pub fn terminal_line(prompt: &str, echo: bool) -> Result<String, String> {
    let input = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .map_err(|_| "There is no console. Use --password-stdin, or --stdin for 'github-token'.")?;
    let mut output = fs::OpenOptions::new().write(true).open("CONOUT$").map_err(|e| e.to_string())?;
    output.write_all(prompt.as_bytes()).map_err(|e| e.to_string())?;
    let result = console_line(input.as_raw_handle(), echo);
    if !echo {
        let _ = output.write_all(b"\r\n");
    }
    result.map_err(|e| format!("Cannot read the console: {e}"))
}

pub fn stdin_line() -> Result<String, String> {
    // SAFETY: the standard input handle stays open. ManuallyDrop leaves ownership with Windows.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err("There is no standard input.".into());
    }
    let mut mode = 0;
    if unsafe { GetConsoleMode(handle, &mut mode) } != 0 {
        return console_line(handle, false).map_err(|e| format!("Cannot read the console: {e}"));
    }
    let stdin = ManuallyDrop::new(unsafe { fs::File::from_raw_handle(handle) });
    read_line(&*stdin)
        .map_err(|e| format!("Cannot read stdin: {e}"))?
        .ok_or_else(|| "stdin ended before all values were read.".into())
}
