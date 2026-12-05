//! CLI-side OS utilities: terminal detection, raw mode, window size, and path normalization.

use std::io;
use std::path::{Path, PathBuf};

/// Is standard stream `fd` (0 stdin, 1 stdout, 2 stderr) a terminal?
pub fn is_tty(fd: i32) -> bool {
    use std::io::IsTerminal;
    match fd {
        0 => io::stdin().is_terminal(),
        1 => io::stdout().is_terminal(),
        2 => io::stderr().is_terminal(),
        _ => false,
    }
}

/// `p` without Windows' verbatim prefix (`\\?\C:\x` -> `C:\x`, `\\?\UNC\h\s` -> `\\h\s`), as
/// `canonicalize` returns it; other paths unchanged.
pub fn plain_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// Current size (rows, cols) of the terminal on stdout, if any.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn term_size() -> Option<(u16, u16)> {
    // SAFETY: winsize is plain data; TIOCGWINSZ writes into the valid pointer we pass.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: as above; descriptor 1 is stdout.
    let rc = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &raw mut ws) };
    (rc == 0 && ws.ws_row > 0).then_some((ws.ws_row, ws.ws_col))
}

/// Current size (rows, cols) of the console window, if stdout is a console.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn term_size() -> Option<(u16, u16)> {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE,
    };
    // SAFETY: plain-data struct filled by the call; the handle comes from GetStdHandle.
    unsafe {
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
            return None;
        }
        let w = info.srWindow;
        let rows = (w.Bottom - w.Top + 1).max(1) as u16;
        let cols = (w.Right - w.Left + 1).max(1) as u16;
        Some((rows, cols))
    }
}

/// Puts the terminal in raw mode for the lifetime of the guard.
#[cfg(unix)]
pub struct RawMode(libc::termios);

#[cfg(unix)]
impl RawMode {
    /// Enter raw mode (None if stdin is not a terminal).
    #[allow(unsafe_code)]
    pub fn enter() -> Option<RawMode> {
        // SAFETY: termios is plain data; tcgetattr fills it from a valid descriptor.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor (0 = stdin) and pointer.
        if unsafe { libc::tcgetattr(0, &raw mut orig) } != 0 {
            return None;
        }
        let mut raw = orig;
        // SAFETY: cfmakeraw only edits the struct we own; tcsetattr applies it to stdin.
        unsafe {
            libc::cfmakeraw(&raw mut raw);
            libc::tcsetattr(0, libc::TCSANOW, &raw const raw);
        }
        Some(RawMode(orig))
    }
}

#[cfg(unix)]
impl Drop for RawMode {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: restores the attributes saved in `enter` on the same descriptor.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &raw const self.0);
        }
    }
}

/// Puts the console in raw VT mode for the lifetime of the guard.
#[cfg(windows)]
pub struct RawMode {
    input: u32,
    output: u32,
}

#[cfg(windows)]
impl RawMode {
    /// Enter raw mode (None if stdin is not a console).
    #[allow(unsafe_code)]
    pub fn enter() -> Option<RawMode> {
        use windows_sys::Win32::System::Console::*;
        // SAFETY: console mode calls on the process's standard handles with valid out-pointers.
        unsafe {
            let (hin, hout) = (
                GetStdHandle(STD_INPUT_HANDLE),
                GetStdHandle(STD_OUTPUT_HANDLE),
            );
            let (mut input, mut output) = (0u32, 0u32);
            if GetConsoleMode(hin, &mut input) == 0 {
                return None;
            }
            GetConsoleMode(hout, &mut output);
            let raw_in = (input
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            SetConsoleMode(hin, raw_in);
            SetConsoleMode(
                hout,
                output | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
            );
            Some(RawMode { input, output })
        }
    }
}

#[cfg(windows)]
impl Drop for RawMode {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::*;
        // SAFETY: restores the modes saved in `enter` on the same standard handles.
        unsafe {
            SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.input);
            SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), self.output);
        }
    }
}
