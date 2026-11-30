//! Self-provisioning for user-supplied Windows images, and the agent's file-system helpers for
//! building templates.
//!
//! A bring-your-own Windows disk needs only Windows and this agent registered as a service
//! (`osbx-agent.exe --install-service`). Everything else osbx needs is installed from the
//! `virtio-win` medium the host attaches on the first boot:
//!
//! * the agent cannot reach the host before `viosock.sys` exists, so while it waits for the vsock
//!   device it looks for a `virtio-win` CD-ROM and installs `viostor`, `viosock` and `viofs` with
//!   `DiInstallDriverW` (no `pnputil.exe`), copies `virtiofs.exe`, and starts the vsock Winsock
//!   provider service;
//! * `--install-service` also makes the inbox `storahci.sys` boot-start, so a disk installed on
//!   another controller (Hyper-V, VMware, bare metal) boots from osbx's AHCI disk port.
//!
//! [`remove_paths`] (`RM`) applies OCI whiteouts and [`sync_volumes`] (`SYNC`) flushes the file
//! systems before the host snapshots the running disk.

#![allow(unsafe_code)]

use crate::windows::{set_reg_dword, wide};
use osbx_proto::RemoveRequest;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::DiInstallDriverW;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_ALREADY_RUNNING, GENERIC_READ, GENERIC_WRITE, GetLastError,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, GetDriveTypeW,
    GetLogicalDrives, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegDeleteTreeW, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

/// Where the agent lives once installed.
pub(crate) const INSTALL_DIR: &str = r"C:\Program Files\osbx";
const SERVICE: &str = "osbx-agent";
const LOG: &str = r"C:\ProgramData\osbx\provision.log";
/// `virtio-win` drivers osbx uses: boot disk, vsock (agent transport), virtio-fs (shares).
const DRIVERS: &[&str] = &["viostor", "viosock", "viofs"];

static PROVISIONED: AtomicBool = AtomicBool::new(false);

fn log(msg: &str) {
    let _ = std::fs::create_dir_all(r"C:\ProgramData\osbx");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG)
    {
        let _ = writeln!(f, "[osbx-agent] {msg}");
    }
    eprintln!("osbx-agent: {msg}");
}

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: closes a service-control handle this guard owns.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn scm() -> io::Result<Sc> {
    // SAFETY: opens the local service control manager.
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Sc(h))
}

fn open_service(m: &Sc, name: &str) -> Option<Sc> {
    let n = wide(name);
    // SAFETY: opens a named service on a valid SCM handle.
    let h = unsafe { OpenServiceW(m.0, n.as_ptr(), SERVICE_ALL_ACCESS) };
    (!h.is_null()).then_some(Sc(h))
}

fn service_state(s: &Sc) -> u32 {
    // SAFETY: `SERVICE_STATUS` is plain old data.
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: valid service handle and output struct.
    if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 {
        return 0;
    }
    st.dwCurrentState
}

fn start_service(s: &Sc) -> io::Result<()> {
    // SAFETY: starts a service on a valid handle without arguments.
    if unsafe { StartServiceW(s.0, 0, null()) } == 0 {
        // SAFETY: reads the thread's last error.
        let e = unsafe { GetLastError() };
        if e != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
    }
    Ok(())
}

fn stop_service(s: &Sc) {
    // SAFETY: `SERVICE_STATUS` is plain old data.
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: asks a valid service handle to stop.
    unsafe {
        ControlService(s.0, SERVICE_CONTROL_STOP, &mut st);
    }
    for _ in 0..50 {
        if service_state(s) == SERVICE_STOPPED {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// `osbx-agent.exe --install-service`: copy this binary to `C:\Program Files\osbx`, register it
/// as an auto-start LocalSystem service (restarted on failure), make `storahci.sys` boot-start,
/// and start it. Idempotent; replaces an older installed agent.
pub(crate) fn install_service(no_start: bool) -> io::Result<()> {
    let me = std::env::current_exe()?;
    let dir = Path::new(INSTALL_DIR);
    std::fs::create_dir_all(dir)?;
    let target = dir.join("osbx-agent.exe");
    let same = std::fs::canonicalize(&me).ok() == std::fs::canonicalize(&target).ok();
    let m = scm()?;
    let existing = open_service(&m, SERVICE);
    if !same {
        // `--no-start` never stops a running agent: the command may itself run under it (an
        // `osbx windows build` step, a provisioning session). The renamed image keeps running and
        // the new one takes over at the next boot.
        if let Some(s) = existing.as_ref().filter(|_| !no_start) {
            stop_service(s);
        }
        if target.exists() {
            // a running image can be renamed but not overwritten
            let old = dir.join("osbx-agent.old.exe");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&target, &old)?;
        }
        std::fs::copy(&me, &target)?;
    }
    let bin = wide(&format!("\"{}\"", target.display()));
    let display = wide("osbx Guest Agent");
    let no_deps: [u16; 2] = [0, 0];
    let svc = match existing {
        Some(s) => {
            // SAFETY: reconfigures a valid service handle; `no_deps` clears old dependencies
            // (e.g. on `VirtioSocketWSP`, which a fresh image does not have yet).
            let ok = unsafe {
                ChangeServiceConfigW(
                    s.0,
                    SERVICE_NO_CHANGE,
                    SERVICE_AUTO_START,
                    SERVICE_NO_CHANGE,
                    bin.as_ptr(),
                    null(),
                    null_mut(),
                    no_deps.as_ptr(),
                    null(),
                    null(),
                    display.as_ptr(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            s
        }
        None => {
            let name = wide(SERVICE);
            // SAFETY: creates a LocalSystem own-process auto-start service.
            let h = unsafe {
                CreateServiceW(
                    m.0,
                    name.as_ptr(),
                    display.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin.as_ptr(),
                    null(),
                    null_mut(),
                    no_deps.as_ptr(),
                    null(),
                    null(),
                )
            };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Sc(h)
        }
    };
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5000,
    }; 3];
    let fa = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86400,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: sets restart-on-failure actions with a struct that outlives the call.
    unsafe {
        ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&fa as *const SERVICE_FAILURE_ACTIONSW).cast(),
        );
    }
    enable_storahci_boot()?;
    println!("installed {} as service {SERVICE}", target.display());
    if !no_start {
        if same {
            println!("(already running from the install location: restart it to pick up changes)");
        }
        start_service(&svc)?;
        println!("started {SERVICE}");
    }
    Ok(())
}

/// `osbx-agent.exe --uninstall-service`.
pub(crate) fn uninstall_service() -> io::Result<()> {
    let m = scm()?;
    if let Some(s) = open_service(&m, SERVICE) {
        stop_service(&s);
        // SAFETY: marks a valid service for deletion.
        if unsafe { DeleteService(s.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        println!("removed service {SERVICE}");
    }
    Ok(())
}

/// Windows keeps `storahci.sys` from loading at boot unless it booted from AHCI before; set it
/// boot-start (and drop the per-boot override) so the disk boots from osbx's AHCI port.
fn enable_storahci_boot() -> io::Result<()> {
    set_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\storahci",
        "Start",
        0,
    )?;
    let sub = wide(r"SYSTEM\CurrentControlSet\Services\storahci\StartOverride");
    // SAFETY: deletes a registry subtree (missing is fine).
    unsafe {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, sub.as_ptr());
    }
    Ok(())
}

/// The machine `Path` as it is in the registry now (expanded): installers and kit hooks change
/// it after the agent started, and new processes should see that, as they would after a logon.
pub(crate) fn machine_path() -> Option<String> {
    use windows_sys::Win32::System::Registry::{RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW};
    let sub = wide(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
    let name = wide("Path");
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    let mut len = 0u32;
    // SAFETY: size query (null buffer) for a value under HKLM.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub.as_ptr(),
            name.as_ptr(),
            flags,
            null_mut(),
            null_mut(),
            &mut len,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: reads the value into `buf`, whose size in bytes is `len`.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub.as_ptr(),
            name.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let p = String::from_utf16_lossy(&buf[..end]);
    (!p.trim().is_empty()).then_some(p)
}

fn read_reg_sz(root: HKEY, subkey: &str, name: &str) -> Option<String> {
    let sub = wide(subkey);
    let mut hkey: HKEY = null_mut();
    // SAFETY: opens a registry key for reading.
    if unsafe { RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }
    let n = wide(name);
    let mut buf = vec![0u16; 512];
    let mut len = (buf.len() * 2) as u32;
    let mut ty = 0u32;
    // SAFETY: reads a value into a buffer of `len` bytes.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            n.as_ptr(),
            null(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    // SAFETY: closes the key opened above.
    unsafe {
        RegCloseKey(hkey);
    }
    if rc != 0 || ty != REG_SZ {
        return None;
    }
    buf.truncate((len as usize / 2).min(buf.len()));
    Some(
        String::from_utf16_lossy(&buf)
            .trim_end_matches('\0')
            .to_owned(),
    )
}

/// `virtio-win` per-OS folder names to try for this Windows build, best match first.
fn os_dirs() -> Vec<&'static str> {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build: u32 = read_reg_sz(HKEY_LOCAL_MACHINE, key, "CurrentBuildNumber")
        .and_then(|b| b.parse().ok())
        .unwrap_or(0);
    let server = read_reg_sz(HKEY_LOCAL_MACHINE, key, "InstallationType")
        .is_some_and(|t| t.starts_with("Server"));
    match (server, build) {
        (true, b) if b >= 26100 => vec!["2k25", "2k22", "2k19"],
        (true, b) if b >= 20348 => vec!["2k22", "2k19", "2k25"],
        (true, _) => vec!["2k19", "2k16", "2k22"],
        (false, b) if b >= 22000 => vec!["w11", "w10"],
        (false, _) => vec!["w10", "w11"],
    }
}

fn drive_roots() -> Vec<PathBuf> {
    // SAFETY: returns a bitmask of present drive letters.
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| PathBuf::from(format!("{}:\\", (b'A' + i as u8) as char)))
        .collect()
}

/// A mounted `virtio-win` medium (has a `viosock` folder at its root).
fn virtio_win_root() -> Option<PathBuf> {
    drive_roots()
        .into_iter()
        .find(|r| r.join("viosock").is_dir() && r.join("viostor").is_dir())
}

/// Install the `virtio-win` drivers osbx needs from an attached medium, once per boot. Returns
/// whether a medium was found (and installation attempted).
pub(crate) fn install_virtio_drivers() -> bool {
    if PROVISIONED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let Some(root) = virtio_win_root() else {
        PROVISIONED.store(false, Ordering::SeqCst);
        return false;
    };
    let dirs = os_dirs();
    log(&format!(
        "no vsock device yet: installing virtio-win drivers from {} ({dirs:?})",
        root.display()
    ));
    for drv in DRIVERS {
        let Some((dir, inf)) = dirs.iter().find_map(|os| {
            let dir = root.join(drv).join(os).join("amd64");
            let inf = dir.join(format!("{drv}.inf"));
            inf.is_file().then_some((dir, inf))
        }) else {
            log(&format!(
                "{drv}: no driver for this Windows version on the medium"
            ));
            continue;
        };
        let inf_w = wide(&inf.to_string_lossy());
        let mut reboot = 0;
        // SAFETY: installs a signed driver package from a NUL-terminated INF path, no UI.
        let ok = unsafe { DiInstallDriverW(null_mut(), inf_w.as_ptr(), 0, &mut reboot) };
        if ok == 0 {
            log(&format!(
                "{drv}: DiInstallDriverW({}) failed: {}",
                inf.display(),
                io::Error::last_os_error()
            ));
        } else {
            log(&format!(
                "{drv}: installed from {}{}",
                inf.display(),
                if reboot != 0 {
                    " (reboot requested)"
                } else {
                    ""
                }
            ));
        }
        if *drv == "viofs" {
            let exe = dir.join("virtiofs.exe");
            let dst = Path::new(INSTALL_DIR).join("virtiofs.exe");
            if exe.is_file() && !dst.exists() {
                let _ = std::fs::create_dir_all(INSTALL_DIR);
                match std::fs::copy(&exe, &dst) {
                    Ok(_) => log(&format!("copied {}", dst.display())),
                    Err(e) => log(&format!("copying virtiofs.exe failed: {e}")),
                }
            }
        }
    }
    if let Ok(m) = scm()
        && let Some(wsp) = open_service(&m, "VirtioSocketWSP")
    {
        match start_service(&wsp) {
            Ok(()) => log("started VirtioSocketWSP"),
            Err(e) => log(&format!("starting VirtioSocketWSP failed: {e}")),
        }
    }
    true
}

fn remove_one(p: &Path, contents_only: bool) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let clear_ro = |p: &Path| {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            let mut perm = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = std::fs::set_permissions(p, perm);
        }
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        if contents_only {
            for e in std::fs::read_dir(p)? {
                remove_one(&e?.path(), false)?;
            }
            return Ok(());
        }
        if std::fs::remove_dir_all(p).is_err() {
            for e in std::fs::read_dir(p)? {
                remove_one(&e?.path(), false)?;
            }
            clear_ro(p);
            std::fs::remove_dir(p)?;
        }
        Ok(())
    } else if meta.is_dir() {
        // directory symlink / junction: remove the link, not the target
        std::fs::remove_dir(p)
    } else {
        std::fs::remove_file(p).or_else(|_| {
            clear_ro(p);
            std::fs::remove_file(p)
        })
    }
}

/// `RM`: delete each path (whole trees; or only a directory's contents).
pub(crate) fn remove_paths(req: &RemoveRequest) -> io::Result<()> {
    for p in &req.paths {
        let path = Path::new(p);
        if !path.is_absolute() || path.parent().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to remove {p:?}: not an absolute non-root path"),
            ));
        }
        remove_one(path, req.contents_only)
            .map_err(|e| io::Error::new(e.kind(), format!("{p}: {e}")))?;
    }
    Ok(())
}

/// `SYNC`: flush every fixed volume (file data and metadata) to its disk.
pub(crate) fn sync_volumes() -> io::Result<()> {
    let mut first_err = None;
    for root in drive_roots() {
        let r = wide(&root.to_string_lossy());
        // SAFETY: queries the type of a NUL-terminated drive root.
        if unsafe { GetDriveTypeW(r.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        let letter = root.to_string_lossy().chars().next().unwrap_or('C');
        let dev = wide(&format!(r"\\.\{letter}:"));
        // SAFETY: opens the volume device for writing (LocalSystem may).
        let h = unsafe {
            CreateFileW(
                dev.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            first_err.get_or_insert(io::Error::last_os_error());
            continue;
        }
        // SAFETY: flushing a volume handle flushes all its files and metadata.
        if unsafe { FlushFileBuffers(h) } == 0 {
            first_err.get_or_insert(io::Error::last_os_error());
        }
        // SAFETY: closes the volume handle opened above.
        unsafe {
            CloseHandle(h);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
