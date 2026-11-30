//! Boot an EDK2 OVMF UEFI image inside `osbx-vmm` on Linux/KVM or Windows/WHP.
//!
//! `--input` attaches the USB keyboard and tablet and runs a script, one step per line:
//! `wait SECS`, `key NAME`, `text WORDS`, `click X Y` (pixels), `move X Y`, `shot OUT.ppm`.
//!
//! `cargo run -p osbx-vmm --example uefi_boot -- [OVMF.fd] [timeout-secs] [--cdrom ISO]... [--disk IMG]... [--ahci-disk IMG]... [--vars VARS.fd] [--fb OUT.ppm] [--input SCRIPT] [--mem MiB] [--cpus N] [--interactive]`

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("uefi_boot example requires a Linux/KVM or Windows/WHP host");
    std::process::exit(1);
}

#[cfg(any(target_os = "linux", windows))]
fn usage(name: &str) -> Option<(u8, bool)> {
    Some(match name {
        "f10" => (0x43, false),
        "delete" => (0x4c, false),
        "enter" => (0x28, false),
        "esc" => (0x29, false),
        "backspace" => (0x2a, false),
        "tab" => (0x2b, false),
        "space" | " " => (0x2c, false),
        "right" => (0x4f, false),
        "left" => (0x50, false),
        "down" => (0x51, false),
        "up" => (0x52, false),
        _ => {
            let c = name.chars().next().filter(|_| name.len() == 1)?;
            let shifted = "!@#$%^&*()".find(c);
            let punct = ["-=[]\\\0;'`,./", "_+{}|\0:\"~<>?"];
            match c {
                'a'..='z' => (c as u8 - b'a' + 4, false),
                'A'..='Z' => (c as u8 - b'A' + 4, true),
                '1'..='9' => (c as u8 - b'1' + 0x1e, false),
                '0' => (0x27, false),
                _ if shifted.is_some() => (0x1e + shifted? as u8, true),
                _ => match (punct[0].find(c), punct[1].find(c)) {
                    (Some(i), _) => (0x2d + i as u8, false),
                    (_, Some(i)) => (0x2d + i as u8, true),
                    _ => return None,
                },
            }
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_script(vm: &osbx_vmm::UefiVm, script: &str) {
    use std::time::Duration;
    let nap = |ms| std::thread::sleep(Duration::from_millis(ms));
    let Some(input) = vm.input() else { return };
    let tap = |name: &str| match usage(name) {
        Some((u, shift)) => {
            if shift {
                input.key(0xe1, true);
            }
            input.key(u, true);
            nap(60);
            input.key(u, false);
            input.key(0xe1, false);
            nap(60);
        }
        None => eprintln!("[input] unknown key {name:?}"),
    };
    for line in script.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if vm.finished() {
            return;
        }
        eprintln!("[input] {line}");
        let (op, arg) = line.split_once(' ').unwrap_or((line, ""));
        match op {
            "wait" => nap((arg.parse::<f64>().unwrap_or(1.0) * 1000.0) as u64),
            "key" => {
                let mut held = Vec::new();
                let mut keys: Vec<&str> = arg.split('+').collect();
                let last = keys.pop().unwrap_or("");
                for m in keys {
                    let u = match m {
                        "ctrl" => 0xe0,
                        "shift" => 0xe1,
                        "alt" => 0xe2,
                        _ => 0xe3,
                    };
                    input.key(u, true);
                    held.push(u);
                }
                tap(last);
                held.into_iter().for_each(|u| input.key(u, false));
            }
            "text" => arg.chars().for_each(|c| tap(&c.to_string())),
            "click" | "move" => {
                let Some((w, h, ..)) = vm.framebuffer() else {
                    continue;
                };
                let mut n = arg.split(' ').filter_map(|v| v.parse::<u32>().ok());
                let (x, y) = (n.next().unwrap_or(0), n.next().unwrap_or(0));
                let scale = |v: u32, size: u16| (v * 0x7fff / u32::from(size).max(1)) as u16;
                let (x, y) = (scale(x, w), scale(y, h));
                input.pointer(x, y, 0, 0);
                nap(200);
                if op == "click" {
                    input.pointer(x, y, 1, 0);
                    nap(100);
                    input.pointer(x, y, 0, 0);
                }
                nap(200);
            }
            "shot" => {
                if let Some((w, h, bpp, data)) = vm.framebuffer() {
                    let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
                    for px in data.chunks_exact(usize::from(bpp / 8).max(3)) {
                        ppm.extend_from_slice(&[px[2], px[1], px[0]]);
                    }
                    let _ = std::fs::write(arg, &ppm);
                }
            }
            _ => eprintln!("[input] unknown step"),
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn main() {
    use osbx_vmm::{DiskConfig, UefiConfig, UefiVm};
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut firmware = PathBuf::from("/usr/share/ovmf/OVMF.fd");
    let mut timeout_secs: u64 = 15;
    let mut mem_mib: usize = 512;
    let mut cpus: u8 = 2;
    let mut interactive = false;
    let mut cdroms = Vec::new();
    let mut disks = Vec::new();
    let mut fb_out: Option<PathBuf> = None;
    let mut vars: Option<PathBuf> = None;
    let mut script: Option<String> = None;
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cdrom" if i + 1 < args.len() => {
                cdroms.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--disk" if i + 1 < args.len() => {
                disks.push(DiskConfig {
                    path: PathBuf::from(&args[i + 1]),
                    read_only: false,
                    ..Default::default()
                });
                i += 2;
            }
            "--ahci-disk" if i + 1 < args.len() => {
                disks.push(DiskConfig {
                    path: PathBuf::from(&args[i + 1]),
                    read_only: false,
                    bus: osbx_vmm::DiskBus::Ahci,
                    ..Default::default()
                });
                i += 2;
            }
            "--vars" if i + 1 < args.len() => {
                vars = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mem" if i + 1 < args.len() => {
                mem_mib = args[i + 1].parse().unwrap_or(512);
                i += 2;
            }
            "--cpus" if i + 1 < args.len() => {
                cpus = args[i + 1].parse().unwrap_or(2);
                i += 2;
            }
            "--fb" if i + 1 < args.len() => {
                fb_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--input" if i + 1 < args.len() => {
                script = Some(std::fs::read_to_string(&args[i + 1]).expect("input script"));
                i += 2;
            }
            "--interactive" => {
                interactive = true;
                i += 1;
            }
            other => {
                if pos == 0 {
                    firmware = PathBuf::from(other);
                } else if pos == 1 {
                    timeout_secs = other.parse().unwrap_or(15);
                }
                pos += 1;
                i += 1;
            }
        }
    }
    let debug = std::env::var_os("OSBX_UEFI_DEBUG").is_some();

    let mut cfg = UefiConfig::new(firmware);
    cfg.vars = vars;
    cfg.mem_mib = mem_mib;
    cfg.cpus = cpus;
    cfg.disks = disks;
    cfg.cdroms = cdroms;
    cfg.usb_input = script.is_some();
    cfg.vsock_cid = Some(3);
    cfg.timeout = Some(Duration::from_secs(timeout_secs));
    cfg.echo = true;
    cfg.echo_debugcon = debug;
    cfg.stdin = interactive;
    if !interactive {
        if !cfg.cdroms.is_empty() {
            // Send Enter after `BdsDxe` launches the CD-ROM boot loader (`cdboot.efi`).
            cfg.send_on_match = None;
        } else if cfg.disks.is_empty() && script.is_none() {
            cfg.send_on_match = Some(("Shell>".into(), b"ver\r\nreset -s\r\n".to_vec()));
        }
    }

    let started = Instant::now();
    let vm = match UefiVm::start(&cfg) {
        Ok(vm) => vm,
        Err(e) => {
            eprintln!("[uefi_boot] error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(s) = &script {
        run_script(&vm, s);
    }
    if script.is_none() && !interactive && !cfg.cdroms.is_empty() {
        // Wait for `BdsDxe: starting Boot` then tap Enter a few times for `cdboot.efi`'s
        // "Press any key to boot from CD or DVD..." prompt (drawn on GOP when VGA is active).
        let deadline = started + Duration::from_secs(15);
        while Instant::now() < deadline && !vm.finished() {
            if vm.console().contains("BdsDxe: starting Boot") {
                for _ in 0..5 {
                    std::thread::sleep(Duration::from_millis(700));
                    if vm.finished() {
                        break;
                    }
                    vm.send_serial(b"\r");
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // with --fb, refresh the screenshot every 2 s (a stop screen shows only until the reset)
    if let Some(p) = &fb_out {
        while !vm.finished() && cfg.timeout.is_none_or(|t| started.elapsed() < t) {
            std::thread::sleep(Duration::from_secs(2));
            if let Some((w, h, bpp, data)) = vm.framebuffer() {
                let stride = usize::from(bpp / 8);
                if stride >= 3 {
                    let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
                    for px in data.chunks_exact(stride) {
                        ppm.extend_from_slice(&[px[2], px[1], px[0]]);
                    }
                    let _ = std::fs::write(p, &ppm);
                }
            }
        }
    }
    let remaining = cfg.timeout.map(|t| t.saturating_sub(started.elapsed()));
    let exit = match vm.wait(remaining) {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            eprintln!("[uefi_boot] error: {e}");
            std::process::exit(1);
        }
        None => {
            if let Some(p) = &fb_out
                && let Some((w, h, bpp, data)) = vm.framebuffer()
            {
                let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
                let stride = usize::from(bpp / 8);
                if stride >= 3 {
                    for px in data.chunks_exact(stride) {
                        // Bochs VBE 32bpp is BGRX
                        ppm.extend_from_slice(&[px[2], px[1], px[0]]);
                    }
                    let _ = std::fs::write(p, &ppm);
                    eprintln!(
                        "\n[uefi_boot] saved framebuffer ({w}x{h}x{bpp}) to {}",
                        p.display()
                    );
                }
            }
            vm.stop()
        }
    };
    let console = vm.console();
    let debugcon = vm.debugcon();
    if debug {
        eprintln!("\n[uefi_boot] raw serial: {:?}", console);
    }
    eprintln!(
        "\n[uefi_boot] exit: {:?} after {:.2}s (serial={} bytes, debugcon={} bytes)",
        exit,
        started.elapsed().as_secs_f64(),
        console.len(),
        debugcon.len()
    );
}
