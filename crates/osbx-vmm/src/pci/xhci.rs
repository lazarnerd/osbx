//! Minimal xHCI 1.0 USB controller with a boot keyboard (port 1) and an absolute tablet (port 2).
//!
//! Gives OVMF (`XhciDxe` + `UsbKbDxe`), Windows Setup and installed Windows (`USBXHCI` + HID) a
//! keyboard and pointer with inbox drivers only. Deliberately narrow: one interrupter, one event
//! ring segment, full-speed devices, control and interrupt-IN endpoints, MSI, no streams, no
//! isochronous transfers, no hubs.
//!
//! Everything the guest writes is untrusted: every ring walk is bounded, every guest address goes
//! through checked `vm-memory` accesses, and address arithmetic wraps.

use crate::irq::Irq;
use crate::pci::{BarSet, BarSpec, MsiRouter, PciDevice};
use crate::virtio::GuestMem;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use vm_memory::{Bytes, GuestAddress};

/// Size of the xHCI BAR0 MMIO window.
pub const XHCI_BAR0_SIZE: u64 = 0x4000;

const MSI_CAP_OFF: usize = 0x80;
const OP_BASE: u64 = 0x40;
const PORT_BASE: u64 = OP_BASE + 0x400;
const XECP_BASE: u64 = 0x500;
const RT_BASE: u64 = 0x1000;
const IR0_BASE: u64 = RT_BASE + 0x20;
const DB_BASE: u64 = 0x2000;
const PORTS: usize = 2;
const MAX_SLOTS: usize = 8;

/// TRBs one doorbell may consume; a real driver stays far below this.
const MAX_TRBS: usize = 1024;
/// TRBs one transfer descriptor may have.
const MAX_TD: usize = 64;
/// Largest control data stage.
const MAX_CONTROL: usize = 4096;
/// Queued reports per device while the guest is not polling.
const MAX_REPORTS: usize = 128;

const CMD_RS: u32 = 1;
const CMD_HCRST: u32 = 1 << 1;
const CMD_INTE: u32 = 1 << 2;
const STS_HCH: u32 = 1;
const STS_EINT: u32 = 1 << 3;
const STS_PCD: u32 = 1 << 4;

const PORT_CCS: u32 = 1;
const PORT_PED: u32 = 1 << 1;
const PORT_PR: u32 = 1 << 4;
const PORT_PLS: u32 = 0xf << 5;
const PORT_PP: u32 = 1 << 9;
const PORT_SPEED_FULL: u32 = 1 << 10;
const PORT_LWS: u32 = 1 << 16;
const PORT_CSC: u32 = 1 << 17;
const PORT_PRC: u32 = 1 << 21;
const PORT_PLC: u32 = 1 << 22;
const PORT_CHANGES: u32 = 0x7f << 17;
const PORT_WAKE: u32 = 7 << 25;
const PLS_POLLING: u32 = 7 << 5;

const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_EVENT_DATA: u32 = 7;
const TRB_NOOP: u32 = 8;
const CMD_ENABLE_SLOT: u32 = 9;
const CMD_DISABLE_SLOT: u32 = 10;
const CMD_ADDRESS: u32 = 11;
const CMD_CONFIGURE: u32 = 12;
const CMD_EVALUATE: u32 = 13;
const CMD_RESET_EP: u32 = 14;
const CMD_STOP_EP: u32 = 15;
const CMD_SET_DEQ: u32 = 16;
const CMD_RESET_DEV: u32 = 17;
const CMD_NOOP: u32 = 23;
const EV_TRANSFER: u32 = 32;
const EV_COMMAND: u32 = 33;
const EV_PORT: u32 = 34;

const CC_SUCCESS: u32 = 1;
const CC_TRB: u32 = 5;
const CC_STALL: u32 = 6;
const CC_NO_SLOTS: u32 = 9;
const CC_SLOT_DISABLED: u32 = 11;
const CC_EP_DISABLED: u32 = 12;
const CC_SHORT: u32 = 13;
const CC_PARAMETER: u32 = 17;
const CC_CONTEXT: u32 = 19;
const CC_RING_STOPPED: u32 = 24;
const CC_STOPPED: u32 = 26;

const EP_RUNNING: u32 = 1;
const EP_HALTED: u32 = 2;
const EP_STOPPED: u32 = 3;
const EP_ERROR: u32 = 4;

const TRB_CYCLE: u32 = 1;
const TRB_TC: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_CHAIN: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;

#[derive(Debug, Clone, Copy)]
struct Trb {
    addr: u64,
    param: u64,
    status: u32,
    control: u32,
}

impl Trb {
    fn kind(&self) -> u32 {
        (self.control >> 10) & 0x3f
    }
    fn len(&self) -> u32 {
        self.status & 0x1_ffff
    }
    fn slot(&self) -> usize {
        (self.control >> 24) as usize
    }
    fn ep(&self) -> usize {
        ((self.control >> 16) & 0x1f) as usize
    }
}

/// A consumer position on a guest ring.
#[derive(Debug, Clone, Copy, Default)]
struct Ring {
    deq: u64,
    cycle: bool,
}

impl Ring {
    fn peek(&self, mem: &GuestMem) -> Option<Trb> {
        let mut b = [0u8; 16];
        mem.read_slice(&mut b, GuestAddress(self.deq)).ok()?;
        let control = u32::from_le_bytes(b[12..16].try_into().unwrap());
        ((control & TRB_CYCLE != 0) == self.cycle).then(|| Trb {
            addr: self.deq,
            param: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            control,
        })
    }

    fn advance(&mut self, t: &Trb) {
        if t.kind() == TRB_LINK {
            self.deq = t.param & !0xf;
            if t.control & TRB_TC != 0 {
                self.cycle = !self.cycle;
            }
        } else {
            self.deq = self.deq.wrapping_add(16);
        }
    }

    /// Next non-link TRB. `budget` bounds link chains.
    fn next(&mut self, mem: &GuestMem, budget: &mut usize) -> Option<Trb> {
        loop {
            if *budget == 0 {
                return None;
            }
            *budget -= 1;
            let t = self.peek(mem)?;
            self.advance(&t);
            if t.kind() != TRB_LINK {
                return Some(t);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Endpoint {
    ring: Ring,
    state: u32,
}

#[derive(Default)]
struct Slot {
    enabled: bool,
    /// 1-based root hub port once addressed; 0 before.
    port: usize,
    eps: [Option<Endpoint>; 32],
    /// Control transfer between its setup and status stages.
    control: Option<Control>,
}

struct Control {
    setup: [u8; 8],
    /// `Some` for IN transfers: the reply. `None`: the request stalls.
    reply: Option<Vec<u8>>,
    pos: usize,
    out: Vec<u8>,
}

/// Which emulated device sits on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Keyboard,
    Tablet,
}

struct Device {
    kind: Kind,
    config: u8,
    protocol: u8,
    idle: u8,
    reports: VecDeque<Vec<u8>>,
    last: Vec<u8>,
}

/// USB HID usage of modifier `LeftControl`; modifiers are `0xe0..=0xe7`.
const USAGE_MOD: u8 = 0xe0;

#[rustfmt::skip]
const KEYBOARD_REPORT: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01,
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06,
    0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x05, 0x07, 0x19, 0x00, 0x2a, 0xff, 0x00, 0x81, 0x00,
    0xc0,
];

#[rustfmt::skip]
const TABLET_REPORT: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
    0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x35, 0x00, 0x46, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x35, 0x00,
    0x45, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0,
];

impl Device {
    fn new(kind: Kind) -> Self {
        let mut d = Self {
            kind,
            config: 0,
            protocol: 1,
            idle: 0,
            reports: VecDeque::new(),
            last: Vec::new(),
        };
        d.reset();
        d
    }

    fn reset(&mut self) {
        self.config = 0;
        self.protocol = 1;
        self.idle = 0;
        self.reports.clear();
        self.last = vec![0; if self.kind == Kind::Keyboard { 8 } else { 6 }];
    }

    fn report_descriptor(&self) -> &'static [u8] {
        match self.kind {
            Kind::Keyboard => KEYBOARD_REPORT,
            Kind::Tablet => TABLET_REPORT,
        }
    }

    fn hid_descriptor(&self) -> [u8; 9] {
        let n = (self.report_descriptor().len() as u16).to_le_bytes();
        [9, 0x21, 0x11, 0x01, 0, 1, 0x22, n[0], n[1]]
    }

    fn config_descriptor(&self) -> Vec<u8> {
        let (sub, proto) = match self.kind {
            Kind::Keyboard => (1, 1),
            Kind::Tablet => (0, 0),
        };
        // bus powered, no remote wakeup, so Windows does not suspend the ports
        let mut v = vec![9, 2, 34, 0, 1, 1, 0, 0x80, 50];
        v.extend_from_slice(&[9, 4, 0, 0, 1, 3, sub, proto, 0]);
        v.extend_from_slice(&self.hid_descriptor());
        v.extend_from_slice(&[7, 5, 0x81, 3, 8, 0, 4]);
        v
    }

    fn descriptor(&self, kind: u8, index: u8) -> Option<Vec<u8>> {
        let product = match self.kind {
            Kind::Keyboard => "osbx USB Keyboard",
            Kind::Tablet => "osbx USB Tablet",
        };
        let pid = match self.kind {
            Kind::Keyboard => 1,
            Kind::Tablet => 2,
        };
        Some(match kind {
            1 => vec![
                18, 1, 0x10, 0x01, 0, 0, 0, 8, 0x27, 0x06, pid, 0, 0, 1, 1, 2, 0, 1,
            ],
            2 if index == 0 => self.config_descriptor(),
            3 => match index {
                0 => vec![4, 3, 0x09, 0x04],
                1 => string_descriptor("osbx"),
                2 => string_descriptor(product),
                _ => return None,
            },
            0x21 => self.hid_descriptor().to_vec(),
            0x22 => self.report_descriptor().to_vec(),
            _ => return None,
        })
    }

    /// Answer a control request. `None` stalls; OUT requests answer with an empty reply.
    fn control(&mut self, s: &[u8; 8]) -> Option<Vec<u8>> {
        match (s[0], s[1]) {
            (0x80 | 0x81, 0x06) => self.descriptor(s[3], s[2]),
            (0x80..=0x82, 0x00) => Some(vec![0, 0]),
            (0x00, 0x05) => Some(vec![]),
            (0x80, 0x08) => Some(vec![self.config]),
            (0x00, 0x09) if s[2] <= 1 => {
                self.config = s[2];
                Some(vec![])
            }
            (0x81, 0x0a) => Some(vec![0]),
            (0x01, 0x0b) if s[2] == 0 => Some(vec![]),
            (0x00..=0x02, 0x01 | 0x03) => Some(vec![]),
            (0xa1, 0x01) => Some(self.last.clone()),
            (0xa1, 0x02) => Some(vec![self.idle]),
            (0xa1, 0x03) => Some(vec![self.protocol]),
            (0x21, 0x09) => Some(vec![]),
            (0x21, 0x0a) => {
                self.idle = s[3];
                Some(vec![])
            }
            (0x21, 0x0b) => {
                self.protocol = s[2];
                Some(vec![])
            }
            _ => None,
        }
    }

    fn push(&mut self, report: Vec<u8>) {
        self.last.clone_from(&report);
        if self.reports.len() >= MAX_REPORTS {
            // the newest state is what matters; a lost press must not become a stuck key
            self.reports.pop_front();
        }
        self.reports.push_back(report);
    }

    fn key(&mut self, usage: u8, down: bool) {
        if usage < 4 {
            return;
        }
        let mut r = self.last.clone();
        if usage >= USAGE_MOD {
            if usage > USAGE_MOD + 7 {
                return;
            }
            let bit = 1u8 << (usage - USAGE_MOD);
            r[0] = if down { r[0] | bit } else { r[0] & !bit };
        } else if down {
            if r[2..].contains(&usage) {
                return; // the guest does its own auto-repeat
            }
            match r[2..].iter().position(|&k| k == 0) {
                Some(i) => r[2 + i] = usage,
                None => return,
            }
        } else {
            let mut keys: Vec<u8> = r[2..]
                .iter()
                .copied()
                .filter(|&k| k != usage && k != 0)
                .collect();
            keys.resize(6, 0);
            r[2..].copy_from_slice(&keys);
        }
        if r != self.last {
            self.push(r);
        }
    }

    fn pointer(&mut self, x: u16, y: u16, buttons: u8, wheel: i8) {
        let (x, y) = (x.min(0x7fff).to_le_bytes(), y.min(0x7fff).to_le_bytes());
        let r = vec![buttons & 7, x[0], x[1], y[0], y[1], wheel as u8];
        if wheel == 0 {
            if r[..5] == self.last[..5] {
                return;
            }
            // motion with unchanged buttons replaces motion the guest has not read yet
            let n = self.reports.len();
            if n >= 2
                && self.reports[n - 1][5] == 0
                && self.reports[n - 1][0] == r[0]
                && self.reports[n - 2][0] == r[0]
            {
                self.reports.pop_back();
            }
        }
        self.push(r);
    }
}

fn string_descriptor(s: &str) -> Vec<u8> {
    let mut v = vec![(2 + s.len() * 2) as u8, 3];
    for c in s.encode_utf16() {
        v.extend_from_slice(&c.to_le_bytes());
    }
    v
}

/// The xHCI PCI function (`1b36:000d`, class `0c0330`).
pub struct Xhci {
    cfg: [u8; 256],
    bars: BarSet,
    mem: GuestMem,
    intx: Irq,
    msi_router: Arc<dyn MsiRouter>,
    msi_handle: Option<u32>,

    usbcmd: u32,
    usbsts: u32,
    dnctrl: u32,
    crcr: u64,
    crr: bool,
    cmd_ring: Ring,
    dcbaap: u64,
    config: u32,
    portsc: [u32; PORTS],

    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    er_base: u64,
    er_size: u32,
    er_idx: u32,
    er_cycle: bool,

    slots: [Slot; MAX_SLOTS + 1],
    devices: [Device; PORTS],
}

impl Xhci {
    /// Create the controller with its keyboard and tablet attached.
    pub fn new(
        mem: GuestMem,
        bar0: u64,
        irq_line: u8,
        intx: Irq,
        msi_router: Arc<dyn MsiRouter>,
    ) -> Self {
        let mut cfg = [0u8; 256];
        cfg[0x00..0x02].copy_from_slice(&0x1b36u16.to_le_bytes());
        cfg[0x02..0x04].copy_from_slice(&0x000du16.to_le_bytes());
        cfg[0x06..0x08].copy_from_slice(&0x0010u16.to_le_bytes()); // capabilities list
        cfg[0x08..0x0c].copy_from_slice(&0x0c03_3001u32.to_le_bytes()); // USB, xHCI, rev 1
        cfg[0x2c..0x2e].copy_from_slice(&0x1af4u16.to_le_bytes());
        cfg[0x2e..0x30].copy_from_slice(&0x1100u16.to_le_bytes());
        cfg[0x34] = MSI_CAP_OFF as u8;
        cfg[0x3c] = irq_line;
        cfg[0x3d] = 1; // INTA#
        cfg[0x60] = 0x30; // SBRN: USB 3.0
        cfg[0x61] = 0x20; // FLADJ
        cfg[MSI_CAP_OFF] = 0x05;
        cfg[MSI_CAP_OFF + 2..MSI_CAP_OFF + 4].copy_from_slice(&0x0080u16.to_le_bytes());
        let bars = BarSet::new(
            vec![BarSpec {
                index: 0,
                size: XHCI_BAR0_SIZE,
                is_64bit: false,
                prefetchable: false,
                direct_mapped: false,
            }],
            &[(0, bar0)],
        );
        let msi_handle = msi_router.allocate().ok();
        let mut x = Self {
            cfg,
            bars,
            mem,
            intx,
            msi_router,
            msi_handle,
            usbcmd: 0,
            usbsts: STS_HCH,
            dnctrl: 0,
            crcr: 0,
            crr: false,
            cmd_ring: Ring::default(),
            dcbaap: 0,
            config: 0,
            portsc: [0; PORTS],
            iman: 0,
            imod: 0,
            erstsz: 0,
            erstba: 0,
            erdp: 0,
            er_base: 0,
            er_size: 0,
            er_idx: 0,
            er_cycle: true,
            slots: Default::default(),
            devices: [Device::new(Kind::Keyboard), Device::new(Kind::Tablet)],
        };
        x.reset();
        x
    }

    fn reset(&mut self) {
        self.usbcmd = 0;
        self.usbsts = STS_HCH;
        self.dnctrl = 0;
        self.crcr = 0;
        self.crr = false;
        self.cmd_ring = Ring::default();
        self.dcbaap = 0;
        self.config = 0;
        self.portsc = [PORT_CCS | PORT_PP | PORT_SPEED_FULL | PORT_CSC | PLS_POLLING; PORTS];
        self.iman = 0;
        self.imod = 4000;
        self.erstsz = 0;
        self.erstba = 0;
        self.erdp = 0;
        self.er_base = 0;
        self.er_size = 0;
        self.er_idx = 0;
        self.er_cycle = true;
        self.slots = Default::default();
        for d in &mut self.devices {
            d.reset();
        }
    }

    fn running(&self) -> bool {
        self.usbcmd & CMD_RS != 0
    }

    // --- interrupts and events ---

    fn fire(&mut self) {
        if self.iman & 2 == 0 || self.usbcmd & CMD_INTE == 0 {
            return;
        }
        if self.cfg[MSI_CAP_OFF + 2] & 1 != 0
            && let Some(h) = self.msi_handle
        {
            self.iman &= !1; // IP clears itself with MSI
            self.msi_router.trigger(h);
        } else {
            self.intx.pulse();
        }
    }

    fn raise(&mut self) {
        let busy = self.erdp & 8 != 0;
        self.erdp |= 8; // EHB
        self.iman |= 1; // IP
        self.usbsts |= STS_EINT;
        if !busy {
            self.fire();
        }
    }

    fn load_erst(&mut self) {
        self.er_base = 0;
        self.er_size = 0;
        self.er_idx = 0;
        self.er_cycle = true;
        let mut b = [0u8; 16];
        if self.erstsz != 1
            || self
                .mem
                .read_slice(&mut b, GuestAddress(self.erstba))
                .is_err()
        {
            return;
        }
        let size = u32::from_le_bytes(b[8..12].try_into().unwrap()) & 0xffff;
        if (16..=4096).contains(&size) {
            self.er_base = u64::from_le_bytes(b[0..8].try_into().unwrap()) & !0x3f;
            self.er_size = size;
        }
    }

    fn event(&mut self, param: u64, status: u32, control: u32) {
        if !self.running() || self.er_size == 0 {
            return;
        }
        let next = (self.er_idx + 1) % self.er_size;
        let deq = (self.erdp & !0xf).wrapping_sub(self.er_base) / 16;
        if u64::from(next) == deq {
            return; // ring full
        }
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&param.to_le_bytes());
        b[8..12].copy_from_slice(&status.to_le_bytes());
        let control = control & !TRB_CYCLE | u32::from(self.er_cycle);
        b[12..16].copy_from_slice(&control.to_le_bytes());
        let at = self.er_base.wrapping_add(u64::from(self.er_idx) * 16);
        // the cycle bit hands the TRB over, so it is written last
        if self.mem.write_slice(&b[..12], GuestAddress(at)).is_err() {
            return;
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        let _ = self
            .mem
            .write_slice(&b[12..], GuestAddress(at.wrapping_add(12)));
        self.er_idx = next;
        if next == 0 {
            self.er_cycle = !self.er_cycle;
        }
        self.raise();
    }

    fn transfer_event(&mut self, slot: usize, ep: usize, param: u64, cc: u32, len: u32, ed: bool) {
        self.event(
            param,
            (cc << 24) | (len & 0xff_ffff),
            (EV_TRANSFER << 10)
                | ((slot as u32) << 24)
                | ((ep as u32) << 16)
                | (u32::from(ed) << 2),
        );
    }

    fn port_event(&mut self, port: usize) {
        self.usbsts |= STS_PCD;
        self.event(((port + 1) as u64) << 24, CC_SUCCESS << 24, EV_PORT << 10);
    }

    // --- guest memory ---

    fn read_u32s<const N: usize>(&self, addr: u64) -> Option<[u32; N]> {
        let mut out = [0u32; N];
        for (i, v) in out.iter_mut().enumerate() {
            let mut b = [0u8; 4];
            self.mem
                .read_slice(&mut b, GuestAddress(addr.wrapping_add(i as u64 * 4)))
                .ok()?;
            *v = u32::from_le_bytes(b);
        }
        Some(out)
    }

    fn write_u32s(&self, addr: u64, v: &[u32]) -> Option<()> {
        for (i, w) in v.iter().enumerate() {
            self.mem
                .write_slice(
                    &w.to_le_bytes(),
                    GuestAddress(addr.wrapping_add(i as u64 * 4)),
                )
                .ok()?;
        }
        Some(())
    }

    /// Output device context of `slot`.
    fn out_ctx(&self, slot: usize) -> Option<u64> {
        let [lo, hi] = self.read_u32s::<2>(self.dcbaap.wrapping_add(slot as u64 * 8))?;
        let a = ((u64::from(hi) << 32) | u64::from(lo)) & !0x3f;
        (a != 0).then_some(a)
    }

    fn sync_ep(&self, slot: usize, dci: usize) {
        let (Some(ctx), Some(ep)) = (self.out_ctx(slot), self.slots[slot].eps[dci]) else {
            return;
        };
        let at = ctx.wrapping_add(dci as u64 * 32);
        if let Some([d0]) = self.read_u32s::<1>(at) {
            let _ = self.write_u32s(at, &[d0 & !7 | ep.state]);
        }
        let deq = ep.ring.deq | u64::from(ep.ring.cycle);
        let _ = self.write_u32s(at.wrapping_add(8), &[deq as u32, (deq >> 32) as u32]);
    }

    fn set_slot_state(&self, slot: usize, state: u32, addr: Option<u32>) {
        if let Some(ctx) = self.out_ctx(slot)
            && let Some([d3]) = self.read_u32s::<1>(ctx.wrapping_add(12))
        {
            let a = addr.unwrap_or(d3 & 0xff);
            let _ = self.write_u32s(ctx.wrapping_add(12), &[(state << 27) | a]);
        }
    }

    fn set_ep_state(&mut self, slot: usize, dci: usize, state: u32) {
        if let Some(ep) = &mut self.slots[slot].eps[dci] {
            ep.state = state;
        }
        self.sync_ep(slot, dci);
    }

    // --- commands ---

    fn run_commands(&mut self) {
        if !self.running() {
            return;
        }
        self.crr = true;
        let mut budget = MAX_TRBS;
        while let Some(t) = self.cmd_ring.next(&self.mem, &mut budget) {
            let (cc, slot) = self.command(&t);
            self.event(t.addr, cc << 24, (EV_COMMAND << 10) | ((slot as u32) << 24));
        }
    }

    fn command(&mut self, t: &Trb) -> (u32, usize) {
        let slot = t.slot();
        match t.kind() {
            CMD_NOOP => return (CC_SUCCESS, 0),
            CMD_ENABLE_SLOT => {
                let limit = ((self.config & 0xff) as usize).min(MAX_SLOTS);
                return match (1..=limit).find(|&i| !self.slots[i].enabled) {
                    Some(i) => {
                        self.slots[i] = Slot {
                            enabled: true,
                            ..Default::default()
                        };
                        (CC_SUCCESS, i)
                    }
                    None => (CC_NO_SLOTS, 0),
                };
            }
            CMD_DISABLE_SLOT | CMD_ADDRESS | CMD_CONFIGURE | CMD_EVALUATE | CMD_RESET_EP
            | CMD_STOP_EP | CMD_SET_DEQ | CMD_RESET_DEV => {}
            _ => return (CC_TRB, slot),
        }
        if !(1..=MAX_SLOTS).contains(&slot) || !self.slots[slot].enabled {
            return (CC_SLOT_DISABLED, slot);
        }
        let cc = match t.kind() {
            CMD_DISABLE_SLOT => {
                self.slots[slot] = Slot::default();
                self.set_slot_state(slot, 0, Some(0));
                CC_SUCCESS
            }
            CMD_ADDRESS => self.address_device(slot, t.param & !0xf, t.control & (1 << 9) != 0),
            CMD_CONFIGURE => self.configure(slot, t.param & !0xf, t.control & (1 << 9) != 0),
            CMD_EVALUATE => self.evaluate(slot, t.param & !0xf),
            CMD_RESET_DEV => self.reset_device(slot),
            kind => self.endpoint_command(slot, t, kind),
        };
        (cc, slot)
    }

    fn load_ep(&self, at: u64) -> Option<([u32; 5], Endpoint)> {
        let mut c = self.read_u32s::<5>(at)?;
        let deq = (u64::from(c[3]) << 32) | u64::from(c[2]);
        c[0] = c[0] & !7 | EP_RUNNING;
        Some((
            c,
            Endpoint {
                ring: Ring {
                    deq: deq & !0xf,
                    cycle: deq & 1 != 0,
                },
                state: EP_RUNNING,
            },
        ))
    }

    fn address_device(&mut self, slot: usize, input: u64, bsr: bool) -> u32 {
        let Some(out) = self.out_ctx(slot) else {
            return CC_PARAMETER;
        };
        let (Some([drop, add]), Some(mut sc), Some((ec, ep))) = (
            self.read_u32s::<2>(input),
            self.read_u32s::<4>(input.wrapping_add(32)),
            self.load_ep(input.wrapping_add(64)),
        ) else {
            return CC_PARAMETER;
        };
        let port = ((sc[1] >> 16) & 0xff) as usize;
        if drop != 0 || add & 3 != 3 || !(1..=PORTS).contains(&port) || sc[0] & 0xf_ffff != 0 {
            return CC_PARAMETER;
        }
        // one slot per port
        if (1..=MAX_SLOTS).any(|i| i != slot && self.slots[i].enabled && self.slots[i].port == port)
        {
            return CC_PARAMETER;
        }
        sc[3] = if bsr {
            1 << 27
        } else {
            (2 << 27) | slot as u32
        };
        if self.write_u32s(out, &sc).is_none()
            || self.write_u32s(out.wrapping_add(32), &ec).is_none()
        {
            return CC_PARAMETER;
        }
        let s = &mut self.slots[slot];
        s.port = port;
        s.control = None;
        s.eps = [None; 32];
        s.eps[1] = Some(ep);
        CC_SUCCESS
    }

    fn configure(&mut self, slot: usize, input: u64, deconfigure: bool) -> u32 {
        let Some(out) = self.out_ctx(slot) else {
            return CC_PARAMETER;
        };
        if self.slots[slot].port == 0 {
            return CC_CONTEXT;
        }
        if deconfigure {
            for dci in 2..32 {
                self.disable_ep(slot, out, dci);
            }
            self.set_slot_state(slot, 2, None);
            return CC_SUCCESS;
        }
        let (Some([drop, add]), Some(sc)) = (
            self.read_u32s::<2>(input),
            self.read_u32s::<4>(input.wrapping_add(32)),
        ) else {
            return CC_PARAMETER;
        };
        if drop & 3 != 0 || add & 2 != 0 {
            return CC_PARAMETER;
        }
        for dci in 2..32 {
            if drop & (1 << dci) != 0 {
                self.disable_ep(slot, out, dci);
            }
            if add & (1 << dci) != 0 {
                let at = input.wrapping_add(32 * (dci as u64 + 1));
                let Some((ec, ep)) = self.load_ep(at) else {
                    return CC_PARAMETER;
                };
                if self
                    .write_u32s(out.wrapping_add(32 * dci as u64), &ec)
                    .is_none()
                {
                    return CC_PARAMETER;
                }
                self.slots[slot].eps[dci] = Some(ep);
            }
        }
        if add & 1 != 0
            && let Some([d0]) = self.read_u32s::<1>(out)
        {
            let _ = self.write_u32s(out, &[d0 & 0x07ff_ffff | sc[0] & 0xf800_0000]);
        }
        let any = self.slots[slot].eps[2..].iter().any(Option::is_some);
        self.set_slot_state(slot, if any { 3 } else { 2 }, None);
        CC_SUCCESS
    }

    fn disable_ep(&mut self, slot: usize, out: u64, dci: usize) {
        if self.slots[slot].eps[dci].take().is_some() {
            let at = out.wrapping_add(32 * dci as u64);
            if let Some([d0]) = self.read_u32s::<1>(at) {
                let _ = self.write_u32s(at, &[d0 & !7]);
            }
        }
    }

    fn evaluate(&mut self, slot: usize, input: u64) -> u32 {
        let (Some(out), Some([_, add])) = (self.out_ctx(slot), self.read_u32s::<2>(input)) else {
            return CC_PARAMETER;
        };
        if self.slots[slot].port == 0 {
            return CC_CONTEXT;
        }
        if add & 1 != 0
            && let (Some(new), Some(old)) = (
                self.read_u32s::<3>(input.wrapping_add(32)),
                self.read_u32s::<3>(out),
            )
        {
            let d1 = old[1] & !0xffff | new[1] & 0xffff;
            let d2 = old[2] & !0xffc0_0000 | new[2] & 0xffc0_0000;
            let _ = self.write_u32s(out.wrapping_add(4), &[d1, d2]);
        }
        if add & 2 != 0
            && let (Some([new]), Some([old])) = (
                self.read_u32s::<1>(input.wrapping_add(64 + 4)),
                self.read_u32s::<1>(out.wrapping_add(32 + 4)),
            )
        {
            let _ = self.write_u32s(
                out.wrapping_add(32 + 4),
                &[old & 0xffff | new & 0xffff_0000],
            );
        }
        CC_SUCCESS
    }

    fn reset_device(&mut self, slot: usize) -> u32 {
        let Some(out) = self.out_ctx(slot) else {
            return CC_PARAMETER;
        };
        let port = self.slots[slot].port;
        if port == 0 {
            return CC_CONTEXT;
        }
        for dci in 2..32 {
            self.disable_ep(slot, out, dci);
        }
        self.slots[slot].control = None;
        self.devices[port - 1].reset();
        self.set_slot_state(slot, 1, Some(0));
        CC_SUCCESS
    }

    fn endpoint_command(&mut self, slot: usize, t: &Trb, kind: u32) -> u32 {
        let dci = t.ep();
        let Some(ep) = self.slots[slot].eps.get(dci).copied().flatten() else {
            return CC_EP_DISABLED;
        };
        match kind {
            CMD_RESET_EP => {
                if ep.state != EP_HALTED {
                    return CC_CONTEXT;
                }
                self.slots[slot].control = None;
                self.set_ep_state(slot, dci, EP_STOPPED);
            }
            CMD_STOP_EP => {
                if ep.state != EP_RUNNING {
                    return CC_CONTEXT;
                }
                self.set_ep_state(slot, dci, EP_STOPPED);
                // report where an armed transfer was stopped
                let mut ring = ep.ring;
                let mut budget = MAX_TD;
                if let Some(p) = ring.next(&self.mem, &mut budget) {
                    self.transfer_event(slot, dci, p.addr, CC_STOPPED, p.len(), false);
                }
            }
            _ => {
                if !matches!(ep.state, EP_STOPPED | EP_ERROR) {
                    return CC_CONTEXT;
                }
                if let Some(ep) = &mut self.slots[slot].eps[dci] {
                    ep.ring = Ring {
                        deq: t.param & !0xf,
                        cycle: t.param & 1 != 0,
                    };
                    ep.state = EP_STOPPED;
                }
                self.slots[slot].control = None;
                self.sync_ep(slot, dci);
            }
        }
        CC_SUCCESS
    }

    // --- transfers ---

    fn doorbell(&mut self, slot: usize, dci: usize) {
        if !self.running() || !(1..=MAX_SLOTS).contains(&slot) || !self.slots[slot].enabled {
            return;
        }
        let Some(ep) = self.slots[slot].eps.get(dci).copied().flatten() else {
            return;
        };
        match ep.state {
            EP_RUNNING => {}
            EP_STOPPED => self.set_ep_state(slot, dci, EP_RUNNING),
            _ => return,
        }
        match dci {
            1 => self.run_control(slot),
            3 => self.run_interrupt(slot),
            _ => {}
        }
    }

    fn fail(&mut self, slot: usize, dci: usize, t: &Trb, cc: u32, state: u32) {
        self.slots[slot].control = None;
        self.set_ep_state(slot, dci, state);
        self.transfer_event(slot, dci, t.addr, cc, t.len(), false);
    }

    fn run_control(&mut self, slot: usize) {
        let port = self.slots[slot].port;
        if port == 0 {
            return;
        }
        let mut budget = MAX_TRBS;
        // bytes moved since the last event-data TRB's TD began
        let mut moved = 0u32;
        loop {
            let Some(ep) = &mut self.slots[slot].eps[1] else {
                return;
            };
            if ep.state != EP_RUNNING {
                return;
            }
            let Some(t) = ep.ring.next(&self.mem, &mut budget) else {
                return;
            };
            match t.kind() {
                TRB_SETUP => {
                    if t.control & TRB_IDT == 0 || t.len() != 8 {
                        return self.fail(slot, 1, &t, CC_TRB, EP_ERROR);
                    }
                    let setup = t.param.to_le_bytes();
                    let want = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
                    let mut reply = self.devices[port - 1].control(&setup);
                    if let Some(r) = &mut reply {
                        r.truncate(want);
                    }
                    self.slots[slot].control = Some(Control {
                        setup,
                        reply,
                        pos: 0,
                        out: Vec::new(),
                    });
                    moved = 0;
                    if t.control & TRB_IOC != 0 {
                        self.transfer_event(slot, 1, t.addr, CC_SUCCESS, 0, false);
                    }
                }
                TRB_DATA | TRB_NORMAL => {
                    let Some(mut c) = self.slots[slot].control.take() else {
                        return self.fail(slot, 1, &t, CC_TRB, EP_ERROR);
                    };
                    let Some(reply) = &c.reply else {
                        return self.fail(slot, 1, &t, CC_STALL, EP_HALTED);
                    };
                    let len = t.len() as usize;
                    let done = if c.setup[0] & 0x80 != 0 {
                        let n = len.min(reply.len() - c.pos);
                        if self
                            .mem
                            .write_slice(&reply[c.pos..c.pos + n], GuestAddress(t.param))
                            .is_err()
                        {
                            return self.fail(slot, 1, &t, CC_TRB, EP_ERROR);
                        }
                        c.pos += n;
                        n
                    } else {
                        // OUT data (LED state) is read and dropped
                        if c.out.len() + len > MAX_CONTROL {
                            return self.fail(slot, 1, &t, CC_STALL, EP_HALTED);
                        }
                        let mut b = vec![0u8; len];
                        if t.control & TRB_IDT == 0
                            && self.mem.read_slice(&mut b, GuestAddress(t.param)).is_err()
                        {
                            return self.fail(slot, 1, &t, CC_TRB, EP_ERROR);
                        }
                        c.out.extend_from_slice(&b);
                        len
                    };
                    self.slots[slot].control = Some(c);
                    moved += done as u32;
                    let short = done < len;
                    if t.control & TRB_IOC != 0 || (short && t.control & TRB_ISP != 0) {
                        let cc = if short { CC_SHORT } else { CC_SUCCESS };
                        self.transfer_event(slot, 1, t.addr, cc, (len - done) as u32, false);
                    }
                }
                TRB_STATUS => {
                    let Some(c) = self.slots[slot].control.take() else {
                        return self.fail(slot, 1, &t, CC_TRB, EP_ERROR);
                    };
                    if c.reply.is_none() {
                        return self.fail(slot, 1, &t, CC_STALL, EP_HALTED);
                    }
                    if t.control & TRB_IOC != 0 {
                        self.transfer_event(slot, 1, t.addr, CC_SUCCESS, 0, false);
                    }
                    self.sync_ep(slot, 1);
                }
                TRB_EVENT_DATA => {
                    if t.control & TRB_IOC != 0 {
                        self.transfer_event(slot, 1, t.param, CC_SUCCESS, moved, true);
                    }
                    moved = 0;
                }
                TRB_NOOP => {
                    if t.control & TRB_IOC != 0 {
                        self.transfer_event(slot, 1, t.addr, CC_SUCCESS, 0, false);
                    }
                }
                _ => return self.fail(slot, 1, &t, CC_TRB, EP_ERROR),
            }
        }
    }

    /// Hand queued reports to armed interrupt-IN transfers.
    fn run_interrupt(&mut self, slot: usize) {
        const DCI: usize = 3;
        let port = self.slots[slot].port;
        if port == 0 || !self.running() {
            return;
        }
        for _ in 0..MAX_REPORTS {
            let Some(ep) = self.slots[slot].eps[DCI] else {
                return;
            };
            if ep.state != EP_RUNNING || self.devices[port - 1].reports.is_empty() {
                return;
            }
            // gather one complete TD
            let mut ring = ep.ring;
            let mut budget = MAX_TD * 2;
            let mut td: Vec<Trb> = Vec::new();
            loop {
                let Some(t) = ring.next(&self.mem, &mut budget) else {
                    return;
                };
                td.push(t);
                if t.control & TRB_CHAIN == 0 {
                    break;
                }
                if td.len() >= MAX_TD {
                    return self.fail(slot, DCI, &t, CC_TRB, EP_ERROR);
                }
            }
            if let Some(ep) = &mut self.slots[slot].eps[DCI] {
                ep.ring = ring;
            }
            if td.iter().all(|t| t.kind() == TRB_NOOP) {
                for t in td.iter().filter(|t| t.control & TRB_IOC != 0) {
                    self.transfer_event(slot, DCI, t.addr, CC_SUCCESS, 0, false);
                }
                continue;
            }
            let Some(report) = self.devices[port - 1].reports.pop_front() else {
                return;
            };
            let mut pos = 0usize;
            let mut cc = CC_SUCCESS;
            let mut reported = false;
            for t in &td {
                match t.kind() {
                    TRB_NORMAL => {
                        if cc == CC_SHORT {
                            continue; // the rest of a short TD is skipped
                        }
                        let len = t.len() as usize;
                        let n = len.min(report.len() - pos);
                        if t.control & TRB_IDT != 0
                            || self
                                .mem
                                .write_slice(&report[pos..pos + n], GuestAddress(t.param))
                                .is_err()
                        {
                            return self.fail(slot, DCI, t, CC_TRB, EP_ERROR);
                        }
                        pos += n;
                        if n < len {
                            cc = CC_SHORT;
                        }
                        if t.control & TRB_IOC != 0 || (cc == CC_SHORT && t.control & TRB_ISP != 0)
                        {
                            self.transfer_event(slot, DCI, t.addr, cc, (len - n) as u32, false);
                            reported = true;
                        }
                    }
                    TRB_EVENT_DATA => {
                        if t.control & TRB_IOC != 0 && !(reported && cc == CC_SHORT) {
                            self.transfer_event(slot, DCI, t.param, cc, pos as u32, true);
                        }
                    }
                    TRB_NOOP => {}
                    _ => return self.fail(slot, DCI, t, CC_TRB, EP_ERROR),
                }
            }
            self.sync_ep(slot, DCI);
        }
    }

    fn kick(&mut self, port: usize) {
        let slot =
            (1..=MAX_SLOTS).find(|&i| self.slots[i].enabled && self.slots[i].port == port + 1);
        if let Some(slot) = slot {
            self.run_interrupt(slot);
        }
    }

    /// Press or release the key with USB HID usage `usage`.
    pub fn key(&mut self, usage: u8, down: bool) {
        self.devices[0].key(usage, down);
        self.kick(0);
    }

    /// Release every pressed key and button.
    pub fn release_all(&mut self) {
        let d = &mut self.devices[0];
        if d.last.iter().any(|&b| b != 0) {
            d.push(vec![0; 8]);
            self.kick(0);
        }
        let d = &mut self.devices[1];
        if d.last[0] != 0 {
            let mut r = d.last.clone();
            r[0] = 0;
            r[5] = 0;
            d.push(r);
            self.kick(1);
        }
    }

    /// Move the pointer to `x`,`y` (`0..=0x7fff` across the screen). `buttons`: bit 0 left, bit 1
    /// right, bit 2 middle.
    pub fn pointer(&mut self, x: u16, y: u16, buttons: u8, wheel: i8) {
        self.devices[1].pointer(x, y, buttons, wheel);
        self.kick(1);
    }

    // --- registers ---

    fn read_reg(&self, off: u64) -> u32 {
        match off {
            0x00 => (0x0100 << 16) | OP_BASE as u32,
            0x04 => MAX_SLOTS as u32 | (1 << 8) | ((PORTS as u32) << 24),
            0x08 => 0x0f,
            0x10 => ((XECP_BASE as u32 / 4) << 16) | 1, // AC64
            0x14 => DB_BASE as u32,
            0x18 => RT_BASE as u32,
            0x40 => self.usbcmd,
            0x44 => self.usbsts,
            0x48 => 1, // 4 KiB pages
            0x54 => self.dnctrl,
            0x58 => u32::from(self.crr) << 3,
            0x70 => self.dcbaap as u32,
            0x74 => (self.dcbaap >> 32) as u32,
            0x78 => self.config,
            // one USB 2.0 protocol capability covering both ports
            0x500 => 0x0200_0002,
            0x504 => u32::from_le_bytes(*b"USB "),
            0x508 => 1 | ((PORTS as u32) << 8),
            IR0_BASE => self.iman,
            0x1024 => self.imod,
            0x1028 => self.erstsz,
            0x1030 => self.erstba as u32,
            0x1034 => (self.erstba >> 32) as u32,
            0x1038 => self.erdp as u32,
            0x103c => (self.erdp >> 32) as u32,
            o if (PORT_BASE..PORT_BASE + 16 * PORTS as u64).contains(&o) => {
                let p = ((o - PORT_BASE) / 16) as usize;
                if (o - PORT_BASE).is_multiple_of(16) {
                    self.portsc[p]
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    fn write_reg(&mut self, off: u64, v: u32) {
        match off {
            0x40 => self.write_usbcmd(v),
            0x44 => self.usbsts &= !(v & (STS_EINT | STS_PCD | 1 << 2 | 1 << 10)),
            0x54 => self.dnctrl = v & 0xffff,
            0x58 => {
                if self.crr {
                    if v & 6 != 0 {
                        self.crr = false;
                        self.event(self.cmd_ring.deq, CC_RING_STOPPED << 24, EV_COMMAND << 10);
                    }
                } else {
                    self.crcr = self.crcr & !0xffff_ffff | u64::from(v);
                    self.load_crcr();
                }
            }
            0x5c if !self.crr => {
                self.crcr = self.crcr & 0xffff_ffff | (u64::from(v) << 32);
                self.load_crcr();
            }
            0x70 => self.dcbaap = self.dcbaap & !0xffff_ffff | u64::from(v & !0x3f),
            0x74 => self.dcbaap = self.dcbaap & 0xffff_ffff | (u64::from(v) << 32),
            0x78 => self.config = v & 0xff,
            IR0_BASE => {
                if v & 1 != 0 {
                    self.iman &= !1;
                }
                let was = self.iman & 2;
                self.iman = self.iman & 1 | v & 2;
                if was == 0 && self.iman == 3 {
                    self.fire();
                }
            }
            0x1024 => self.imod = v,
            0x1028 => {
                self.erstsz = v & 0xffff;
                self.load_erst();
            }
            0x1030 => {
                self.erstba = self.erstba & !0xffff_ffff | u64::from(v & !0x3f);
                self.load_erst();
            }
            0x1034 => {
                self.erstba = self.erstba & 0xffff_ffff | (u64::from(v) << 32);
                self.load_erst();
            }
            0x1038 => {
                let ehb = self.erdp & 8 & !u64::from(v & 8);
                self.erdp = self.erdp & !0xffff_ffff | u64::from(v & !8) | ehb;
                if v & 8 != 0 {
                    self.recheck_events();
                }
            }
            0x103c => self.erdp = self.erdp & 0xffff_ffff | (u64::from(v) << 32),
            o if (PORT_BASE..PORT_BASE + 16 * PORTS as u64).contains(&o)
                && (o - PORT_BASE).is_multiple_of(16) =>
            {
                self.write_portsc(((o - PORT_BASE) / 16) as usize, v);
            }
            o if (DB_BASE..DB_BASE + 4 * (MAX_SLOTS as u64 + 1)).contains(&o) => {
                match ((o - DB_BASE) / 4) as usize {
                    0 => self.run_commands(),
                    slot => self.doorbell(slot, (v & 0xff) as usize),
                }
            }
            _ => {}
        }
    }

    /// Events that arrived while the handler was busy still need an interrupt.
    fn recheck_events(&mut self) {
        if self.er_size == 0 {
            return;
        }
        let deq = (self.erdp & !0xf).wrapping_sub(self.er_base) / 16;
        if deq < u64::from(self.er_size) && deq != u64::from(self.er_idx) {
            self.raise();
        }
    }

    fn load_crcr(&mut self) {
        self.cmd_ring = Ring {
            deq: self.crcr & !0x3f,
            cycle: self.crcr & 1 != 0,
        };
    }

    fn write_usbcmd(&mut self, v: u32) {
        if v & CMD_HCRST != 0 {
            self.reset();
            return;
        }
        let old = self.usbcmd;
        self.usbcmd = v & 0xf & !CMD_HCRST;
        if self.running() {
            self.usbsts &= !STS_HCH;
        } else {
            self.usbsts |= STS_HCH;
            self.crr = false;
        }
        if old & CMD_RS == 0 && self.running() {
            for p in 0..PORTS {
                if self.portsc[p] & PORT_CHANGES != 0 {
                    self.port_event(p);
                }
            }
        }
        if old & CMD_INTE == 0 && self.usbcmd & CMD_INTE != 0 && self.iman & 1 != 0 {
            self.fire();
        }
    }

    fn write_portsc(&mut self, p: usize, v: u32) {
        let mut s = self.portsc[p];
        s &= !(v & PORT_CHANGES);
        if v & PORT_PED != 0 {
            s &= !PORT_PED; // writing 1 disables the port
        }
        s = s & !(PORT_PP | PORT_WAKE) | v & (PORT_PP | PORT_WAKE);
        let mut changed = false;
        if v & PORT_PR != 0 && s & PORT_PP != 0 {
            s = s & !PORT_PLS | PORT_PED | PORT_PRC;
            self.devices[p].reset();
            changed = true;
        } else if v & PORT_LWS != 0 {
            let want = v & PORT_PLS;
            let was = s & PORT_PLS;
            match want >> 5 {
                0 if was != 0 => {
                    s = s & !PORT_PLS | PORT_PLC;
                    changed = true;
                }
                3 => s = s & !PORT_PLS | want,
                _ => {}
            }
        }
        self.portsc[p] = s;
        if changed {
            self.port_event(p);
        }
    }

    fn sync_msi(&self) {
        if self.cfg[MSI_CAP_OFF + 2] & 1 == 0 {
            return;
        }
        let Some(h) = self.msi_handle else {
            return;
        };
        let word =
            |o: usize| u32::from_le_bytes(self.cfg[MSI_CAP_OFF + o..][..4].try_into().unwrap());
        let addr = (u64::from(word(8)) << 32) | u64::from(word(4));
        let _ = self.msi_router.configure(h, addr, word(12) & 0xffff);
    }
}

impl PciDevice for Xhci {
    fn config_read(&self, offset: usize, data: &mut [u8]) {
        if (0x10..0x28).contains(&offset) {
            let v = self.bars.read_u32((offset - 0x10) / 4).to_le_bytes();
            for (i, b) in data.iter_mut().enumerate() {
                *b = v.get((offset - 0x10) % 4 + i).copied().unwrap_or(0);
            }
            return;
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b = self.cfg.get(offset + i).copied().unwrap_or(0);
        }
    }

    fn config_write(&mut self, offset: usize, data: &[u8]) {
        if (0x10..0x28).contains(&offset) && data.len() == 4 && offset.is_multiple_of(4) {
            let val = u32::from_le_bytes(data.try_into().unwrap());
            self.bars.write_u32((offset - 0x10) / 4, val);
            return;
        }
        let mut msi = false;
        for (i, &b) in data.iter().enumerate() {
            let idx = offset + i;
            if matches!(idx, 0x04..=0x05 | 0x0c..=0x0d | 0x3c | 0x61) {
                self.cfg[idx] = b;
            } else if idx == MSI_CAP_OFF + 2 {
                self.cfg[idx] = self.cfg[idx] & !1 | b & 1;
                msi = true;
            } else if (MSI_CAP_OFF + 4..MSI_CAP_OFF + 14).contains(&idx) {
                self.cfg[idx] = b;
                msi = true;
            }
        }
        if msi {
            self.sync_msi();
        }
    }

    fn active_bars(&self) -> Vec<(usize, u64, u64)> {
        if self.cfg[0x04] & 0x02 == 0 {
            return Vec::new();
        }
        self.bars.active_mmio()
    }

    fn bar_read(&self, _bar: usize, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            let o = offset + i as u64;
            *b = self.read_reg(o & !3).to_le_bytes()[(o & 3) as usize];
        }
    }

    fn bar_write(&mut self, _bar: usize, offset: u64, data: &[u8]) {
        // registers are 32-bit; 64-bit ones arrive as one or two dword writes
        if !offset.is_multiple_of(4) || !matches!(data.len(), 4 | 8) {
            return;
        }
        for (i, w) in data.as_chunks::<4>().0.iter().enumerate() {
            self.write_reg(offset + i as u64 * 4, u32::from_le_bytes(*w));
        }
    }
}

/// Host-side handle that types and points into a running VM.
#[derive(Clone)]
pub struct InputHandle(Arc<Mutex<Xhci>>);

impl InputHandle {
    pub(crate) fn new(x: Arc<Mutex<Xhci>>) -> Self {
        Self(x)
    }

    /// Press or release the key with USB HID usage `usage` (keyboard page).
    pub fn key(&self, usage: u8, down: bool) {
        self.0.lock().unwrap().key(usage, down);
    }

    /// Move the pointer (`0..=0x7fff` across the screen) with buttons (bit 0 left, 1 right,
    /// 2 middle) and wheel movement.
    pub fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
        self.0.lock().unwrap().pointer(x, y, buttons, wheel);
    }

    /// Release every pressed key and button.
    pub fn release_all(&self) {
        self.0.lock().unwrap().release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vm_memory::GuestMemoryMmap;

    #[derive(Default)]
    struct Msi(AtomicUsize);
    impl MsiRouter for Msi {
        fn allocate(&self) -> io::Result<u32> {
            Ok(7)
        }
        fn configure(&self, _: u32, _: u64, _: u32) -> io::Result<()> {
            Ok(())
        }
        fn trigger(&self, _: u32) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct NoIrq;
    impl crate::irq::IrqLine for NoIrq {
        fn pulse(&self) {}
    }

    const DCBAA: u64 = 0x1000;
    const CMDS: u64 = 0x2000;
    const ERST: u64 = 0x3000;
    const EVTS: u64 = 0x4000;
    const OUT: u64 = 0x6000;
    const INPUT: u64 = 0x7000;
    const EP0: u64 = 0x8000;
    const EP1: u64 = 0x9000;
    const BUF: u64 = 0xa000;

    struct Rig {
        x: Xhci,
        mem: GuestMem,
        msi: Arc<Msi>,
        cmd: u64,
        ep0: u64,
        ev: u64,
    }

    impl Rig {
        fn new() -> Self {
            let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
            let msi = Arc::new(Msi::default());
            let mut x = Xhci::new(mem.clone(), 0x8000_0000, 18, Arc::new(NoIrq), msi.clone());
            x.config_write(0x82, &1u16.to_le_bytes());
            let mut r = Self {
                x,
                mem,
                msi,
                cmd: CMDS,
                ep0: EP0,
                ev: EVTS,
            };
            r.w64(ERST, EVTS);
            r.w32(ERST + 8, 64);
            r.w64(DCBAA + 8, OUT);
            r.reg(0x78, 8);
            r.reg64(0x70, DCBAA);
            r.reg64(0x58, CMDS | 1);
            r.reg(0x1028, 1);
            r.reg64(0x1038, EVTS);
            r.reg64(0x1030, ERST);
            r.reg(0x1020, 2);
            r.reg(0x40, CMD_RS | CMD_INTE);
            r
        }
        fn w32(&self, a: u64, v: u32) {
            self.mem
                .write_slice(&v.to_le_bytes(), GuestAddress(a))
                .unwrap();
        }
        fn w64(&self, a: u64, v: u64) {
            self.mem
                .write_slice(&v.to_le_bytes(), GuestAddress(a))
                .unwrap();
        }
        fn r32(&self, a: u64) -> u32 {
            let mut b = [0; 4];
            self.mem.read_slice(&mut b, GuestAddress(a)).unwrap();
            u32::from_le_bytes(b)
        }
        fn bytes(&self, a: u64, n: usize) -> Vec<u8> {
            let mut b = vec![0; n];
            self.mem.read_slice(&mut b, GuestAddress(a)).unwrap();
            b
        }
        fn reg(&mut self, o: u64, v: u32) {
            self.x.bar_write(0, o, &v.to_le_bytes());
        }
        fn reg64(&mut self, o: u64, v: u64) {
            self.x.bar_write(0, o, &v.to_le_bytes());
        }
        fn trb(&self, at: u64, param: u64, status: u32, control: u32) {
            self.w64(at, param);
            self.w32(at + 8, status);
            self.w32(at + 12, control | TRB_CYCLE);
        }
        /// Next event as `(kind, code, param, control, length)`.
        fn event(&mut self) -> Option<(u32, u32, u64, u32, u32)> {
            let c = self.r32(self.ev + 12);
            if c & 1 == 0 {
                return None;
            }
            let p = u64::from(self.r32(self.ev)) | (u64::from(self.r32(self.ev + 4)) << 32);
            let s = self.r32(self.ev + 8);
            self.ev += 16;
            self.reg64(0x1038, self.ev | 8);
            Some(((c >> 10) & 0x3f, s >> 24, p, c, s & 0xff_ffff))
        }
        fn drain(&mut self) {
            while self.event().is_some() {}
        }
        fn command(&mut self, param: u64, control: u32) -> (u32, u32) {
            self.trb(self.cmd, param, 0, control);
            self.cmd += 16;
            self.reg(DB_BASE, 0);
            loop {
                let (k, cc, _, c, _) = self.event().expect("command completion");
                if k == EV_COMMAND {
                    return (cc, c >> 24);
                }
            }
        }
        fn enumerate(&mut self, port: u32) {
            self.drain();
            assert_eq!(self.command(0, CMD_ENABLE_SLOT << 10), (CC_SUCCESS, 1));
            self.w32(INPUT + 4, 3);
            self.w32(INPUT + 32, (1 << 20) | (1 << 27));
            self.w32(INPUT + 36, port << 16);
            self.w64(INPUT + 64 + 8, EP0 | 1);
            assert_eq!(
                self.command(INPUT, (CMD_ADDRESS << 10) | (1 << 24)).0,
                CC_SUCCESS
            );
            assert_eq!(self.r32(OUT + 12), (2 << 27) | 1);
        }
        fn configure_ep(&mut self) {
            self.w32(INPUT + 4, 1 | (1 << 3));
            self.w32(INPUT + 32, (1 << 20) | (3 << 27));
            self.w64(INPUT + 32 * 4 + 8, EP1 | 1);
            assert_eq!(
                self.command(INPUT, (CMD_CONFIGURE << 10) | (1 << 24)).0,
                CC_SUCCESS
            );
            assert_eq!(self.r32(OUT + 12) >> 27, 3);
        }
        fn control_in(&mut self, setup: [u8; 8]) -> (u32, Vec<u8>) {
            let want = u32::from(u16::from_le_bytes([setup[6], setup[7]]));
            self.trb(
                self.ep0,
                u64::from_le_bytes(setup),
                8,
                (TRB_SETUP << 10) | TRB_IDT,
            );
            self.trb(
                self.ep0 + 16,
                BUF,
                want,
                (TRB_DATA << 10) | TRB_ISP | (1 << 16),
            );
            self.trb(self.ep0 + 32, 0, 0, (TRB_STATUS << 10) | TRB_IOC);
            self.ep0 += 48;
            self.reg(DB_BASE + 4, 1);
            let mut short = 0;
            loop {
                let (k, cc, _, _, len) = self.event().expect("transfer event");
                assert_eq!(k, EV_TRANSFER);
                match cc {
                    CC_SHORT => short = len,
                    _ => return (cc, self.bytes(BUF, (want - short) as usize)),
                }
            }
        }
    }

    #[test]
    fn enumerates_the_keyboard_and_reads_descriptors() {
        let mut r = Rig::new();
        r.enumerate(1);
        let (cc, d) = r.control_in([0x80, 6, 0, 1, 0, 0, 18, 0]);
        assert_eq!((cc, d.len(), d[0], d[7]), (CC_SUCCESS, 18, 18, 8));
        let (cc, d) = r.control_in([0x80, 6, 0, 2, 0, 0, 255, 0]);
        assert_eq!((cc, d.len()), (CC_SUCCESS, 34));
        assert_eq!(usize::from(d[2]), d.len());
        let (cc, d) = r.control_in([0x81, 6, 0, 0x22, 0, 0, 65, 0]);
        assert_eq!((cc, d.as_slice()), (CC_SUCCESS, KEYBOARD_REPORT));
        assert!(r.msi.0.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn unknown_requests_stall_and_recover() {
        let mut r = Rig::new();
        r.enumerate(2);
        assert_eq!(r.control_in([0x80, 6, 0, 0x0f, 0, 0, 5, 0]).0, CC_STALL);
        assert_eq!(r.r32(OUT + 32) & 7, EP_HALTED);
        let ep = (1 << 24) | (1 << 16);
        assert_eq!(r.command(0, (CMD_RESET_EP << 10) | ep).0, CC_SUCCESS);
        let deq = r.ep0 | 1;
        assert_eq!(r.command(deq, (CMD_SET_DEQ << 10) | ep).0, CC_SUCCESS);
        assert_eq!(r.control_in([0x80, 6, 0, 1, 0, 0, 8, 0]).0, CC_SUCCESS);
    }

    #[test]
    fn keys_arrive_when_the_guest_arms_a_transfer() {
        let mut r = Rig::new();
        r.enumerate(1);
        r.configure_ep();
        r.x.key(0xe1, true);
        r.x.key(0x04, true);
        assert!(r.event().is_none(), "nothing armed yet");
        for i in 0..2u64 {
            r.trb(EP1 + i * 16, BUF + i * 8, 8, (TRB_NORMAL << 10) | TRB_IOC);
        }
        r.reg(DB_BASE + 4, 3);
        assert_eq!(r.event().unwrap().1, CC_SUCCESS);
        assert_eq!(r.event().unwrap().1, CC_SUCCESS);
        assert_eq!(r.bytes(BUF, 8), [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(r.bytes(BUF + 8, 8), [2, 0, 4, 0, 0, 0, 0, 0]);
        // armed first, key later
        r.trb(EP1 + 32, BUF, 8, (TRB_NORMAL << 10) | TRB_IOC);
        r.reg(DB_BASE + 4, 3);
        r.x.release_all();
        assert_eq!(r.event().unwrap().1, CC_SUCCESS);
        assert_eq!(r.bytes(BUF, 8), [0; 8]);
    }

    #[test]
    fn tablet_reports_are_short_packets_with_event_data() {
        let mut r = Rig::new();
        r.enumerate(2);
        r.configure_ep();
        r.trb(EP1, BUF, 8, (TRB_NORMAL << 10) | TRB_CHAIN);
        r.trb(EP1 + 16, 0xdead_beef, 0, (TRB_EVENT_DATA << 10) | TRB_IOC);
        r.reg(DB_BASE + 4, 3);
        r.x.pointer(0x1234, 0x7fff, 1, 0);
        let (k, cc, param, control, len) = r.event().unwrap();
        assert_eq!((k, cc, param, len), (EV_TRANSFER, CC_SHORT, 0xdead_beef, 6));
        assert_ne!(control & 4, 0);
        assert_eq!(r.bytes(BUF, 6), [1, 0x34, 0x12, 0xff, 0x7f, 0]);
    }

    #[test]
    fn unread_motion_coalesces_but_clicks_survive() {
        let mut d = Device::new(Kind::Tablet);
        for i in 0..500 {
            d.pointer(i, i, 0, 0);
        }
        d.pointer(499, 499, 1, 0);
        d.pointer(499, 499, 0, 0);
        assert!(d.reports.len() < 10, "{}", d.reports.len());
        let buttons: Vec<u8> = d.reports.iter().map(|r| r[0]).collect();
        assert!(buttons.ends_with(&[1, 0]));
    }

    #[test]
    fn stopping_an_armed_endpoint_reports_it() {
        let mut r = Rig::new();
        r.enumerate(1);
        r.configure_ep();
        r.trb(EP1, BUF, 8, (TRB_NORMAL << 10) | TRB_IOC);
        r.reg(DB_BASE + 4, 3);
        r.trb(r.cmd, 0, 0, (CMD_STOP_EP << 10) | (1 << 24) | (3 << 16));
        r.reg(DB_BASE, 0);
        let (k, cc, p, ..) = r.event().unwrap();
        assert_eq!((k, cc, p), (EV_TRANSFER, CC_STOPPED, EP1));
        assert_eq!(r.event().unwrap().0, EV_COMMAND);
        assert_eq!(r.r32(OUT + 32 * 3) & 7, EP_STOPPED);
    }

    #[test]
    fn hostile_rings_and_addresses_do_not_hang_or_panic() {
        // a link TRB that points at itself
        let mut r = Rig::new();
        r.drain();
        r.trb(CMDS, CMDS, 0, TRB_LINK << 10);
        r.reg(DB_BASE, 0);

        // rings, contexts and the event ring outside RAM, including the top of the address space
        for bad in [!0xf, 1 << 40, 0xffff_ffff_ffff_ffc0] {
            let mut r = Rig::new();
            r.enumerate(1);
            r.w64(DCBAA + 8, bad);
            r.trb(r.cmd, bad, 0, (CMD_CONFIGURE << 10) | (1 << 24));
            r.trb(r.cmd + 16, bad, 0, (CMD_ADDRESS << 10) | (1 << 24));
            r.trb(r.cmd + 32, bad, 0, (CMD_EVALUATE << 10) | (1 << 24));
            r.reg(DB_BASE, 0);
            r.trb(EP0, bad, 8, (TRB_SETUP << 10) | TRB_IDT);
            r.trb(EP0 + 16, bad, 0x1_ffff, TRB_DATA << 10);
            r.reg(DB_BASE + 4, 1);
            r.reg64(0x58, bad | 1);
            r.reg64(0x70, bad);
            r.reg64(0x1030, bad);
            r.reg64(0x1038, bad);
            r.reg(DB_BASE, 0);
            r.x.key(4, true);
        }

        // every slot, endpoint and command number
        let mut r = Rig::new();
        r.enumerate(1);
        for kind in 0..64u32 {
            for target in [0u32, 1, 8, 9, 255] {
                for ep in [0u32, 1, 2, 31] {
                    r.trb(r.cmd, INPUT, 0, (kind << 10) | (target << 24) | (ep << 16));
                    r.reg(DB_BASE, 0);
                }
            }
        }
        for off in (0..XHCI_BAR0_SIZE).step_by(4) {
            r.reg(off, 0xffff_ffff);
            let mut b = [0; 8];
            r.x.bar_read(0, off, &mut b);
        }

        // an unfinished chain of maximum length
        let mut r = Rig::new();
        r.enumerate(1);
        r.configure_ep();
        for i in 0..200 {
            r.trb(EP1 + i * 16, BUF, 8, (TRB_NORMAL << 10) | TRB_CHAIN);
        }
        r.x.key(4, true);
        r.reg(DB_BASE + 4, 3);
        assert_eq!(r.r32(OUT + 32 * 3) & 7, EP_ERROR);
    }

    #[test]
    fn full_event_ring_drops_events() {
        let mut r = Rig::new();
        r.drain();
        for i in 0..200u64 {
            r.trb(CMDS + 16 * i, 0, 0, CMD_NOOP << 10);
        }
        r.reg(DB_BASE, 0);
        assert!(r.x.er_idx < 64);
    }

    #[test]
    fn port_reset_enables_the_port_and_posts_a_change() {
        let mut r = Rig::new();
        r.drain();
        r.reg(PORT_BASE, PORT_PP | PORT_PR | PORT_CSC);
        let (k, _, p, ..) = r.event().unwrap();
        assert_eq!((k, p >> 24), (EV_PORT, 1));
        let s = r.x.portsc[0];
        assert_eq!(s & (PORT_PED | PORT_PRC | PORT_CSC), PORT_PED | PORT_PRC);
        assert_eq!(s & PORT_PLS, 0);
    }
}
