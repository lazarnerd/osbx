# Windows Base-Image Bootstrapper: Specification

Status: **reviewed, implementation in progress.** Section 9 records the decisions.

osbx cannot ship Windows images, so each user builds a base template on their own machine. This
covers three ways to do that:

1. **Unattended:** osbx downloads an official ISO, or takes yours, and installs it from a bundled or
   custom answer file.
2. **Interactive:** any bootable Windows installer ISO, driven by hand in a browser through noVNC.
3. **Existing disk:** `osbx windows import`, already implemented.

All three end in the same kind of template: `$OSBX_HOME/templates/<name>.{json,qcow2,vars.fd}`.

## 1. Starting point

| Piece | Today |
|---|---|
| Unattended install (`build-base`) | Works for `core`, `desktop` and `win11` profiles. `--iso` and `--virtio-win` are mandatory and the answer file is generated in code. |
| Display | Bochs VBE framebuffer, 32-bit, 1280×800 under OVMF and Windows Setup. Only readable through a PPM debug dump. |
| Keyboard and pointer | **None.** The UEFI machine has no input device. Only the serial port accepts input. |
| Boot with no virtio drivers | Works. SATA disk and CD-ROMs on AHCI, then the agent installs the drivers (from `import`). |
| Agent setup after install | Works, in `import` (`finish_setup`, then a verification boot). |
| Overwrite protection | Missing in `build-base`: reusing a name replaces the disk under any sandbox layered on it. |

The new work is input devices, a screen server, downloads, and answer files as data. Interactive
install reuses the second half of `import`.

## 2. Commands

```
osbx windows build-base --name NAME
    [--source SOURCE | --iso FILE | --iso-url URL [--iso-sha256 HEX]]
    [--template NAME | --autounattend FILE] [--set KEY=VALUE]...
    [--accept-eula] [--view]

osbx windows install --name NAME --iso FILE
    [--disk-gib N] [--vtpm] [--ahci] [--mem MIB] [--cpus N] [--port PORT] [--allow-networking]

osbx windows sources                         list downloadable ISOs and their cache state
osbx windows fetch SOURCE [--accept-eula]    download only
osbx windows answer-files [list | show NAME]
```

- Existing `build-base` flags keep working. `--profile` selects the matching bundled template.
- `--virtio-win` becomes optional. The lookup order is the flag, `OSBX_VIRTIO_WIN`, the assets
  directory, `$OSBX_HOME/guest`, then download.
- `--view` serves the screen read-only during an unattended build, for diagnosing a stuck Setup.
- Both commands refuse an existing template name without `--force`, and always refuse while
  sandboxes or other templates depend on it (`check_replaceable`).

## 3. Interactive install

### 3.1 User flow

1. `osbx windows install --name my-win --iso custom.iso` prints a URL such as
   `http://127.0.0.1:6080/#token=…`.
2. The browser shows the VM. The user goes through Setup and OOBE.
3. A second CD, `OSBX_SETUP`, holds `setup.cmd`, `osbx-agent.exe` and the optional WinFsp MSI. The
   user opens it in Explorer, or a command prompt on Core, and runs `setup.cmd` as administrator.
   That registers the agent.
4. The agent installs the virtio drivers from the attached virtio-win CD and connects.
5. The host takes over: final settings, clean shutdown, verification boot, template saved. The page
   shows this progress and then "done".

### 3.2 Boot and disk

- The disk is AHCI, so a custom ISO needs no virtio drivers in WinPE. The verification boot moves
  it to virtio-blk and falls back to AHCI, as in `import`.
- The "Press any key to boot from CD" prompt gets an automatic key on the first boot only. Later
  boots start from disk. The installer ISO stays attached but is not booted again.
- Reboots are unlimited, since custom installers may reboot many times. There is no overall timeout.
- A guest shutdown before the agent connects keeps the disk. Running `install --name my-win` again
  resumes it, and `--restart` discards it. Ctrl-C behaves the same way.
- Network egress is denied unless `--allow-networking` is given. osbx guests have no network card:
  egress goes through the agent's proxy, so the flag takes effect once the agent is connected. It
  cannot give Windows Setup or OOBE itself a network.

### 3.3 Input: xHCI with a USB keyboard and tablet

| Option | For | Against |
|---|---|---|
| **xHCI + USB HID keyboard and tablet (proposed)** | Inbox drivers in OVMF, WinPE and Windows. The tablet reports absolute positions, which match a VNC pointer. | Largest device to write, estimated at 1,200–1,500 lines. |
| PS/2 (i8042) | Small, estimated at 300 lines. Inbox everywhere. | Relative mouse: the guest cursor drifts away from the browser cursor. |
| virtio-input | Small. Reuses the virtio transport. | Needs a driver that an arbitrary ISO does not have during Setup. |

The xHCI model is deliberately narrow: one interrupter, two fixed ports, control and interrupt-IN
endpoints, MSI through the existing `MsiRouter`, and no streams or isochronous transfers. It is
attached only for `install`, never to ordinary sandboxes or unattended builds, so it adds no attack
surface there.

**Gate: passed on Linux/KVM (2026-11-30).** With `crates/osbx-vmm/src/pci/xhci.rs` attached, the OVMF
shell took typed commands. Server 2025 Setup took keyboard shortcuts and clicks, and the cursor
matched the requested pixel. An installed Server 2025 Core took Ctrl-Alt-Del and pointer movement.
Windows 11 and Windows hosts (WHP) are not tested yet.

### 3.4 Screen server

- A small HTTP/1.1 server inside the `osbx` process serves the page and one WebSocket carrying RFB
  3.8. No VNC TCP port is opened, so there is no external VNC client in the first version.
- A diff against the previous frame sends only changed 16×16 tiles, at up to 15 frames per second.
  Encodings are Raw and ZRLE, both in pure Rust.
- Mode changes are reported with the DesktopSize pseudo-encoding.
- Keyboard input uses the QEMU extended key event, which carries scancodes. The guest's own layout
  therefore applies and non-US keyboards work. Keysyms are the fallback.
- The page has Ctrl-Alt-Del and "type clipboard text" buttons, plus setup instructions and progress.
- Several viewers may connect. They share one screen and all have input, except under `--view`.

### 3.5 Access control

The screen gives full control of the VM, so:

- It binds to `127.0.0.1` only. Remote use goes through an SSH tunnel. There is no bind option in the
  first version.
- A random 128-bit token is required to open the WebSocket. It sits in the URL fragment, so it
  does not reach server logs, and the page sends it as the first WebSocket message.
- `Host` and `Origin` must match the printed address, which blocks DNS rebinding and other sites.
- A strict CSP applies and everything is served locally, with no CDN.

### 3.6 noVNC packaging

The `@novnc/novnc` 1.7.0 package is about 630 KB unpacked and MPL-2.0. MPL is file-level copyleft, so
unmodified files can ship beside Apache-2.0 code if their license and source stay available. The
proposal is to vendor the unmodified `core/` and `vendor/` files in `third_party/novnc` with the
license texts and a provenance note, embed them in the binary, and keep osbx's own page separate.

## 4. ISO sources

Implemented in `crates/osbx-cli/src/winiso.rs`, except the items marked *not yet*.

### 4.1 Built-in sources

| Source | Edition | Size | Evaluation term |
|---|---|---|---|
| `win11` (recommended) | Windows 11 Pro 25H2, from the retail multi-edition ISO, en-US | 7.74 GB | None |
| `win11-latest` | Windows 11 Pro, newest build on Microsoft's download page, en-US | about 9 GB | None |
| `win11-enterprise` | Windows 11 Enterprise 25H2 Evaluation | 7.09 GB | 90 days |
| `server-2025` | Server 2025 Evaluation (Core or Desktop) | 8.15 GB | 180 days |

The pinned sources answered a plain request with no session on 2026-11-30 and accept range requests, so
downloads can resume. For them osbx uses Microsoft's direct CDN URLs and pins each URL, size and SHA-256. All
three hashes were confirmed by hashing a complete file; they also match the ones dockur/windows pins.

**Install key.** Like dockur/windows, `win11` and `win11-latest` install with the key Microsoft publishes for installing
Pro without a license, and `SkipAutoActivation`. It selects the edition; it is not a license and does
not activate Windows. The result has no time limit, but is unactivated (watermark, no
personalization). Using Windows needs a license, which is up to the user; `--product-key` takes their
own. The key is left out when `--image-index` picks another edition, and for the evaluation sources,
which must activate online. osbx does not extend or bypass evaluation periods. (dockur/windows also
installs Server and Enterprise from evaluation ISOs, and falls back to third-party mirrors; osbx does
not use mirrors.) For an unexpiring Server, use a non-evaluation ISO with `--iso`.

**`win11` and `win11-latest`.** `win11` is one build in one language, and Microsoft may remove the URL.
`win11-latest` (`crates/osbx-cli/src/mslink.rs`) asks Microsoft's download page for a link that works
for a day, as dockur/windows and Fido do: it registers a session, answers the page's session check, and
asks for the English ISO. The SHA-256 comes from the table on the same page. osbx identifies itself as
`osbx`, retries only failed connections, and reports a refusal ("Sentinel") with the alternatives. The
flow is undocumented and may break at any time, so `win11` stays the recommended source. Other
languages go through `--iso`; the answer file assumes an en-US image.

### 4.2 Download behavior

- Cache: `$OSBX_HOME/iso-cache/<sha256>.iso`. Download to a `.part` file, resume with Range, verify
  the hash, then rename. A mismatch deletes the file and fails.
- If Microsoft replaces the file behind a link, the hash check fails. The error says so and suggests
  `--iso` or updating osbx.
- Free space is checked before the transfer: the rest of the ISO plus 1 GB. Checking for the VM disk as
  well: *not yet*.
- Nothing downloads without the EULA being accepted, interactively or with `--accept-eula`. osbx
  prints the terms link and does not claim to have accepted on the user's behalf.
- `--iso-url` accepts any HTTPS URL. Without `--iso-sha256` it prints the computed hash and a warning.
- virtio-win is pinned to a specific version and SHA-256 (0.1.302) from the fedorapeople archive.
  Upstream publishes no hash for the ISO, so the pin comes from two downloads that agreed.

### 4.3 Evaluation limits users will hit

Evaluation Server must activate online within 10 days or it starts shutting down, and sandboxes deny
network access by default. After its term, an evaluation shuts itself down about every hour.
`build-base` says so before it starts. The template metadata records the source and the evaluation days;
`osbx create` warning near expiry is *not yet* done. Activation traffic stays blocked unless the user allows it.

## 5. Answer files

### 5.1 Templates

Bundled files, visible through `answer-files show`:

| Template | For | Sets up |
|---|---|---|
| `server-core` | Server 2022/2025 | Headless, smallest |
| `server-desktop` | Server 2022/2025 | Desktop, RDP, auto-logon |
| `win11` | Windows 11 Pro/Enterprise | Desktop, RDP, local account, hardware-check bypass when needed |
| `win11-minimal` | Windows 11 Pro/Enterprise | As `win11`, with consumer apps and background services off |

Templates are XML with `{{name}}` placeholders. `--set` overrides: `locale`, `keyboard`, `timezone`,
`computer_name`, `admin_password`, `agent_password`, `image_name`, `image_index`, `product_key`,
`disk_gib`. Unknown keys are errors. Values are XML-escaped.

Today's passwords are fixed in the source. They become random per build, saved to the template's
metadata with owner-only permissions, unless set. RDP users read them from there.

### 5.2 Edition selection

`--image-index` defaults are guesses today. osbx will read the edition list from the XML block in
`install.wim` or `install.esd` and choose by name. An ambiguous choice lists the editions and stops.
Reading that XML needs no WIM library: it sits uncompressed at an offset given in the header.

### 5.3 Bring your own

`--autounattend FILE` uses the file unchanged except for what osbx needs. Setup has several ways to
merge files, so instead of editing the user's XML by default, osbx puts its steps on the seed CD and
requires one hook in the file:

```xml
<SynchronousCommand wcm:action="add">
  <Order>1</Order>
  <CommandLine>cmd /c for %d in (D E F G H) do if exist %d:\setup_osbx.cmd call %d:\setup_osbx.cmd %d</CommandLine>
</SynchronousCommand>
```

- If `setup_osbx.cmd` does not appear in the file, osbx stops and prints the snippet.
  `--inject` adds it to `FirstLogonCommands`, preserving the rest of the file.
- osbx also checks for valid XML, the `windowsPE` pass, and a disk configuration that targets disk 0.
  These are warnings, since a custom file may do it differently.
- Without virtio drivers in the file's WinPE section, use `--ahci`. The disk is then SATA during the
  install and moves to virtio-blk at the verification boot.
- Extra files go on the seed CD with `--extra-file SRC[:NAME]`.

### 5.4 Finishing

The current setup script contains driver install steps for a few OS versions. It shrinks to
registering the agent, and the host-side `finish_setup` from `import` does the rest, so all three
paths produce the same template. Unattended builds gain the verification boot, which today's do not
have.

## 6. Failure handling

| Situation | Behavior |
|---|---|
| Setup shows an error dialog (unattended) | No progress for 15 minutes: save a PNG of the screen, print its path, keep the work directory. `--view` shows it live. |
| Agent never connects | Same, plus the likely causes from `import`. |
| Host runs out of disk | Checked up front. Mid-install failure keeps the work directory. |
| Build interrupted | `install` resumes. `build-base` starts over, keeping the cached ISO. |

## 7. Testing

- **Unit:** RFB encode/decode against recorded frames, xHCI ring and descriptor handling, answer-file
  rendering and escaping, WIM XML parsing, hook detection, resume and hash logic against a local
  server.
- **Security:** wrong or missing token, foreign `Origin`, `Host` mismatch, oversized frames and
  malformed RFB messages. The xHCI model gets hostile-guest tests, such as bad ring pointers and loops.
- **Live (KVM):** unattended Server Core; unattended Windows 11 from the retail and evaluation ISOs; a custom answer
  file with and without `--inject`; and an interactive install scripted through a test RFB client
  that types and clicks through Setup. A real browser pass is done by hand before release.
- **Windows hosts (WHP):** the screen server and downloads are portable. Installs there need a manual
  run before release.

## 8. Order of work

1. xHCI spike and gate (3.3).
2. Screen server and noVNC, shown on `build-base --view`. Useful on its own.
3. `osbx windows install`, reusing `import` finishing.
4. Answer files as data, edition selection, bring-your-own.
5. Sources, downloads, cache.
6. The `build-base` overwrite guard, verification boot and docs.

Each step is a separate pull request. Steps 4 and 5 do not depend on 1–3 and can go first.

## 9. Decisions

1. **Retail Windows 11 download:** the pinned en-US build is included; `--iso` covers other languages
   and builds. Microsoft's download flow was first left out, then added as `win11-latest`; third-party mirrors
   are not used.
2. **Input device:** xHCI with a USB keyboard and tablet. PS/2 only if the spike fails.
3. **noVNC:** embedded in the binary under MPL-2.0 for now; may be revisited.
4. **Screen access:** localhost only, SSH tunnels for remote use.
5. **Network during interactive installs:** blocked, with an `--allow-networking` flag.
6. **Passwords:** random per build.
