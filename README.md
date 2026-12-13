# Linux USB Telemetry & Security Enforcement Suite (`usb_logger`)

An enterprise-grade Linux kernel module, userspace telemetry daemon, and operator CLI for real-time USB bus auditing, hardware descriptor enrichment, BadUSB anomaly detection, and kernel-enforced device authorization.

## Architecture

```text
+-----------------------------------------------------------------------------------+
|                                   KERNEL SPACE                                    |
|                                                                                   |
|  [USB Core Notifier] ---> [Interface & BadUSB Inspector] ---> [Policy Engine]     |
|   (ADD/REMOVE/BUS)         (bInterfaceClass / HID / MSC)       (usb_deauthorize)  |
|                                      |                                            |
|                                      v                                            |
|                        [String Descriptor Sanitizer]                              |
|                                      |                                            |
|                                      v                                            |
|               [Per-Client Lock-Protected kfifo Ring Buffers]                      |
+--------------------------------------+--------------------------------------------+
                                       |
                        /dev/usblogger (chrdev + ioctl)
                        /sys/class/usblogger/usblogger0/
                                       |
+--------------------------------------+--------------------------------------------+
|                                    USER SPACE                                     |
|                                                                                   |
|  +-----------------------------------+    +------------------------------------+  |
|  | usbloggerd (Hardened systemd)     |    | usbloggerctl (Operator CLI)        |  |
|  | - epoll + signalfd event loop     |    | - live [--json]                    |  |
|  | - usb.ids vendor/product resolver |    | - history [--vid-pid] [--blocked]  |  |
|  | - Atomic rotating JSONL sink      |    | - policy <mode|add|remove|list>    |  |
|  | - syslog / journald integration   |    | - status                           |  |
|  | - Non-blocking on_alert.sh hook   |    +------------------------------------+  |
|  +-----------------------------------+                                            |
+-----------------------------------------------------------------------------------+
```

## Security Threat Model & Mitigations

| Threat Vector | Mechanism | Suite Mitigation |
| :--- | :--- | :--- |
| **BadUSB / Keystroke Injection** | Flash drives or vendor devices impersonating a USB HID Boot Keyboard (`bInterfaceClass=0x03`, `bInterfaceProtocol=0x01`) alongside storage or vendor interfaces. | Composite descriptor inspection flags `USBLOGGER_FLAG_BADUSB_ANOMALY`; `hid_guard` mode automatically deauthorizes unapproved HID keyboards via `usb_deauthorize_device()`. |
| **Unauthorized Data Exfiltration** | Physical connection of rogue USB Mass Storage (`bInterfaceClass=0x08`) drives to servers or workstations. | `block_storage` mode immediately deauthorizes storage devices before block/filesystem drivers bind, while permitting serial-pinned corporate drives. |
| **Rogue Peripheral Attachment** | Unknown USB devices connected to unattended hosts or kiosks. | `allowlist` mode enforces a strict kernel-resident `VID:PID` (and optional `SERIAL`) allowlist, excluding host controller root hubs. |
| **Descriptor Log Injection** | Malicious USB string descriptors (`iManufacturer`, `iProduct`, `iSerialNumber`) containing ANSI escapes, newlines, or control bytes. | Kernel-space sanitization strips/replaces control bytes (`< 0x20`, `>= 0x7f`) prior to ring-buffer enqueueing; `usbloggerd` applies strict RFC 8259 JSON escaping. |
| **Privilege Escalation / Daemon Compromise** | Exploitation of userspace log parsers or alert scripts. | Zero kernel-space VFS I/O; `usbloggerd` runs under `systemd` sandboxing (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`); alert scripts execute via `execve` without shell expansion. |

## Prerequisites

- Linux kernel `6.x+` with matching kernel headers (`linux-headers-$(uname -r)` or `kernel-devel`)
- `gcc`, `make`, and optionally `dkms`
- System `hwdata` / `usbutils` package providing `/usr/share/hwdata/usb.ids` or `/usr/share/misc/usb.ids`

## Installation

### Option A: DKMS Installation (Recommended for Production)

Automatically rebuilds `usb_logger.ko` across kernel upgrades:

```bash
sudo make dkms-install
sudo modprobe usb_logger
sudo systemctl enable --now usbloggerd.service
```

### Option B: Standard Build & Install

```bash
make
sudo make install
sudo modprobe usb_logger
sudo systemctl enable --now usbloggerd.service
```

### Uninstallation

```bash
# If installed via DKMS:
sudo make dkms-uninstall

# If installed via standard make install:
sudo make uninstall
```

## Configuration (`/etc/usblogger/usblogger.conf`)

Edit `/etc/usblogger/usblogger.conf` and reload live without dropping events using `sudo systemctl reload usbloggerd`:

```ini
mode = allowlist
log_path = /var/log/usblogger/events.jsonl
max_size_mb = 50
max_backups = 5
alert_script = /etc/usblogger/on_alert.sh
usb_ids_path = /usr/share/hwdata/usb.ids

# Allow specific VID:PID or pin to an exact hardware serial number
allow = 1d6b:0002
allow = 1d6b:0003
allow = 1050:0407:0012345678
```

### Runtime Sysfs Inspection

The kernel module exposes live state under `/sys/class/usblogger/usblogger0/`:

- `mode`: Read or write the active enforcement policy (`audit`, `allowlist`, `block_storage`, `hid_guard`).
- `stats`: Key-value telemetry counters (`total_events`, `dropped_events`, `blocked_events`, `flagged_events`, `active_clients`).
- `dropped_events`: Monotonic counter of dropped ring-buffer frames.
- `allowlist`: Currently loaded in-kernel `VID:PID[:SERIAL]` rules.

## Operator CLI (`usbloggerctl`)

Members of the `usblogger` system group (`sudo usermod -aG usblogger <user>`) can query `/dev/usblogger` without root privileges; policy mutations require `CAP_SYS_ADMIN` (`sudo`).

```bash
# Check kernel module, daemon, kfifo ring utilization, and counters
usbloggerctl status

# Stream colorized real-time USB events and interface class breakdowns
usbloggerctl live

# Stream raw NDJSON events for SIEM ingestion
usbloggerctl live --json

# Query recent historical events from /var/log/usblogger/events.jsonl
usbloggerctl history --limit 20

# Filter history for blocked devices or BadUSB anomalies
usbloggerctl history --blocked-only

# Filter history by Vendor:Product ID
usbloggerctl history --vid-pid 0781:5581

# Inspect or switch enforcement modes dynamically
usbloggerctl policy mode
sudo usbloggerctl policy mode block_storage

# Manage in-kernel allowlist entries at runtime
sudo usbloggerctl policy add 0781:5581 4C530001231120115142
sudo usbloggerctl policy remove 0781:5581 4C530001231120115142
usbloggerctl policy list
```

## License

Licensed under the **GNU General Public License v2.0 (GPL-2.0)**. See [LICENSE](LICENSE) for full terms.
