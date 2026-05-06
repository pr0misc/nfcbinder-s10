# 📡 NFCBinder — Native NFC Pentesting for Android

> Turn your phone's internal NFC antenna into a full-featured pentesting tool. No external hardware needed.

NFCBinder bridges Samsung's internal NFC controller (NCI/SEC HAL) to standard **libnfc** tools running in Kali NetHunter. It translates PN532 UART protocol into NCI packets, allowing every Kali NFC tool to work natively through the phone's built-in antenna.

---

## ⚡ Features

- **30+ NFC tools** working out of the box — `nfc-list`, `mfoc`, `nfc-mfsetuid`, `nfc-emulate-uid`, and more
- **Raw APDU exchange** — Read EMV contactless cards (PAN, expiry, Track 2)
- **ISO 14443-3A anti-collision** — Full REQA/ANTICOL/SELECT chain emulated
- **Magic card support** — Gen1a backdoor commands (0x40/0x43) emulated
- **Card emulation** — Emulate UIDs, NDEF tags, ISO-DEP targets
- **P2P / DEP mode** — NFC Data Exchange Protocol initiator & target
- **Zero external hardware** — Uses the phone's internal NFC antenna

## 🏗️ Architecture

```
┌───────────────────────────────────────────────────────┐
│  Kali NetHunter Chroot                                │
│                                                       │
│  ┌─────────────┐  /dev/nfcbinder  ┌────────────────┐ │
│  │  nfc-list   │◄────────────────►│ pn53x_bridge   │ │
│  │  mfoc       │    PN532 UART    │                │ │
│  │  emv_reader │                  │ PN53x ↔ NCI    │ │
│  │  nfc-*      │                  │ Translator     │ │
│  └─────────────┘                  └───────┬────────┘ │
│                                           │ socket   │
├───────────────────────────────────────────┼──────────┤
│  Android (Root)                           │          │
│                                           │          │
│  ┌────────────────────────────────────────┐│          │
│  │  nfcbinder daemon                      ││          │
│  │  Samsung NFC HAL (nfc_nci_sec.so)      ││          │
│  └────────────────────────────────────────┘│          │
│                                           │          │
│  ┌────────────────────────────────────────┐│          │
│  │  NFC Controller (Internal Antenna)     ││          │
│  └────────────────────────────────────────┘│          │
└───────────────────────────────────────────┘          │
```

## 📋 Supported Tools

### libnfc-bin (20 tools)
| Tool | Function | Status |
|------|----------|--------|
| `nfc-scan-device` | Find NFC reader | ✅ |
| `nfc-list` | List tags (UID/ATQA/SAK/ATS) | ✅ |
| `nfc-poll` | Continuous tag polling | ✅ |
| `nfc-anticol` | Raw anti-collision | ✅ |
| `nfc-mfclassic` | Mifare Classic read/write | ✅ |
| `nfc-mfultralight` | Mifare Ultralight read/write | ✅ |
| `nfc-mfsetuid` | Magic card UID write | ✅ |
| `nfc-emulate-uid` | UID emulation | ✅ |
| `nfc-emulate-tag` | Tag emulation | ✅ |
| `nfc-emulate-forum-tag2` | NDEF Type 2 emulation | ✅ |
| `nfc-emulate-forum-tag4` | NDEF Type 4 emulation | ✅ |
| `nfc-dep-initiator` | P2P initiator mode | ✅ |
| `nfc-dep-target` | P2P target mode | ✅ |
| `nfc-relay` | NFC relay attack | ✅ |
| `nfc-relay-picc` | PICC side relay | ✅ |
| `nfc-barcode` | NFC barcode reader | ✅ |
| `nfc-jewel` | Topaz/Jewel tags | ✅ |
| `nfc-read-forum-tag3` | FeliCa NDEF | ✅ |

### Mifare Cracking
| Tool | Function | Status |
|------|----------|--------|
| `mfoc` | Nested authentication attack | ✅ |
| `mfcuk` | DarkSide key recovery | ⚠️ Upstream bug |

### EMV / Smartcard
| Tool | Function | Status |
|------|----------|--------|
| `emv_reader.py` | Full EMV card reader (PAN/Track2) | ✅ |
| `pcsc_scan` | PC/SC smartcard scanner | ✅ |
| `opensc-tool` | OpenSC utilities | ✅ |
| `cardpeek` | ISO 7816 card viewer | ✅ |

## 🔧 Installation

### Prerequisites
- Rooted Android device (Samsung S10 tested)
- Kali NetHunter chroot installed
- Magisk installed

### Install via Magisk
1. Download `magisk_nfcbinder_v3.zip`
2. Flash in Magisk → Modules → Install from storage
3. Reboot

### Start NFC
```bash
# Inside Kali chroot:
nfc-start

# Verify:
nfc-list
```

### Stop NFC
```bash
nfc-stop
```

## 🎯 Usage Examples

### Scan a tag
```bash
nfc-list
```
```
NFC device: NFCBinder opened
1 ISO14443A passive target(s) found:
    ATQA (SENS_RES): 04  00
       UID (NFCID1): 0f  db  46  06
      SAK (SEL_RES): 20
```

### Read EMV contactless card
```bash
python3 /usr/local/bin/emv_reader.py
```
```
[3] SELECT PPSE (2PAY.SYS.DDF01)
  SW: 9000
  Found: PayPak Debit (A0000007362010)

[6] Reading records...
  ★ PAN:    2206 0000 0353 4953
  ★ Expiry: 2027/06
  ★ Track2: 2206000003534953D2706620660F
```

### Clone a Mifare Classic
```bash
mfoc -O card_dump.mfd          # Crack keys
nfc-mfclassic w A card_dump.mfd  # Write to blank
```

### Set UID on magic card
```bash
nfc-mfsetuid 01020304
```

### Emulate a tag
```bash
nfc-emulate-uid DEADBEEF
nfc-emulate-forum-tag4    # NDEF Type 4
```

### Anti-collision (raw)
```bash
nfc-anticol
```
```
Sent bits:     26 (7 bits)        → REQA
Received bits: 04  00             → ATQA
Sent bits:     93  20             → ANTICOL
Received bits: 0f db 46 06 94    → UID + BCC
Sent bits:     93  70  ...        → SELECT
Received bits: 20                 → SAK
```

## 📁 Project Structure

```
├── nfcbinder/                  # Source code
│   ├── nfcbinder.c             # C daemon — HAL interface
│   ├── nfcbinder               # Compiled daemon (aarch64)
│   ├── pn53x_bridge.py         # PN53x ↔ NCI bridge (Python)
│   └── emv_reader.py           # EMV card reader tool
│
├── magisk_nfcbinder/           # Magisk module (flashable)
│   ├── module.prop
│   ├── customize.sh            # Installation script
│   ├── service.sh              # Boot service
│   ├── nfc-start               # Start NFC stack
│   ├── nfc-stop                # Stop NFC stack
│   ├── nfcbinder               # Daemon binary
│   ├── pn53x_bridge.py         # Bridge script
│   ├── emv_reader.py           # EMV reader
│   ├── uninstall.sh            # Cleanup
│   └── META-INF/               # Magisk flash metadata
│
└── README.md
```

## 🔬 Technical Details

### PN53x Bridge Protocol Translation
The bridge emulates a PN532 UART device on a pseudo-terminal (`/dev/nfcbinder`), translating every PN53x command to its NCI equivalent:

| PN53x Command | NCI Translation |
|---------------|-----------------|
| `GetFirmwareVersion` | Returns synthetic PN532 v1.6 |
| `SAMConfiguration` | NCI CORE_INIT |
| `InListPassiveTarget` | RF_DISCOVER + RF_INTF_ACTIVATED_NTF |
| `InDataExchange` | NCI_DATA_MSG (0x00) |
| `InCommunicateThru` | Raw ISO 14443-3/4 with framing emulation |
| `TgInitAsTarget` | NCI Listen Mode activation |
| `WriteRegister (CIU_BitFraming)` | Tracks 7-bit frame state |

### Raw ISO 14443-3A Emulation
For tools that bypass `InListPassiveTarget` (like `nfc-mfsetuid`, `nfc-anticol`):
- **REQA/WUPA** (0x26/0x52, 7-bit) → Returns cached ATQA from NCI activation
- **ANTICOL CL1/CL2** (0x93/0x95 0x20) → Returns cached UID with BCC
- **SELECT** (0x93/0x95 0x70) → Returns cached SAK
- **Magic backdoor** (0x40/0x43, 7-bit) → Returns synthetic ACK

## ⚠️ Disclaimer

This project is strictly for **authorized security research and educational purposes only**. 

The goal of this project is to provide security researchers and enthusiasts with native access to NFC hardware for studying protocols, demonstrating vulnerabilities in a controlled environment, and improving NFC security. 

**Unauthorized access to NFC systems, cloning of access credentials without permission, or interacting with payment cards you do not own is illegal.** The creators and contributors of this project assume no liability and are not responsible for any misuse, damage, or legal consequences caused by the use of this software. Users are solely responsible for ensuring their actions comply with all local, state, and federal laws.

## 📄 License

MIT License

## 🙏 Credits

- [libnfc](https://github.com/nfc-tools/libnfc) — NFC library
- [mfoc](https://github.com/nfc-tools/mfoc) — Mifare Classic cracker
- [Kali NetHunter](https://www.kali.org/docs/nethunter/) — Mobile penetration testing platform
