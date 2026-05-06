#!/usr/bin/env python3
"""EMV Card Reader via PN532 UART protocol on /dev/nfcbinder PTY.
   Uses the same protocol as libnfc tools — proven working."""
import os, sys, time, select, struct, termios

PTY_PATH = "/dev/nfcbinder"

class PN532Client:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
        # Set raw mode (don't change baud on PTY)
        try:
            attrs = termios.tcgetattr(self.fd)
            attrs[0] = 0  # iflag - raw
            attrs[1] = 0  # oflag - raw
            attrs[2] &= ~termios.CSIZE
            attrs[2] |= termios.CS8  # 8-bit
            attrs[3] = 0  # lflag - raw
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 10
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        except termios.error:
            pass  # PTY may not support all settings

    def _write(self, data):
        os.write(self.fd, data)

    def _read(self, n, timeout=3.0):
        result = b''
        end = time.time() + timeout
        while len(result) < n and time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.2)
            if r:
                chunk = os.read(self.fd, n - len(result))
                if chunk:
                    result += chunk
        return result

    def _read_frame(self, timeout=5.0):
        """Read a complete PN532 frame, handling ACK and response"""
        end = time.time() + timeout
        while time.time() < end:
            # Read until we get 0x00 0x00 0xFF (preamble + start)
            buf = b''
            while time.time() < end:
                b = self._read(1, timeout=0.3)
                if not b:
                    continue
                buf += b
                if buf.endswith(b'\x00\x00\xff'):
                    break
            if not buf.endswith(b'\x00\x00\xff'):
                continue

            # Read length
            lb = self._read(1, timeout=1.0)
            if not lb:
                continue
            length = lb[0]

            if length == 0xFF:
                # Could be extended frame or ACK
                lb2 = self._read(1, timeout=1.0)
                if lb2 and lb2[0] == 0x00:
                    # ACK frame: 00 00 FF 00 FF 00
                    continue  # Skip ACK, read next frame
                continue

            if length == 0x00:
                # ACK: 00 FF 00
                self._read(1, timeout=0.5)  # read trailing 00
                continue

            # Read LCS
            lcs = self._read(1, timeout=1.0)
            if not lcs:
                continue

            # Read data + DCS + postamble
            payload = self._read(length + 2, timeout=2.0)
            if len(payload) < length:
                continue

            data = payload[:length]
            return data
        return None

    def wakeup(self):
        """Send wakeup preamble"""
        self._write(b'\x55\x55\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')
        time.sleep(0.1)

    def command(self, cmd_code, data=b'', timeout=5.0):
        """Send PN532 command and return response data (without TFI+cmd)"""
        tfi_cmd = bytes([0xD4, cmd_code]) + data
        length = len(tfi_cmd)
        lcs = (~length + 1) & 0xFF
        dcs = (~sum(tfi_cmd) + 1) & 0xFF
        frame = bytes([0x00, 0x00, 0xFF, length, lcs]) + tfi_cmd + bytes([dcs, 0x00])
        self._write(frame)

        # Read response
        resp = self._read_frame(timeout=timeout)
        if resp and len(resp) >= 2 and resp[0] == 0xD5:
            return resp[2:]  # Skip TFI (0xD5) and response command code
        return None

    def close(self):
        os.close(self.fd)


def parse_tlv(data):
    result, i = [], 0
    while i < len(data):
        if data[i] in (0x00, 0xFF): i += 1; continue
        tag = data[i]; i += 1
        if (tag & 0x1F) == 0x1F:
            while i < len(data):
                tag = (tag << 8) | data[i]; i += 1
                if not (data[i-1] & 0x80): break
        if i >= len(data): break
        length = data[i]; i += 1
        if length == 0x81: length = data[i]; i += 1
        elif length == 0x82: length = (data[i]<<8)|data[i+1]; i += 2
        end = min(i+length, len(data))
        result.append((tag, data[i:end])); i = end
    return result

TAGS = {0x4F:"AID",0x50:"App Label",0x57:"Track 2",0x5A:"PAN",
    0x5F20:"Cardholder Name",0x5F24:"Expiry",0x5F28:"Country",
    0x5F2D:"Language",0x5F34:"PAN Seq",0x6F:"FCI",0x70:"Record",
    0x84:"DF Name",0x87:"Priority",0xA5:"FCI Prop",0xBF0C:"Issuer Data",
    0x61:"App Template",0x9F12:"Preferred Name",0x9F42:"Currency",
    0x8C:"CDOL1",0x8D:"CDOL2",0x8E:"CVM List",0x9F08:"App Version"}

def ptlv(data, indent=4):
    for tag, val in parse_tlv(data):
        pad = " "*indent
        name = TAGS.get(tag, f"Tag 0x{tag:04X}")
        if tag in (0x6F,0x70,0xA5,0xBF0C,0x61):
            print(f"{pad}{name}:"); ptlv(val, indent+2); continue
        if tag == 0x5A:
            print(f"{pad}★ {name}: {val.hex().upper().rstrip('F')}")
        elif tag == 0x5F24:
            print(f"{pad}★ {name}: 20{val[0]:02X}/{val[1]:02X}")
        elif tag == 0x5F20:
            print(f"{pad}★ {name}: {bytes(val).decode('ascii',errors='replace').strip()}")
        elif tag == 0x57:
            print(f"{pad}★ {name}: {val.hex().upper()}")
        elif tag in (0x50,0x5F2D,0x9F12):
            print(f"{pad}{name}: {bytes(val).decode('ascii',errors='replace')}")
        else:
            print(f"{pad}{name}: {val.hex()}")

def main():
    print("╔══════════════════════════════════════╗")
    print("║  EMV Card Reader — PN532 UART Mode   ║")
    print("╚══════════════════════════════════════╝\n")

    if not os.path.exists(PTY_PATH):
        print(f"[!] {PTY_PATH} not found — is the bridge running?")
        return 1

    pn = PN532Client(PTY_PATH)
    pn.wakeup()

    # SAMConfiguration (Normal mode)
    print("[1] Initializing...")
    sys.stdout.flush()
    r = pn.command(0x14, bytes([0x01, 0x00, 0x01]))
    if r is None:
        print("[!] SAMConfiguration failed")
        pn.close(); return 1

    # InListPassiveTarget: 1 target, 106kbps Type A
    print("[2] Scanning for card...")
    sys.stdout.flush()
    r = pn.command(0x4A, bytes([0x01, 0x00]), timeout=5.0)
    if r is None or len(r) < 1 or r[0] == 0:
        print("[!] No card found")
        pn.close(); return 1

    # Parse target data
    nb_tg = r[0]
    tg = r[1]
    atqa = r[2:4]
    sak = r[4]
    uid_len = r[5]
    uid = r[6:6+uid_len]
    ats_off = 6 + uid_len

    print(f"  ATQA: {atqa.hex().upper()}")
    print(f"  UID:  {uid.hex().upper()}")
    print(f"  SAK:  0x{sak:02X}")

    if ats_off < len(r):
        ats_len = r[ats_off]
        ats = r[ats_off+1:ats_off+1+ats_len]
        print(f"  ATS:  {ats.hex().upper()}")
    print()

    def apdu(cmd):
        """Send APDU via InDataExchange, return response bytes"""
        r = pn.command(0x40, bytes([0x01]) + cmd, timeout=3.0)
        if r and len(r) > 1 and r[0] == 0x00:
            return r[1:]
        return None

    # SELECT PPSE
    print("[3] SELECT PPSE (2PAY.SYS.DDF01)")
    sys.stdout.flush()
    ppse = bytes([0x00,0xA4,0x04,0x00,0x0E,0x32,0x50,0x41,0x59,0x2E,
                  0x53,0x59,0x53,0x2E,0x44,0x44,0x46,0x30,0x31,0x00])
    resp = apdu(ppse)
    if not resp or len(resp) < 2:
        print("  [!] No response"); pn.close(); return 1

    sw = resp[-2:]
    print(f"  SW: {sw.hex().upper()}")
    if sw != b'\x90\x00':
        print("  [!] PPSE SELECT failed"); pn.close(); return 1

    fci = resp[:-2]
    aids = []
    for t1,v1 in parse_tlv(fci):
        if t1==0x6F:
            for t2,v2 in parse_tlv(v1):
                if t2==0xA5:
                    for t3,v3 in parse_tlv(v2):
                        if t3==0xBF0C:
                            for t4,v4 in parse_tlv(v3):
                                if t4==0x61:
                                    aid=label=prio=None
                                    for t5,v5 in parse_tlv(v4):
                                        if t5==0x4F: aid=bytes(v5).hex().upper()
                                        elif t5==0x50: label=bytes(v5).decode('ascii',errors='replace')
                                        elif t5==0x87: prio=v5[0]
                                    if aid: aids.append((aid,label,prio))

    print(f"  Found {len(aids)} application(s):")
    for aid,label,prio in aids:
        print(f"    AID: {aid}  Label: {label or '?'}  Priority: {prio or '?'}")

    for aid_hex,label,_ in aids:
        aid_bytes = bytes.fromhex(aid_hex)
        print(f"\n[4] SELECT {label or aid_hex}")
        sys.stdout.flush()
        sel = bytes([0x00,0xA4,0x04,0x00,len(aid_bytes)]) + aid_bytes + b'\x00'
        resp = apdu(sel)
        if not resp or resp[-2:] != b'\x90\x00':
            print("  [!] Failed"); continue
        fci_data = resp[:-2]
        ptlv(fci_data)

        # Parse PDOL from FCI
        pdol = None
        for t1,v1 in parse_tlv(fci_data):
            if t1 == 0x6F:
                for t2,v2 in parse_tlv(v1):
                    if t2 == 0xA5:
                        for t3,v3 in parse_tlv(v2):
                            if t3 == 0x9F38:
                                pdol = v3

        # Build GPO command
        print(f"\n[5] GET PROCESSING OPTIONS")
        sys.stdout.flush()
        if pdol:
            # Parse PDOL to determine required data length
            pdol_len = 0
            pi = 0
            pdol_bytes = bytes(pdol)
            while pi < len(pdol_bytes):
                ptag = pdol_bytes[pi]; pi += 1
                if (ptag & 0x1F) == 0x1F:
                    pi += 1  # 2-byte tag
                pdol_len += pdol_bytes[pi]; pi += 1
            # Build PDOL data (all zeros)
            pdol_data = bytes([0x83, pdol_len]) + bytes(pdol_len)
            gpo = bytes([0x80, 0xA8, 0x00, 0x00, len(pdol_data)]) + pdol_data + b'\x00'
        else:
            # No PDOL — send empty
            gpo = bytes([0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00, 0x00])

        resp = apdu(gpo)
        afl_entries = []
        if resp and resp[-2:] == b'\x90\x00':
            gpo_data = resp[:-2]
            print(f"  GPO Response: {gpo_data.hex()}")
            # Parse response — Template 77 or Format 80
            if gpo_data[0] == 0x80:
                # Format 1: [80] [len] [AIP 2B] [AFL...]
                aip_afl = gpo_data[2:]
                if len(aip_afl) >= 2:
                    aip = aip_afl[:2]
                    afl = aip_afl[2:]
                    print(f"  AIP: {aip.hex().upper()}")
                    # Parse AFL: 4 bytes per entry
                    for j in range(0, len(afl), 4):
                        if j+3 < len(afl):
                            sfi_byte = afl[j]
                            first_rec = afl[j+1]
                            last_rec = afl[j+2]
                            offline = afl[j+3]
                            sfi = sfi_byte >> 3
                            afl_entries.append((sfi, first_rec, last_rec))
                            print(f"  AFL: SFI={sfi} Records {first_rec}-{last_rec}")
            elif gpo_data[0] == 0x77:
                # Format 2: Template 77
                ptlv(gpo_data, indent=4)
                for tag, val in parse_tlv(gpo_data):
                    if tag == 0x77:
                        for t2,v2 in parse_tlv(val):
                            if t2 == 0x94:  # AFL tag
                                for j in range(0, len(v2), 4):
                                    if j+3 <= len(v2):
                                        sfi = v2[j] >> 3
                                        afl_entries.append((sfi, v2[j+1], v2[j+2]))
        else:
            sw_str = resp[-2:].hex().upper() if resp else "NONE"
            print(f"  GPO failed: SW={sw_str}")
            # Try brute-force SFI 1-3
            afl_entries = [(1,1,3),(2,1,3),(3,1,3)]

        # READ RECORDS based on AFL
        print(f"\n[6] Reading records...")
        sys.stdout.flush()
        if not afl_entries:
            afl_entries = [(1,1,3),(2,1,3),(3,1,3)]

        for sfi, first, last in afl_entries:
            for rec in range(first, last+1):
                rd = bytes([0x00,0xB2,rec,(sfi<<3)|0x04,0x00])
                resp = apdu(rd)
                if resp and resp[-2:] == b'\x90\x00':
                    print(f"\n  ── SFI {sfi} Record {rec} ({len(resp)-2}b) ──")
                    ptlv(resp[:-2], indent=4)
                elif resp and resp[-2] == 0x6A:
                    break

    print("\n╔══════════════════════════════════════╗")
    print("║  ✓ Card read complete                ║")
    print("╚══════════════════════════════════════╝")
    pn.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
