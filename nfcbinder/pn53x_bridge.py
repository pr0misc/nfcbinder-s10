#!/usr/bin/env python3
"""
pn53x_bridge.py — PN532 UART Emulator for libnfc via NFCBinder

Creates a pseudo-terminal that emulates a PN532 NFC reader.
libnfc tools (nfc-list, mfoc, mfcuk) connect to the PTY thinking
it's a real PN532 on UART, while we translate PN53x commands to
NCI and pipe them through the nfcbinder daemon socket.

Usage:
    python3 pn53x_bridge.py
    # Then in another terminal:
    nfc-list -d pn532_uart:/dev/nfcbinder:115200
"""

import os
import sys
import pty
import struct
import socket
import select
import time
import threading
import signal
import errno

SOCK_PATH = "/data/local/tmp/nfcbinder.sock"
PTY_LINK = "/dev/nfcbinder"

# PN53x constants
PN53x_TFI_HOST = 0xD4  # Host to PN532
PN53x_TFI_PN53 = 0xD5  # PN532 to Host
PN53x_ACK = bytes([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00])

# PN53x command codes
CMD_DIAGNOSE = 0x00
CMD_GET_FIRMWARE_VERSION = 0x02
CMD_GET_GENERAL_STATUS = 0x04
CMD_READ_REGISTER = 0x06
CMD_WRITE_REGISTER = 0x08
CMD_SET_PARAMETERS = 0x12
CMD_SAM_CONFIGURATION = 0x14
CMD_POWER_DOWN = 0x16
CMD_RF_CONFIGURATION = 0x32
CMD_IN_DATA_EXCHANGE = 0x40
CMD_IN_COMMUNICATE_THRU = 0x42
CMD_IN_DESELECT = 0x44
CMD_IN_LIST_PASSIVE_TARGET = 0x4A
CMD_IN_RELEASE = 0x52
CMD_IN_SELECT = 0x54
CMD_IN_JUMP_FOR_DEP = 0x56
CMD_IN_AUTOPOLL = 0x60
CMD_TG_INIT_AS_TARGET = 0x8C
CMD_TG_GET_DATA = 0x86
CMD_TG_SET_DATA = 0x8E
CMD_TG_GET_INITIATOR_CMD = 0x88
CMD_TG_RESP_TO_INITIATOR = 0x90
CMD_TG_GET_TARGET_STATUS = 0x8A

# Mifare commands
MIFARE_CMD_AUTH_A = 0x60
MIFARE_CMD_AUTH_B = 0x61
MIFARE_CMD_READ = 0x30
MIFARE_CMD_WRITE = 0xA0


class NCIClient:
    """Handles NCI communication with nfcbinder daemon"""
    def __init__(self):
        self.sock = None
        self.pending_data = []
        self.lock = threading.Lock()
        self.tag_uid = None
        self.tag_ats = None
        self.tag_sens_res = 0
        self.tag_sel_res = 0
        self.tag_tech = 0
        self.tag_protocol = 0
        self.tag_active = False
        self.tag_nci_id = 0
        self.tag_rf_intf = 0
        self.authenticated = False
        self.recv_thread = None
        self.running = True
        self.discovery_running = False
        # Cache last activation NTF for quick responses
        self.cached_activation = None
        # Target/Listen mode state
        self.listen_mode = False
        self.listen_activated = False
        self.listen_tech = 0
        self.listen_protocol = 0
        self.initiator_data_queue = []  # Data from external reader
        self.listen_event = threading.Event()
        self.listen_activation_data = None  # Raw activation NTF for parsing

    @property
    def tag_atqa(self):
        """ATQA (SENS_RES) as 2-byte array for ISO 14443-3"""
        if self.tag_sens_res:
            return bytes([(self.tag_sens_res >> 8) & 0xFF, self.tag_sens_res & 0xFF])
        return None

    @property
    def tag_sak_byte(self):
        """SAK (SEL_RES) as single byte"""
        return self.tag_sel_res

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.connect(SOCK_PATH)
            self.recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
            self.recv_thread.start()
            return True
        except Exception as e:
            print(f"[-] Cannot connect to nfcbinder: {e}")
            return False

    def _recv_loop(self):
        """Background thread to receive NCI packets from daemon"""
        while self.running:
            try:
                self.sock.settimeout(0.5)
                hdr = self.sock.recv(2)
                if len(hdr) < 2:
                    continue
                pkt_len = struct.unpack(">H", hdr)[0]
                data = b""
                while len(data) < pkt_len:
                    chunk = self.sock.recv(pkt_len - len(data))
                    if not chunk:
                        break
                    data += chunk
                if data:
                    # Auto-parse NCI notifications inline
                    if len(data) >= 3:
                        mt = (data[0] >> 5) & 0x07
                        gid = data[0] & 0x0F
                        oid = data[1] & 0x3F
                        # RF_INTF_ACTIVATED_NTF (61 05)
                        if mt == 3 and gid == 0x01 and oid == 0x05:
                            if self.listen_mode:
                                self._parse_listen_activated(data)
                                print(f"  [NCI] LISTEN ACTIVATED by reader")
                                sys.stdout.flush()
                            else:
                                self._parse_activated(data)
                                print(f"  [NCI] TAG ACTIVATED: UID={self.tag_uid.hex() if self.tag_uid else '??'}")
                                sys.stdout.flush()
                        # RF_DEACTIVATE_NTF (61 06)
                        elif mt == 3 and gid == 0x01 and oid == 0x06:
                            if self.listen_mode:
                                self.listen_activated = False
                                print(f"  [NCI] LISTEN DEACTIVATED")
                                sys.stdout.flush()
                        # NCI Data packet in listen mode (conn_id=0, MT=0)
                        if self.listen_mode and mt == 0 and self.listen_activated:
                            payload = data[3:] if len(data) > 3 else b''
                            if payload:
                                with self.lock:
                                    self.initiator_data_queue.append(payload)
                                self.listen_event.set()
                    with self.lock:
                        self.pending_data.append(data)
            except socket.timeout:
                continue
            except Exception:
                if self.running:
                    continue
                break

    def send_nci(self, data):
        hdr = struct.pack(">H", len(data))
        self.sock.sendall(hdr + data)

    def recv_nci(self, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if self.pending_data:
                    return self.pending_data.pop(0)
            time.sleep(0.02)
        return None

    def _wait_for_rsp(self, timeout=1.0):
        """Wait for an NCI RSP packet (MT=2), leave NTFs in queue"""
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                for i, pkt in enumerate(self.pending_data):
                    if len(pkt) >= 1 and (pkt[0] & 0xE0) == 0x40:
                        self.pending_data.pop(i)
                        return pkt
            time.sleep(0.02)
        return None

    def start_discovery(self):
        """Start RF polling. Only call once at startup."""
        # Deactivate any prior state
        self.send_nci(bytes([0x21, 0x06, 0x01, 0x00]))
        time.sleep(0.2)
        with self.lock:
            self.pending_data.clear()

        # RF_DISCOVER_MAP
        self.send_nci(bytes([
            0x21, 0x00, 0x0A, 0x03,
            0x01, 0x01, 0x01,
            0x02, 0x01, 0x01,
            0x04, 0x01, 0x02,
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        if rsp:
            status = rsp[3] if len(rsp) > 3 else 0xFF
            print(f"  [NCI] DISCOVER_MAP status: 0x{status:02X}")

        # RF_DISCOVER
        self.send_nci(bytes([
            0x21, 0x03, 0x09, 0x04,
            0x00, 0x01, 0x01, 0x01,
            0x02, 0x01, 0x06, 0x01,
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        if rsp:
            status = rsp[3] if len(rsp) > 3 else 0xFF
            print(f"  [NCI] DISCOVER status: 0x{status:02X}")

        self.discovery_running = True
        sys.stdout.flush()

    def restart_discovery(self):
        """Deactivate current tag and restart polling"""
        self.tag_active = False
        self.tag_uid = None
        self.tag_ats = None
        self.tag_atr_res = None
        self.authenticated = False
        # RF_DEACTIVATE to idle
        self.send_nci(bytes([0x21, 0x06, 0x01, 0x00]))
        self._wait_for_rsp(timeout=0.3)
        time.sleep(0.05)
        with self.lock:
            self.pending_data.clear()

        # Restart discovery
        self.send_nci(bytes([
            0x21, 0x03, 0x09, 0x04,
            0x00, 0x01, 0x01, 0x01,
            0x02, 0x01, 0x06, 0x01,
        ]))
        self._wait_for_rsp(timeout=0.3)

    def _start_dep_discovery(self, baud_rate):
        """Specific discovery configuration for NFC-DEP (P2P)"""
        # Deactivate any prior state
        self.send_nci(bytes([0x21, 0x06, 0x01, 0x00]))
        self._wait_for_rsp(timeout=0.3)
        time.sleep(0.05)
        with self.lock:
            self.pending_data.clear()

        # Map NFC-DEP Protocol (0x05) to NFC-DEP Interface (0x03)
        self.send_nci(bytes([
            0x21, 0x00, 0x07, 0x02,
            0x05, 0x01, 0x03,  # NFC-DEP Poll -> NFC-DEP Interface
            0x01, 0x01, 0x01,  # NFC-A Poll -> Frame Interface (fallback)
        ]))
        self._wait_for_rsp(timeout=0.5)

        # Start RF_DISCOVER for NFC-F and NFC-A
        # If BR=0 (106kbps) we should poll NFC-A. If BR=1/2 (212/424kbps) we poll NFC-F.
        if baud_rate == 0x00:
            tech_mode = 0x00  # NFC-A Poll
        else:
            tech_mode = 0x01  # NFC-F Poll

        self.send_nci(bytes([
            0x21, 0x03, 0x05, 0x02,
            tech_mode, 0x01,
            0x00, 0x01,  # Always include NFC-A just in case
        ]))
        self._wait_for_rsp(timeout=0.5)

    def start_listen_mode(self, sens_res=0x0044, nfcid1=None, sel_res=0x20, nfcid3=None):
        """Configure chip for Listen Mode (card emulation)"""
        # IMPORTANT: Do NOT set listen_mode yet — deactivate NTFs would confuse state
        self.listen_activated = False
        with self.lock:
            self.initiator_data_queue.clear()
            self.pending_data.clear()
        self.listen_event.clear()

        # Step 1: Full deactivate to IDLE state — wait for both RSP and NTF
        self.send_nci(bytes([0x21, 0x06, 0x01, 0x00]))  # RF_DEACTIVATE to Idle
        self._wait_for_rsp(timeout=1.0)  # Wait for RSP
        time.sleep(0.5)  # Give chip time to settle + NTF to arrive
        with self.lock:
            self.pending_data.clear()  # Drain stale NTFs

        # Step 2: Configure listen parameters via CORE_SET_CONFIG
        # LA_SEL_INFO (SAK) — Config ID 0x32
        self.send_nci(bytes([
            0x20, 0x02, 0x04, 0x01,
            0x32, 0x01, sel_res & 0xFF
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        print(f"  [NCI] SET LA_SEL_INFO(0x{sel_res:02X}): 0x{rsp[3]:02X}" if rsp and len(rsp) > 3 else "  [NCI] SET LA_SEL_INFO: no rsp")

        # LA_NFCID1 — Config ID 0x33
        if nfcid1 and len(nfcid1) >= 3:
            plen = 2 + len(nfcid1)
            cfg = bytes([0x20, 0x02, plen, 0x01, 0x33, len(nfcid1)]) + nfcid1
            self.send_nci(cfg)
            rsp = self._wait_for_rsp(timeout=0.5)
            print(f"  [NCI] SET LA_NFCID1({nfcid1.hex()}): 0x{rsp[3]:02X}" if rsp and len(rsp) > 3 else "  [NCI] SET LA_NFCID1: no rsp")

        # LA_SENS_RES (ATQA) — Config ID 0x30
        self.send_nci(bytes([
            0x20, 0x02, 0x05, 0x01,
            0x30, 0x02, sens_res & 0xFF, (sens_res >> 8) & 0xFF
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        print(f"  [NCI] SET LA_SENS_RES(0x{sens_res:04X}): 0x{rsp[3]:02X}" if rsp and len(rsp) > 3 else "  [NCI] SET LA_SENS_RES: no rsp")

        # Step 3: RF_DISCOVER_MAP — map listen technologies to interfaces
        self.send_nci(bytes([
            0x21, 0x00, 0x07, 0x02,
            0x80, 0x01, 0x01,  # NFC-A Listen -> Frame RF
            0x82, 0x01, 0x02,  # NFC-F Listen -> ISO-DEP
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        status = rsp[3] if rsp and len(rsp) > 3 else 0xFF
        print(f"  [NCI] DISCOVER_MAP (listen) status: 0x{status:02X}")

        if status != 0x00:
            # Fallback: Try with just NFC-A Listen mapped to Frame
            print("  [NCI] Retrying DISCOVER_MAP with minimal config...")
            self.send_nci(bytes([
                0x21, 0x00, 0x04, 0x01,
                0x80, 0x01, 0x01,  # NFC-A Listen -> Frame RF only
            ]))
            rsp = self._wait_for_rsp(timeout=0.5)
            status = rsp[3] if rsp and len(rsp) > 3 else 0xFF
            print(f"  [NCI] DISCOVER_MAP (retry) status: 0x{status:02X}")

        # Step 4: RF_SET_LISTEN_MODE_ROUTING — route to Device Host (DH)
        # Samsung requires explicit routing for listen mode
        # Format: [More] [NumEntries] then [Type][Len][NFCEE_ID][PowerState][Value...]
        self.send_nci(bytes([
            0x21, 0x01, 0x07, 0x00, 0x01,
            # Technology-based route: NFC-A → Device Host
            0x00, 0x03, 0x00, 0x0B, 0x00,  # Type=Tech, Len=3, NFCEE=DH, PwrState=all, Tech=NFC-A
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        status = rsp[3] if rsp and len(rsp) > 3 else 0xFF
        print(f"  [NCI] SET_LISTEN_ROUTING status: 0x{status:02X}")

        # NOW set listen_mode flag (recv_loop will start handling listen NTFs)
        self.listen_mode = True

        # Step 5: RF_DISCOVER with listen technologies
        self.send_nci(bytes([
            0x21, 0x03, 0x05, 0x02,
            0x80, 0x01,  # NFC-A Listen, 1 cycle
            0x00, 0x01,  # NFC-A Poll, 1 cycle (some chips need at least 1 poll)
        ]))
        rsp = self._wait_for_rsp(timeout=0.5)
        status = rsp[3] if rsp and len(rsp) > 3 else 0xFF
        print(f"  [NCI] DISCOVER (listen) status: 0x{status:02X}")

        if status != 0x00:
            # Fallback: listen-only
            print("  [NCI] Retrying DISCOVER with listen-only...")
            self.send_nci(bytes([
                0x21, 0x03, 0x03, 0x01,
                0x80, 0x01,  # NFC-A Listen only
            ]))
            rsp = self._wait_for_rsp(timeout=0.5)
            status = rsp[3] if rsp and len(rsp) > 3 else 0xFF
            print(f"  [NCI] DISCOVER (retry) status: 0x{status:02X}")
        sys.stdout.flush()

    def stop_listen_mode(self):
        """Exit listen mode and return to poll mode"""
        self.listen_mode = False
        self.listen_activated = False
        with self.lock:
            self.initiator_data_queue.clear()
        self.listen_event.clear()
        self.send_nci(bytes([0x21, 0x06, 0x01, 0x00]))
        time.sleep(0.2)
        with self.lock:
            self.pending_data.clear()

    def wait_for_listen_activation(self, timeout=30.0):
        """Wait until an external reader activates us"""
        end = time.time() + timeout
        while time.time() < end:
            if self.listen_activated:
                return True
            time.sleep(0.05)
        return False

    def wait_for_initiator_data(self, timeout=5.0):
        """Wait for data from the external reader"""
        self.listen_event.clear()
        with self.lock:
            if self.initiator_data_queue:
                return self.initiator_data_queue.pop(0)
        self.listen_event.wait(timeout=timeout)
        with self.lock:
            if self.initiator_data_queue:
                return self.initiator_data_queue.pop(0)
        return None

    def send_to_initiator(self, data):
        """Send response data to the external reader via NCI"""
        nci_pkt = bytes([0x00, 0x00, len(data)]) + data
        self.send_nci(nci_pkt)

    def _parse_listen_activated(self, data):
        """Parse RF_INTF_ACTIVATED_NTF in listen mode"""
        self.listen_activated = True
        self.listen_activation_data = data
        if len(data) > 6:
            self.listen_tech = data[6]
            self.listen_protocol = data[5]

    def wait_for_tag(self, timeout=3.0):
        """Check if tag is already activated or wait for activation NTF"""
        if self.tag_active and self.tag_uid:
            return True
        end = time.time() + timeout
        while time.time() < end:
            if self.tag_active and self.tag_uid:
                return True
            # Also check pending for discover NTFs (RF_DISCOVER_NTF = 61 03)
            with self.lock:
                for i, pkt in enumerate(self.pending_data):
                    if len(pkt) >= 3:
                        mt = (pkt[0] >> 5) & 0x07
                        gid = pkt[0] & 0x0F
                        oid = pkt[1] & 0x3F
                        if mt == 3 and gid == 0x01 and oid == 0x05:
                            self.pending_data.pop(i)
                            self._parse_activated(pkt)
                            return True
                        # RF_DISCOVER_NTF (61 03) — tag found, need to select
                        if mt == 3 and gid == 0x01 and oid == 0x03:
                            self.pending_data.pop(i)
                            # Send RF_DISCOVER_SELECT to activate
                            if len(pkt) > 3:
                                disc_id = pkt[3]
                                proto = pkt[4] if len(pkt) > 4 else 0x04
                                rf_intf = 0x02 if proto == 0x04 else 0x01
                                self.send_nci(bytes([
                                    0x21, 0x04, 0x03,
                                    disc_id, proto, rf_intf
                                ]))
                            break
            time.sleep(0.02)
        return self.tag_active and self.tag_uid is not None

    def _parse_activated(self, data):
        """Parse RF_INTF_ACTIVATED_NTF"""
        if len(data) < 10:
            self.tag_active = True
            return

        self.tag_nci_id = data[3]
        self.tag_rf_intf = data[4]
        self.tag_protocol = data[5]
        self.tag_tech = data[6]
        param_len = data[9]
        params = data[10:10+param_len] if len(data) >= 10+param_len else b""

        if self.tag_tech == 0x00 and len(params) >= 4:  # NFC-A
            # NCI SENS_RES bytes map directly to PN53x ATQA format
            self.tag_sens_res = (params[0] << 8) | params[1]
            nfcid_len = params[2]
            if nfcid_len > 0 and len(params) >= 3 + nfcid_len:
                self.tag_uid = params[3:3+nfcid_len]
            # After NFCID1: [SEL_RES_LEN] [SEL_RES]
            # SEL_RES_LEN is always 1 for NFC-A
            sel_res_offset = 3 + nfcid_len
            if len(params) > sel_res_offset + 1:
                sel_res_len = params[sel_res_offset]
                if sel_res_len > 0 and len(params) > sel_res_offset + sel_res_len:
                    self.tag_sel_res = params[sel_res_offset + 1]
            elif len(params) > sel_res_offset:
                # Fallback: treat as direct SEL_RES if no length prefix
                self.tag_sel_res = params[sel_res_offset]
        elif self.tag_tech == 0x01 and len(params) >= 12:  # NFC-B
            self.tag_uid = params[1:5]
        elif self.tag_tech == 0x06 and len(params) >= 10:  # NFC-V
            self.tag_uid = params[2:10]

        # Extract ATS for ISO-DEP
        base = 10 + param_len
        if len(data) > base + 3:
            act_param_len = data[base + 3] if len(data) > base + 3 else 0
            if act_param_len > 0 and len(data) >= base + 4 + act_param_len:
                self.tag_ats = data[base+4:base+4+act_param_len]

        # Extract ATR_RES for NFC-DEP (if rf_intf is 0x03)
        self.tag_atr_res = None
        if self.tag_rf_intf == 0x03 and len(data) > base + 3:
            # Activation params: [Max Payload] [Credits] [ATR_RES Len] [ATR_RES Bytes]
            atr_res_len = data[base + 2] if len(data) > base + 2 else 0
            if atr_res_len > 0 and len(data) >= base + 3 + atr_res_len:
                self.tag_atr_res = data[base+3:base+3+atr_res_len]

        self.tag_active = True
        self.authenticated = False

    def transceive_data(self, data, timeout=3.0):
        """Send data to tag via NCI, return response"""
        if not self.tag_active:
            print(f"  [XCEIVE] WARNING: tag not active, re-activating...")
            sys.stdout.flush()
            self.restart_discovery()
            self.wait_for_tag(timeout=2.0)
        # NCI Data packet: conn_id=0 (static RF)
        nci_pkt = bytes([0x00, 0x00, len(data)]) + data
        print(f"  [XCEIVE] TX ({len(data)}b): {data[:20].hex()}{'...' if len(data)>20 else ''}")
        sys.stdout.flush()
        with self.lock:
            # Clear any stale data packets
            self.pending_data = [p for p in self.pending_data
                                 if len(p) < 1 or (p[0] >> 5) & 0x07 != 0]
        self.send_nci(nci_pkt)
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                for i, pkt in enumerate(self.pending_data):
                    if len(pkt) >= 3 and (pkt[0] >> 5) & 0x07 == 0:
                        self.pending_data.pop(i)
                        payload = pkt[3:]  # Skip NCI header
                        print(f"  [XCEIVE] RX ({len(payload)}b): {payload[:20].hex()}{'...' if len(payload)>20 else ''}")
                        sys.stdout.flush()
                        return payload
            time.sleep(0.02)
        print(f"  [XCEIVE] TIMEOUT after {timeout}s")
        sys.stdout.flush()
        return None

    def close(self):
        self.running = False
        if self.sock:
            self.sock.close()


class PN53xBridge:
    """Main bridge: PN53x UART on PTY <-> NCI on socket"""

    def __init__(self):
        self.nci = NCIClient()
        self.master_fd = None
        self.slave_path = None
        self.running = True
        self.tag_number = 0
        self.bit_framing = 0

    def setup_pty(self):
        """Create pseudo-terminal and symlink"""
        import termios
        import fcntl

        master, slave = pty.openpty()
        self.master_fd = master
        self.slave_path = os.ttyname(slave)

        # Raw mode
        attrs = termios.tcgetattr(slave)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] &= ~termios.CSIZE
        attrs[2] |= termios.CS8
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 1
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(slave, termios.TCSANOW, attrs)

        flags = fcntl.fcntl(master, fcntl.F_GETFL)
        fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)

        try:
            os.unlink(PTY_LINK)
        except OSError:
            pass
        try:
            os.symlink(self.slave_path, PTY_LINK)
            os.chmod(self.slave_path, 0o666)
        except Exception as e:
            print(f"  [!] Could not create {PTY_LINK}: {e}")
            print(f"  [*] Use: nfc-list -d pn532_uart:{self.slave_path}:115200")

        return True

    def _build_response(self, cmd, data=b''):
        """Build a PN53x response frame (TFI=0xD5, cmd+1)"""
        payload = bytes([PN53x_TFI_PN53, cmd + 1]) + data
        length = len(payload)
        lcs = (~length + 1) & 0xFF
        dcs = (~sum(payload) + 1) & 0xFF
        return bytes([0x00, 0x00, 0xFF, length, lcs]) + payload + bytes([dcs, 0x00])

    def handle_command(self, cmd, data):
        """Handle a PN53x command, return response data bytes"""
        names = {0x00: "Diagnose", 0x02: "GetFirmwareVersion",
                 0x04: "GetGeneralStatus", 0x12: "SetParameters",
                 0x14: "SAMConfiguration", 0x16: "PowerDown",
                 0x32: "RFConfiguration", 0x06: "ReadRegister",
                 0x08: "WriteRegister", 0x40: "InDataExchange",
                 0x42: "InCommunicateThru", 0x4A: "InListPassiveTarget",
                 0x52: "InRelease", 0x44: "InDeselect", 0x54: "InSelect",
                 0x8C: "TgInitAsTarget", 0x86: "TgGetData",
                 0x8E: "TgSetData", 0x88: "TgGetInitiatorCommand",
                 0x90: "TgResponseToInitiator", 0x8A: "TgGetTargetStatus"}
        name = names.get(cmd, f"0x{cmd:02X}")
        print(f"  [PN53x <-] {name} (data={len(data)}b)")
        sys.stdout.flush()

        if cmd == CMD_DIAGNOSE:
            if len(data) >= 1 and data[0] == 0x00:
                return bytes([0x00]) + data[1:]
            return bytes([0x00]) + data

        elif cmd == CMD_GET_FIRMWARE_VERSION:
            return bytes([0x32, 0x01, 0x06, 0x07])

        elif cmd == CMD_SAM_CONFIGURATION:
            return b''

        elif cmd == CMD_SET_PARAMETERS:
            return b''

        elif cmd == CMD_RF_CONFIGURATION:
            return b''

        elif cmd == CMD_POWER_DOWN:
            # Session is ending — prepare for next tool
            self.nci.tag_active = False
            self.nci.authenticated = False
            self._post_wakeup_drain = True  # Next cmd must be SAMConfig
            self.tag_number = 0
            self.bit_framing = 0
            return bytes([0x00])

        elif cmd == CMD_GET_GENERAL_STATUS:
            if self.nci.tag_active:
                return bytes([0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00])
            return bytes([0x00, 0x00, 0x00])

        elif cmd == CMD_READ_REGISTER:
            num_regs = len(data) // 2
            values = []
            for i in range(num_regs):
                addr = (data[i*2] << 8) | data[i*2+1]
                if addr == 0x6337:
                    values.append(0x01)
                elif addr == 0x6305:
                    values.append(0x00)
                elif addr == 0x6306:
                    values.append(0x00)
                elif addr == 0x630D:
                    values.append(0x00)
                else:
                    values.append(0x00)
            return bytes([0x00]) + bytes(values)

        elif cmd == CMD_WRITE_REGISTER:
            # Track CIU_BitFraming register for raw bit-level commands
            for i in range(0, len(data)-2, 3):
                addr = (data[i] << 8) | data[i+1]
                val = data[i+2]
                if addr == 0x633D:  # CIU_BitFraming
                    self.bit_framing = val & 0x07  # bits 0-2 = TxLastBits
            return bytes([0x00])

        elif cmd == CMD_IN_LIST_PASSIVE_TARGET:
            return self._handle_in_list_passive(data)

        elif cmd == CMD_IN_DATA_EXCHANGE:
            return self._handle_in_data_exchange(data)

        elif cmd == CMD_IN_COMMUNICATE_THRU:
            return self._handle_in_communicate_thru(data)

        elif cmd == CMD_IN_RELEASE:
            self.nci.restart_discovery()
            self.tag_number = 0
            return bytes([0x00])

        elif cmd == CMD_IN_DESELECT:
            self.nci.restart_discovery()
            self.tag_number = 0
            return bytes([0x00])

        elif cmd == CMD_IN_SELECT:
            return bytes([0x00])

        elif cmd == CMD_IN_AUTOPOLL:
            return self._handle_in_autopoll(data)

        elif cmd == CMD_IN_JUMP_FOR_DEP:
            return self._handle_in_jump_for_dep(data)

        # === TARGET MODE COMMANDS ===
        elif cmd == CMD_TG_INIT_AS_TARGET:
            return self._handle_tg_init_as_target(data)

        elif cmd == CMD_TG_GET_DATA:
            return self._handle_tg_get_data()

        elif cmd == CMD_TG_GET_INITIATOR_CMD:
            return self._handle_tg_get_data()  # Same as TgGetData

        elif cmd == CMD_TG_SET_DATA:
            return self._handle_tg_set_data(data)

        elif cmd == CMD_TG_RESP_TO_INITIATOR:
            return self._handle_tg_set_data(data)  # Same as TgSetData

        elif cmd == CMD_TG_GET_TARGET_STATUS:
            return self._handle_tg_get_target_status()

        else:
            print(f"  [?] Unhandled: 0x{cmd:02X}")
            return bytes([0x01])

    def _handle_in_list_passive(self, data):
        if len(data) < 2:
            return bytes([0x00])
        max_tg = data[0]
        baud_rate = data[1]

        # Force restart discovery to ensure chip is actively polling
        self.nci.restart_discovery()
        time.sleep(0.1)

        # Wait for tag — discovery is already running
        found = self.nci.wait_for_tag(timeout=2.0)
        if not found:
            print("  [TAG] No target found")
            sys.stdout.flush()
            return bytes([0x00])  # 0 targets

        self.tag_number = 1
        uid = self.nci.tag_uid or b'\x00\x00\x00\x00'
        atqa = self.nci.tag_sens_res
        sak = self.nci.tag_sel_res
        print(f"  [TAG] UID={uid.hex()} ATQA={atqa:04X} SAK={sak:02X}")
        sys.stdout.flush()

        if baud_rate == 0x00:  # 106 kbps type A
            # PN53x InListPassiveTarget response format:
            # [NbTg] [Tg] [ATQA_lo] [ATQA_hi] [SAK] [NFCIDLength] [NFCID1...]
            # PN53x ATQA byte order: [ATQA_hi, ATQA_lo] (big-endian on wire)
            # libnfc sets abtAtqa[0] = MSB, abtAtqa[1] = LSB
            resp = bytes([0x01,  # NbTg = 1 target
                          0x01,  # Tg = target number 1
                          (atqa >> 8) & 0xFF, atqa & 0xFF,  # ATQA: hi, lo
                          sak,
                          len(uid)]) + uid
            # Append ATS length + ATS ONLY for ISO-DEP cards (SAK bit 5 set per ISO14443-3)
            # SAK & 0x20 indicates ISO14443-4 compliance
            if (sak & 0x20) and self.nci.tag_ats:
                resp += bytes([len(self.nci.tag_ats)]) + self.nci.tag_ats
            return resp
        return bytes([0x00])

    def _handle_in_autopoll(self, data):
        """Handle CMD_IN_AUTOPOLL (0x60) used by nfc-poll"""
        # data format: [PollNr] [Period] [Type1] [Type2] ...
        # We ignore the specific type filters and just poll for any tag
        if len(data) < 3:
            return bytes([0x00])  # 0 targets

        self.nci.restart_discovery()
        time.sleep(0.1)

        found = self.nci.wait_for_tag(timeout=2.0)
        if not found:
            return bytes([0x00])  # NbTg = 0

        self.tag_number = 1
        uid = self.nci.tag_uid or b'\x00\x00\x00\x00'
        atqa = self.nci.tag_sens_res
        sak = self.nci.tag_sel_res
        print(f"  [POLL] UID={uid.hex()} ATQA={atqa:04X} SAK={sak:02X}")
        sys.stdout.flush()

        # AutoPoll response: [NbTg] [Type1] [Length1] [TargetData1...]
        # TargetData is same format as InListPassiveTarget:
        #   [Tg] [ATQA_hi] [ATQA_lo] [SAK] [NFCIDLength] [NFCID1...]
        tgt_data = bytes([0x01,  # Tg
                          (atqa >> 8) & 0xFF, atqa & 0xFF,
                          sak,
                          len(uid)]) + uid
        if (sak & 0x20) and self.nci.tag_ats:
            tgt_data += bytes([len(self.nci.tag_ats)]) + self.nci.tag_ats

        # Type 0x10 = 106 kbps ISO14443-4A
        # Type 0x00 = Generic passive 106 kbps type A
        tag_type = 0x10 if (sak & 0x20) else 0x00

        return bytes([0x01, tag_type, len(tgt_data)]) + tgt_data

    def _handle_in_jump_for_dep(self, data):
        """Handle CMD_IN_JUMP_FOR_DEP (0x56) for P2P mode"""
        if len(data) < 2:
            return bytes([0x01])  # 0x01 = Timeout
            
        act_pass = data[0]
        baud_rate = data[1]
        
        print(f"  [DEP] InJumpForDEP called (ActPass={act_pass}, BR={baud_rate}). Starting DEP discovery...")
        sys.stdout.flush()

        self.nci._start_dep_discovery(baud_rate)
        found = self.nci.wait_for_tag(timeout=2.0)
        
        if not found or self.nci.tag_rf_intf != 0x03 or not self.nci.tag_atr_res:
            print("  [DEP] No valid P2P target found. Timing out.")
            sys.stdout.flush()
            return bytes([0x01])

        # A P2P target was found and activated!
        # The ATR_RES from NCI is: [Len] [0xD5] [0x01] [NFCID3 (10b)] [DID] [BS] [BR] [TO] [PP] [General Bytes...]
        atr_res = self.nci.tag_atr_res
        
        if len(atr_res) < 16 or atr_res[1] != 0xD5 or atr_res[2] != 0x01:
            print("  [DEP] Invalid ATR_RES format from target. Timing out.")
            sys.stdout.flush()
            return bytes([0x01])
            
        print("  [DEP] Target activated! Passing ATR_RES to libnfc.")
        sys.stdout.flush()

        # PN53x Response Format: [Status] [Tg] [NFCID3] [DID] [BS] [BR] [TO] [PP] [General Bytes...]
        # Which conveniently maps exactly to atr_res starting from byte 3.
        return bytes([0x00, 0x01]) + atr_res[3:]

    def _handle_in_data_exchange(self, data):
        if len(data) < 2:
            return bytes([0x01])
        tg = data[0]
        cmd_data = data[1:]
        print(f"  [APDU] InDataExchange tg={tg} data({len(cmd_data)}b): {cmd_data[:16].hex()}")
        sys.stdout.flush()
        # Mifare auth
        if len(cmd_data) >= 1 and cmd_data[0] in (MIFARE_CMD_AUTH_A, MIFARE_CMD_AUTH_B):
            return self._handle_mifare_auth(cmd_data)
        resp = self.nci.transceive_data(cmd_data, timeout=3.0)
        if not resp:
            print(f"  [APDU] No response from card")
            sys.stdout.flush()
            return bytes([0x01])
        print(f"  [APDU] Response ({len(resp)}b): {resp[:16].hex()}{'...' if len(resp)>16 else ''}")
        sys.stdout.flush()
        return bytes([0x00]) + resp

    def _handle_in_communicate_thru(self, data):
        if not data:
            return bytes([0x01])

        bit_framing = getattr(self, 'bit_framing', 0)

        # === Raw ISO 14443-3A commands (for nfc-mfsetuid, nfc-anticol) ===

        # REQA (0x26) or WUPA (0x52) — sent as 7-bit short frame
        if data[0] in (0x26, 0x52) and (bit_framing == 7 or len(data) == 1):
            print(f"  [RAW] {'REQA' if data[0]==0x26 else 'WUPA'} — returning cached ATQA")
            sys.stdout.flush()
            if self.nci.tag_atqa:
                return bytes([0x00]) + self.nci.tag_atqa
            elif self.nci.tag_active:
                return bytes([0x00, 0x04, 0x00])  # Default ATQA
            else:
                # No tag — try to activate
                self.nci.restart_discovery()
                self.nci.wait_for_tag(timeout=2.0)
                if self.nci.tag_atqa:
                    return bytes([0x00]) + self.nci.tag_atqa
                return bytes([0x01])  # Timeout error

        # ANTICOLLISION CL1 (0x93 0x20)
        if len(data) >= 2 and data[0] == 0x93 and data[1] == 0x20:
            print(f"  [RAW] ANTICOL CL1 — returning cached UID")
            sys.stdout.flush()
            uid = self.nci.tag_uid or bytes([0x01, 0x02, 0x03, 0x04])
            if len(uid) == 4:
                bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
                return bytes([0x00]) + uid + bytes([bcc])
            elif len(uid) == 7:
                # Double-size UID: first cascade
                ct = 0x88
                bcc = ct ^ uid[0] ^ uid[1] ^ uid[2]
                return bytes([0x00, ct]) + uid[:3] + bytes([bcc])
            return bytes([0x00]) + uid[:4] + bytes([0x00])

        # SELECT CL1 (0x93 0x70 + UID + BCC)
        if len(data) >= 7 and data[0] == 0x93 and data[1] == 0x70:
            print(f"  [RAW] SELECT CL1 — returning cached SAK")
            sys.stdout.flush()
            sak = self.nci.tag_sak_byte if self.nci.tag_sak_byte is not None else 0x08
            return bytes([0x00, sak])

        # ANTICOLLISION CL2 (0x95 0x20) — for 7-byte UIDs
        if len(data) >= 2 and data[0] == 0x95 and data[1] == 0x20:
            print(f"  [RAW] ANTICOL CL2 — returning UID bytes 3-6")
            sys.stdout.flush()
            uid = self.nci.tag_uid or bytes([0x01, 0x02, 0x03, 0x04])
            if len(uid) >= 7:
                uid_part = uid[3:7]
                bcc = uid_part[0] ^ uid_part[1] ^ uid_part[2] ^ uid_part[3]
                return bytes([0x00]) + uid_part + bytes([bcc])
            return bytes([0x01])

        # SELECT CL2 (0x95 0x70)
        if len(data) >= 7 and data[0] == 0x95 and data[1] == 0x70:
            print(f"  [RAW] SELECT CL2 — returning cached SAK")
            sys.stdout.flush()
            sak = self.nci.tag_sak_byte if self.nci.tag_sak_byte is not None else 0x08
            return bytes([0x00, sak])

        # Magic card backdoor commands (0x40, 0x43) — 7-bit
        if data[0] in (0x40, 0x43) and (bit_framing == 7 or len(data) == 1):
            print(f"  [RAW] Magic backdoor 0x{data[0]:02X} — sending ACK")
            sys.stdout.flush()
            return bytes([0x00, 0x0A])  # ACK nibble

        # === Standard ISO 14443-4 commands ===

        # RATS (0xE0) — already done by NCI, return cached ATS
        if data[0] == 0xE0:
            print(f"  [XCEIVE] RATS intercepted — returning cached ATS")
            sys.stdout.flush()
            if self.nci.tag_ats and len(self.nci.tag_ats) > 0:
                return bytes([0x00]) + self.nci.tag_ats
            else:
                return bytes([0x00, 0x05, 0x78, 0x80, 0x80, 0x00])

        # DESELECT (S-block) — 0xC2
        if data[0] == 0xC2:
            return bytes([0x00, 0xC2])

        # HALT — 0x50 0x00
        if len(data) >= 2 and data[0] == 0x50 and data[1] == 0x00:
            return bytes([0x00])

        # Regular data — forward through NCI
        resp = self.nci.transceive_data(data, timeout=3.0)
        if not resp:
            print(f"  [XCEIVE] InCommunicateThru: no response")
            sys.stdout.flush()
            return bytes([0x01])
        return bytes([0x00]) + resp

    def _handle_mifare_auth(self, data):
        """Handle MIFARE Classic authentication.
        Format: [AUTH_CMD] [BLOCK] [KEY 6B] [UID 4B]
        Returns: [0x00] on success, [0x14] on failure"""
        if len(data) < 12:
            print(f"  [MF_AUTH] Short auth data ({len(data)}b), need 12")
            sys.stdout.flush()
            return bytes([0x14])  # MIFARE auth error
        auth_cmd = data[0]  # 0x60=KeyA, 0x61=KeyB
        block = data[1]
        key = data[2:8]
        uid = data[8:12]
        print(f"  [MF_AUTH] {'KeyA' if auth_cmd==0x60 else 'KeyB'} block={block} key={key.hex()} uid={uid.hex()}")
        sys.stdout.flush()
        # Send auth through NCI
        auth_data = bytes([auth_cmd, block]) + key + uid
        try:
            resp = self.nci.transceive_data(auth_data, timeout=2.0)
            if resp:
                # Check if card returned error (SW1=68/6E = wrong class/not supported)
                if len(resp) >= 2 and resp[-2] in (0x68, 0x69, 0x6A, 0x6E):
                    print(f"  [MF_AUTH] Card rejected auth: {resp.hex()}")
                    sys.stdout.flush()
                    return bytes([0x14])
                self.nci.authenticated = True
                print(f"  [MF_AUTH] Success")
                sys.stdout.flush()
                return bytes([0x00])
        except Exception as e:
            print(f"  [MF_AUTH] Exception: {e}")
            sys.stdout.flush()
        print(f"  [MF_AUTH] Failed (timeout or NACK)")
        sys.stdout.flush()
        return bytes([0x14])  # MIFARE NACK

    def _handle_tg_init_as_target(self, data):
        """Handle TgInitAsTarget — switch to card emulation mode"""
        # PN53x TgInitAsTarget frame format:
        # [Mode] [MifareParams 6B] [FelicaParams 18B] [NFCID3t 10B] [Gt_len] [Gt...] [Tk_len] [Tk...]
        mode = data[0] if len(data) > 0 else 0x00

        # Extract MIFARE params (SENS_RES + NFCID1[3] + SEL_RES)
        sens_res = 0x0044  # default
        nfcid1 = None
        sel_res = 0x20  # ISO-DEP capable
        nfcid3 = None

        if len(data) >= 7:
            sens_res = (data[1] << 8) | data[2]
            nfcid1 = data[3:6]  # 3-byte NFCID1 from MIFARE params
            sel_res = data[6]

        # Extract NFCID3t if present (after MifareParams[6] + FelicaParams[18])
        if len(data) >= 35:
            nfcid3 = data[25:35]

        print(f"  [TG] InitAsTarget mode=0x{mode:02X} SENS_RES=0x{sens_res:04X} SEL_RES=0x{sel_res:02X}")
        sys.stdout.flush()

        # Configure NCI for listen mode
        self.nci.start_listen_mode(
            sens_res=sens_res,
            nfcid1=nfcid1,
            sel_res=sel_res,
            nfcid3=nfcid3
        )

        # Wait for external reader to activate us
        print("  [TG] Waiting for external reader...")
        sys.stdout.flush()
        activated = self.nci.wait_for_listen_activation(timeout=30.0)
        if not activated:
            print("  [TG] Timeout — no reader found")
            sys.stdout.flush()
            self.nci.stop_listen_mode()
            return bytes([0x01])  # Timeout error

        print("  [TG] Activated by reader!")
        sys.stdout.flush()

        # PN53x TgInitAsTarget response:
        # [Mode] [InitiatorCommand...]
        # Mode: bit 0-2 = baud rate, bit 3 = ISO/IEC 14443-4
        tg_mode = 0x08 if sel_res & 0x20 else 0x00  # ISO-DEP if SAK bit 6 set

        # Get any initial data from the reader
        init_data = self.nci.wait_for_initiator_data(timeout=2.0)
        if init_data:
            return bytes([tg_mode]) + init_data
        return bytes([tg_mode])

    def _handle_tg_get_data(self):
        """Handle TgGetData / TgGetInitiatorCommand — receive data from reader"""
        data = self.nci.wait_for_initiator_data(timeout=5.0)
        if data is None:
            print("  [TG] No data from reader (timeout)")
            sys.stdout.flush()
            return bytes([0x05])  # Timeout
        print(f"  [TG] Got {len(data)}b from reader")
        sys.stdout.flush()
        return bytes([0x00]) + data

    def _handle_tg_set_data(self, data):
        """Handle TgSetData / TgResponseToInitiator — send data to reader"""
        if not data:
            return bytes([0x27])  # Invalid param
        if not self.nci.listen_activated:
            return bytes([0x25])  # Target released
        self.nci.send_to_initiator(data)
        print(f"  [TG] Sent {len(data)}b to reader")
        sys.stdout.flush()
        return bytes([0x00])

    def _handle_tg_get_target_status(self):
        """Handle TgGetTargetStatus — return current target state"""
        if self.nci.listen_activated:
            # State=1 (activated), BaudRate=0 (106kbps)
            return bytes([0x01, 0x00])
        # State=0 (idle)
        return bytes([0x00, 0x00])

    def run(self):
        """Main loop"""
        print("+" + "="*54 + "+")
        print("|  PN53x Bridge - libnfc <-> NFCBinder NCI Translator  |")
        print("+" + "="*54 + "+")
        print()

        print("[1] Connecting to nfcbinder daemon...")
        if not self.nci.connect():
            return 1
        print("  [+] Connected")

        print("[2] Creating pseudo-terminal...")
        if not self.setup_pty():
            return 1
        print(f"  [+] PTY: {self.slave_path}")
        print(f"  [+] Link: {PTY_LINK}")

        # Pre-start discovery so tags are detected BEFORE libnfc even connects
        print("[3] Starting RF discovery...")
        self.nci.start_discovery()
        print("  [+] RF field active")

        print()
        print(f'  READY! Use: nfc-list -d pn532_uart:{PTY_LINK}:115200')
        print()
        sys.stdout.flush()

        buf = b''
        while self.running:
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.5)
                if not r:
                    continue

                chunk = os.read(self.master_fd, 4096)
                if not chunk:
                    continue
                # Verbose hex of incoming bytes (helps debug new clients)
                print(f"  [PN53x RX] {len(chunk)}b: {chunk.hex()}")
                sys.stdout.flush()

                # SESSION BOUNDARY DETECTION:
                # libnfc's pn532_uart driver sends this exact 16-byte wakeup
                # at the start of EVERY open() (from libnfc/drivers/pn532_uart.c):
                #   0x55, 0x55, 0x00*14
                # followed by SAMConfiguration. We detect ANY of:
                #   (a) 0x55 0x55 0x00 0x00 ... pattern -> classic wakeup
                #   (b) 5+ consecutive 0x00 bytes at start of chunk -> partial wakeup
                #   (c) chunk begins with bytes BEFORE 00 00 FF preamble that look like padding
                # When detected, flush ALL state (treat as new client session).
                wake_idx = -1
                # Scan for the pn532_wakeup_preamble signature
                if b'\x55\x55\x00\x00\x00\x00' in chunk:
                    wake_idx = chunk.index(b'\x55\x55\x00\x00\x00\x00')
                elif chunk.startswith(b'\x55\x55'):
                    wake_idx = 0

                if wake_idx >= 0:
                    print(f"  [PN53x] *** NEW SESSION DETECTED (wakeup at idx={wake_idx}) — flushing ***")
                    sys.stdout.flush()
                    # Skip past the wakeup padding: find first 0x00 0x00 0xFF after wake_idx
                    skip_to = len(chunk)  # default: drop everything
                    for j in range(wake_idx, len(chunk) - 2):
                        if chunk[j] == 0x00 and chunk[j+1] == 0x00 and chunk[j+2] == 0xFF:
                            skip_to = j
                            break
                    # Drop everything before the first real frame
                    buf = b''  # Drop prior session leftovers
                    chunk = chunk[skip_to:]
                    # Reset NCI state for fresh session
                    self.nci.tag_active = False
                    self.nci.authenticated = False
                    with self.nci.lock:
                        self.nci.pending_data.clear()
                    # Mark expected post-wakeup phase: drop any stray pre-init frames
                    # (e.g. InRelease leftovers from prior client that the kernel
                    # buffered but delivered after the wakeup chunk). We expect
                    # libnfc init to be: SAMConfiguration -> Diagnose -> ...
                    self._post_wakeup_drain = True

                buf += chunk

                # Strip any remaining leading 0x55 bytes (partial wakeup tails)
                while buf and buf[0] == 0x55:
                    buf = buf[1:]
                # Also skip any stray null bytes that aren't part of a frame
                # preamble (a real frame starts with 00 00 FF; any 0x00 NOT
                # followed by another 0x00 or 0xFF is junk).
                while len(buf) >= 2 and buf[0] == 0x00 and buf[1] not in (0x00, 0xFF):
                    print(f"  [PN53x] dropping stray byte 0x{buf[0]:02X}")
                    sys.stdout.flush()
                    buf = buf[1:]

                # Process PN53x frames
                while len(buf) >= 6:
                    # Find 00 00 FF start sequence (preamble + start code)
                    start = -1
                    for i in range(len(buf) - 2):
                        if buf[i] == 0x00 and buf[i+1] == 0x00 and buf[i+2] == 0xFF:
                            start = i
                            break
                    # Also try without preamble: just 00 FF
                    if start < 0:
                        for i in range(len(buf) - 1):
                            if buf[i] == 0x00 and buf[i+1] == 0xFF:
                                start = i - 1 if i > 0 else i
                                break
                    if start < 0:
                        buf = buf[-2:]
                        break

                    if start > 0:
                        buf = buf[start:]

                    # Find 00 FF in buffer
                    ff_pos = -1
                    for i in range(len(buf) - 1):
                        if buf[i] == 0x00 and buf[i+1] == 0xFF:
                            ff_pos = i
                            break
                    if ff_pos < 0:
                        break

                    after_ff = ff_pos + 2

                    if len(buf) < after_ff + 2:
                        break

                    # ACK: 00 FF 00 FF 00
                    if buf[after_ff] == 0x00 and buf[after_ff+1] == 0xFF:
                        end = after_ff + 3 if len(buf) > after_ff + 2 else after_ff + 2
                        buf = buf[end:]
                        continue

                    # NACK: 00 FF FF 00 00
                    if buf[after_ff] == 0xFF and buf[after_ff+1] == 0x00:
                        end = after_ff + 3 if len(buf) > after_ff + 2 else after_ff + 2
                        buf = buf[end:]
                        continue

                    # Normal frame
                    length = buf[after_ff]
                    lcs = buf[after_ff + 1]
                    if (length + lcs) & 0xFF != 0:
                        buf = buf[after_ff:]
                        continue

                    # Full frame: [preamble 00] [00 FF] [LEN LCS] [payload] [DCS] [postamble 00]
                    frame_end = after_ff + 2 + length + 2
                    if len(buf) < frame_end:
                        break  # Need more data

                    payload = buf[after_ff+2 : after_ff+2+length]
                    buf = buf[frame_end:]

                    if len(payload) < 2:
                        continue

                    tfi = payload[0]
                    cmd = payload[1]
                    cmd_data = payload[2:]

                    if tfi != PN53x_TFI_HOST:
                        continue

                    # Post-wakeup drain: discard any straggler frame that is NOT
                    # SAMConfiguration (the expected first command after wakeup).
                    # These come from the kernel PTY buffer of the previous
                    # client that was delivered late.
                    if getattr(self, '_post_wakeup_drain', False):
                        if cmd == CMD_SAM_CONFIGURATION:
                            self._post_wakeup_drain = False
                            print("  [PN53x] post-wakeup drain ended (SAMConfig seen)")
                            sys.stdout.flush()
                        else:
                            print(f"  [PN53x] DRAINING leftover cmd 0x{cmd:02X} from prior session")
                            sys.stdout.flush()
                            # Still send ACK so the caller (if alive) doesn't retry
                            os.write(self.master_fd, PN53x_ACK)
                            continue

                    # Send ACK immediately
                    os.write(self.master_fd, PN53x_ACK)

                    # Process command and send response
                    resp_data = self.handle_command(cmd, cmd_data)
                    if resp_data is None:
                        resp_data = bytes([0x01])

                    resp_frame = self._build_response(cmd, resp_data)
                    print(f"  [PN53x ->] resp {len(resp_frame)}b cmd=0x{cmd+1:02X}")
                    sys.stdout.flush()
                    os.write(self.master_fd, resp_frame)

            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                if e.errno == errno.EIO:
                    # PTY slave was closed by client — flush state for
                    # the next open() / new client connection.
                    print("  [PN53x] PTY EIO — client disconnected, resetting buffer")
                    sys.stdout.flush()
                    buf = b''
                    self.nci.tag_active = False
                    self.nci.authenticated = False
                    with self.nci.lock:
                        self.nci.pending_data.clear()
                    time.sleep(0.1)
                    continue
                raise
            except KeyboardInterrupt:
                break

        print("\n[*] Shutting down...")
        self.nci.close()
        try:
            os.unlink(PTY_LINK)
        except OSError:
            pass
        return 0


def main():
    signal.signal(signal.SIGINT, lambda s, f: None)
    bridge = PN53xBridge()
    sys.exit(bridge.run())


if __name__ == "__main__":
    main()
