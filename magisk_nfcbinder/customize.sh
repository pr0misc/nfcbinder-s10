#!/system/bin/sh
##########################################################################################
#
#  customize.sh — Magisk Module Install Script
#  Kali NetHunter Native NFC Bridge by Qazi Anwar (pr0misc)
#
#  Target Device: Samsung Galaxy S10 (beyond0lte/beyond1lte/beyond2lte)
#  Architecture: ARM64 (aarch64) only
#
##########################################################################################

SKIPUNZIP=0

# ── Device Validation ──────────────────────────────────────────────────────────

ui_print ""
ui_print "  ╔═══════════════════════════════════════════╗"
ui_print "  ║  Kali NetHunter Native NFC Bridge v1.0    ║"
ui_print "  ║  Author: Qazi Anwar (pr0misc)             ║"
ui_print "  ╚═══════════════════════════════════════════╝"
ui_print ""

# Check architecture
ARCH=$(getprop ro.product.cpu.abi)
if [ "$ARCH" != "arm64-v8a" ]; then
    abort "  [!] FATAL: This module requires ARM64 (aarch64). Detected: $ARCH"
fi

# Check for Samsung device
MANUFACTURER=$(getprop ro.product.manufacturer | tr '[:upper:]' '[:lower:]')
if [ "$MANUFACTURER" != "samsung" ]; then
    ui_print "  ⚠ WARNING: This module is built for Samsung Galaxy S10."
    ui_print "    Detected manufacturer: $MANUFACTURER"
    ui_print "    The NFC HAL binary may not work on your device."
    ui_print "    Continuing anyway in 5 seconds..."
    sleep 5
fi

# Check for Samsung NFC HAL service
if ! getprop init.svc.vendor.sec_nfc_hal_service > /dev/null 2>&1; then
    NFC_HAL_STATUS=$(getprop init.svc.vendor.sec_nfc_hal_service)
    if [ -z "$NFC_HAL_STATUS" ]; then
        ui_print "  ⚠ WARNING: Samsung NFC HAL service not detected."
        ui_print "    vendor.sec_nfc_hal_service is missing."
        ui_print "    NFC bridge may not function on this device."
        sleep 3
    fi
fi

# Check for Kali chroot
CHROOT_PATH=""
if [ -d /data/local/nhsystem/kali-arm64 ]; then
    CHROOT_PATH="/data/local/nhsystem/kali-arm64"
elif [ -d /data/local/nhsystem/kalifs ]; then
    CHROOT_PATH="/data/local/nhsystem/kalifs"
fi

if [ -z "$CHROOT_PATH" ]; then
    ui_print "  ⚠ WARNING: No Kali NetHunter chroot found."
    ui_print "    Install NetHunter chroot first for full functionality."
    ui_print "    Expected at: /data/local/nhsystem/kali-arm64"
    sleep 3
fi

# ── Install Files ──────────────────────────────────────────────────────────────

ui_print "  [1/4] Setting up system binaries..."

# Create system/xbin overlay directory
mkdir -p "$MODPATH/system/xbin"

# Move binaries to xbin overlay (Magisk will mount these into /system/xbin)
cp "$MODPATH/nfcbinder" "$MODPATH/system/xbin/nfcbinder"
cp "$MODPATH/nfc-start" "$MODPATH/system/xbin/nfc-start"
cp "$MODPATH/nfc-stop" "$MODPATH/system/xbin/nfc-stop"

# Set permissions on the overlaid files
set_perm "$MODPATH/system/xbin/nfcbinder" 0 0 0755
set_perm "$MODPATH/system/xbin/nfc-start" 0 0 0755
set_perm "$MODPATH/system/xbin/nfc-stop" 0 0 0755

ui_print "  [2/4] Installing bridge to Kali chroot..."

# Install pn53x_bridge.py into the chroot
if [ -n "$CHROOT_PATH" ]; then
    mkdir -p "$CHROOT_PATH/usr/local/bin"
    cp "$MODPATH/pn53x_bridge.py" "$CHROOT_PATH/usr/local/bin/pn53x_bridge"
    chmod 755 "$CHROOT_PATH/usr/local/bin/pn53x_bridge"
    cp "$MODPATH/emv_reader.py" "$CHROOT_PATH/usr/local/bin/emv_reader.py"
    chmod 755 "$CHROOT_PATH/usr/local/bin/emv_reader.py"

    # Create libnfc config if it doesn't exist
    mkdir -p "$CHROOT_PATH/etc/nfc"
    if [ ! -f "$CHROOT_PATH/etc/nfc/libnfc.conf" ]; then
        cat > "$CHROOT_PATH/etc/nfc/libnfc.conf" << 'LIBNFC_EOF'
# libnfc configuration for NFCBinder
device.name = "NFCBinder"
device.connstring = "pn532_uart:/dev/nfcbinder:115200"
allow_autoscan = false
allow_intrusive_scan = false
LIBNFC_EOF
        chmod 644 "$CHROOT_PATH/etc/nfc/libnfc.conf"
    fi
    ui_print "    Bridge installed to chroot"
else
    ui_print "    ⚠ Skipped (no chroot found)"
fi

ui_print "  [3/4] Writing chroot path configuration..."

# Save detected chroot path for scripts to use
echo "$CHROOT_PATH" > "$MODPATH/chroot_path.conf"
chmod 644 "$MODPATH/chroot_path.conf"

ui_print "  [4/4] Cleaning up module directory..."

# Remove raw files from module root (they live in system/xbin now)
# Keep pn53x_bridge.py and service.sh in module root for service.sh to use
rm -f "$MODPATH/nfcbinder" 2>/dev/null
rm -f "$MODPATH/nfc-start" 2>/dev/null
rm -f "$MODPATH/nfc-stop" 2>/dev/null

ui_print ""
ui_print "  ╔═══════════════════════════════════════════╗"
ui_print "  ║  ✓ Installation Complete                  ║"
ui_print "  ║                                           ║"
ui_print "  ║  After reboot, run as root:               ║"
ui_print "  ║    su -c 'nfc-start'                      ║"
ui_print "  ║                                           ║"
ui_print "  ║  To restore normal NFC:                   ║"
ui_print "  ║    su -c 'nfc-stop'                       ║"
ui_print "  ╚═══════════════════════════════════════════╝"
ui_print ""
