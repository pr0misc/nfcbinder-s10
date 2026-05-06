#!/system/bin/sh
# ══════════════════════════════════════════════════════
#  Magisk Late Boot Service — Kali NFC Bridge
#  Ensures bridge is deployed into chroot after every boot
#  Author: Qazi Anwar (pr0misc)
# ══════════════════════════════════════════════════════

MODDIR=${0%/*}

# Read chroot path from config
CHROOT_PATH=""
if [ -f "$MODDIR/chroot_path.conf" ]; then
    CHROOT_PATH=$(cat "$MODDIR/chroot_path.conf")
fi

# Fallback detection
if [ -z "$CHROOT_PATH" ] || [ ! -d "$CHROOT_PATH" ]; then
    if [ -d /data/local/nhsystem/kali-arm64 ]; then
        CHROOT_PATH="/data/local/nhsystem/kali-arm64"
    elif [ -d /data/local/nhsystem/kalifs ]; then
        CHROOT_PATH="/data/local/nhsystem/kalifs"
    fi
fi

# Install bridge into chroot if available
if [ -n "$CHROOT_PATH" ] && [ -d "$CHROOT_PATH" ]; then
    mkdir -p "$CHROOT_PATH/usr/local/bin"
    cp "$MODDIR/pn53x_bridge.py" "$CHROOT_PATH/usr/local/bin/pn53x_bridge"
    chmod 755 "$CHROOT_PATH/usr/local/bin/pn53x_bridge"

    # Ensure libnfc config exists
    mkdir -p "$CHROOT_PATH/etc/nfc"
    if [ ! -f "$CHROOT_PATH/etc/nfc/libnfc.conf" ]; then
        cat > "$CHROOT_PATH/etc/nfc/libnfc.conf" << 'EOF'
device.name = "NFCBinder"
device.connstring = "pn532_uart:/dev/nfcbinder:115200"
allow_autoscan = false
allow_intrusive_scan = false
EOF
        chmod 644 "$CHROOT_PATH/etc/nfc/libnfc.conf"
    fi
fi
