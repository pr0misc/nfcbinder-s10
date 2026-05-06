#!/system/bin/sh
# ══════════════════════════════════════════════════════
#  NFCBinder Uninstall — Clean removal
#  Author: Qazi Anwar (pr0misc)
# ══════════════════════════════════════════════════════

# Kill any running instances
pkill -f pn53x_bridge 2>/dev/null
pkill -9 nfcbinder 2>/dev/null

# Remove socket
rm -f /data/local/tmp/nfcbinder.sock

# Unmount chroot bind mounts
CHROOT=""
if [ -d /data/local/nhsystem/kali-arm64 ]; then
    CHROOT="/data/local/nhsystem/kali-arm64"
elif [ -d /data/local/nhsystem/kalifs ]; then
    CHROOT="/data/local/nhsystem/kalifs"
fi

if [ -n "$CHROOT" ]; then
    umount "$CHROOT/data/local/tmp" 2>/dev/null
    # Remove bridge from chroot
    rm -f "$CHROOT/usr/local/bin/pn53x_bridge"
fi

# Restore NFC if it was seized
start vendor.sec_nfc_hal_service 2>/dev/null
svc nfc enable 2>/dev/null
