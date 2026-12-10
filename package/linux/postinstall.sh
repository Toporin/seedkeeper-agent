#!/bin/sh
# .deb/.rpm: apply the passkeys udev rule (/dev/uhid for the user at the seat), and start the smartcard service
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
    modprobe uhid 2>/dev/null || true
    udevadm trigger --action=change --sysname-match=uhid || true
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now pcscd.socket >/dev/null 2>&1 || true
fi
exit 0
