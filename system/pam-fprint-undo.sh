#!/bin/bash
# Revert pam-fprint-install.sh. Run as root.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
for f in sudo su polkit-1; do
    p=/etc/pam.d/$f
    [ -f "$p.bak-fprint" ] && cat "$p.bak-fprint" > "$p" && rm "$p.bak-fprint" && echo "restored $p"
done
if [ -f /etc/pam.d/.polkit-1.created-by-fprint ]; then
    rm /etc/pam.d/polkit-1 /etc/pam.d/.polkit-1.created-by-fprint
    echo "removed /etc/pam.d/polkit-1 (falls back to /usr/lib/pam.d/polkit-1)"
fi
echo UNDO_OK
