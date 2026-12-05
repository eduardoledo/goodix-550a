#!/bin/bash
# Enable fingerprint (pam_fprintd) for sudo, su and polkit, before the password.
# Login (plasmalogin) is left untouched; the lock screen already uses kde-fingerprint.
# Run as root. Undo with pam-fprint-undo.sh.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

LINE='auth       sufficient  pam_fprintd.so max-tries=3 timeout=10'
STAMP=bak-fprint

# polkit-1 lives in /usr/lib/pam.d (package-owned); an /etc/pam.d copy overrides it.
if [ ! -f /etc/pam.d/polkit-1 ]; then
    cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1
    touch /etc/pam.d/.polkit-1.created-by-fprint
fi

for f in sudo su polkit-1; do
    p=/etc/pam.d/$f
    if grep -q pam_fprintd.so "$p"; then
        echo "$p: already has pam_fprintd, skipping"
        continue
    fi
    [ -f "$p.$STAMP" ] || cp -p "$p" "$p.$STAMP"
    if [ "$f" = su ]; then
        # keep pam_rootok first so root can su without a finger
        sed -i "/pam_rootok.so/a $LINE" "$p"
    else
        # insert before the first auth line
        awk -v l="$LINE" '!done && /^auth/ {print l; done=1} {print}' "$p" > "$p.new"
        cat "$p.new" > "$p" && rm "$p.new"
    fi
    echo "== $p"; grep -n auth "$p"
done
echo PAM_OK
