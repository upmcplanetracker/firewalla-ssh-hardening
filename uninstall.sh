#!/bin/bash
# uninstall.sh — remove the hardening for this boot and stop it re-applying at the next one.

set -Eeuo pipefail

readonly DEST=/home/pi/.firewalla/config/post_main.d/ssh-hardening.sh

[[ -x $DEST ]] || { echo "Not installed: $DEST"; exit 0; }
"$DEST" remove
rm -f "$DEST"
echo "Removed. sshd is back to Firewalla's default crypto settings."
