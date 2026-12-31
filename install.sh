#!/bin/bash
# install.sh — install ssh-hardening.sh into Firewalla's post_main.d and apply it.
#
# Run as pi on the Firewalla from a checkout/download of this repo:
#   ./install.sh
#
# Refuses to install unless pi already has an SSH key the policy accepts
# (ED25519 / ED25519-SK / ECDSA P-384 or P-521 / ML-DSA / RSA >= 3072), so you can't harden your way out of access.

set -Eeuo pipefail

SRC_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SRC_DIR
readonly SRC=$SRC_DIR/ssh-hardening.sh
readonly DEST_DIR=/home/pi/.firewalla/config/post_main.d
readonly DEST=$DEST_DIR/ssh-hardening.sh

die() { echo "ERROR: $*" >&2; exit 1; }

[[ -d /home/pi/.firewalla ]] || die "not a Firewalla (/home/pi/.firewalla missing)"
[[ -f $SRC ]] || die "ssh-hardening.sh not found next to install.sh"
bash -n "$SRC" || die "ssh-hardening.sh has syntax errors"

echo "== Checking for an established, policy-compatible SSH key for pi"
bash "$SRC" preflight || exit 1   # prints key-setup steps on failure

echo "== Installing $DEST"
install -d "$DEST_DIR"
# Via a temp file (not *.sh, so Firewalla never runs it): a copy cut short by a full disk or a power
# loss must not replace a working hook. bash would run a truncated one without any error.
TMP=$(mktemp "$DEST_DIR/.ssh-hardening.XXXXXX")
trap 'rm -f -- "$TMP"' EXIT
install -m 0755 "$SRC" "$TMP"
cmp -s -- "$SRC" "$TMP" || die "incomplete copy of $SRC (disk full?)"
sync -- "$TMP"
mv -f -- "$TMP" "$DEST"

echo "== Applying"
"$DEST" apply

echo "== Verifying"
"$DEST" check

cat <<'EOF'

Installed. Before closing this session, open a NEW terminal and confirm:
  ssh pi@<firewalla-ip>
It re-applies on every boot and whenever sshd_config changes.
Logs: sudo journalctl -t firewalla-ssh-hardening -b --no-pager
Settings: cp ssh-hardening.conf.example ~/.firewalla/config/ssh-hardening.conf (see CONFIGURATION.md)
EOF
