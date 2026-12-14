#!/usr/bin/env bash
# Run once as the IAP SSH administrator on the approved, fresh Debian 13 VM.
set -euo pipefail
umask 077
mode=$1
expiry=$2
[[ $mode == full || $mode == continuity ]]
[[ $expiry =~ ^[0-9]{10}$ ]]
[[ $(uname -m) == x86_64 ]]
src=$(cd "$(dirname "$0")" && pwd)
cd "$src"
if id filpilot >/dev/null 2>&1 || [[ -e /opt/fil-phase2 ]]; then
    echo "Dedicated fresh host required" >&2
    exit 1
fi
bash "$src/prepare-linux.sh"
sudo apt-get install -y --no-install-recommends nftables openssl sudo
sudo useradd -m -s /usr/sbin/nologin filpilot
sudo install -d -m 755 /opt/fil-phase2 /opt/fil-phase2/bin
sudo install -m 644 ./*.py ./*.sh ./phase1.diff ./baseline.json /opt/fil-phase2/
sudo install -m 755 filter.py /usr/local/sbin/fil-phase2-filter
sudo install -m 755 "$HOME/recovery-tools/lotus" /opt/fil-phase2/bin/lotus
for tool in forest forest-cli forest-tool; do
    mapfile -t files < <(find "$HOME/recovery-tools/forest-release" -type f -name "$tool")
    [[ ${#files[@]} == 1 ]]
    sudo install -m 755 "${files[0]}" "/opt/fil-phase2/bin/$tool"
done
printf '%s\n' 'filpilot ALL=(root) NOPASSWD: /usr/local/sbin/fil-phase2-filter block, /usr/local/sbin/fil-phase2-filter status' > filter.sudoers
sudo visudo -cf filter.sudoers
sudo install -m 440 filter.sudoers /etc/sudoers.d/fil-phase2
sudo /usr/local/sbin/fil-phase2-filter install "$mode"
cd /opt/fil-phase2
sudo -u filpilot python3 -B -m unittest -v test_pilot
duration=$((expiry - $(date +%s) - 480))
(( duration > 900 ))
sudo systemd-run --unit=fil-phase2 --uid=filpilot --working-directory=/opt/fil-phase2 \
    --property="RuntimeMaxSec=$duration" --property=KillMode=control-group \
    --setenv=HOME=/home/filpilot \
    --setenv=PATH=/opt/fil-phase2/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /usr/bin/python3 -u -B pilot.py run --mode "$mode" --work /home/filpilot/run --expires "$expiry"
