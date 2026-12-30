#!/usr/bin/env bash
# Integration test for disposable GitHub-hosted Ubuntu VMs only.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
dir="${RUNNER_TEMP:?}/packages"
debs=("$dir"/*.deb)
rpms=("$dir"/*.rpm)
unit=cheesewaf-pkg.service
state=/var/lib/cheesewaf-pkg/data
override="/run/systemd/system/$unit.d"
[[ ${#debs[@]} == 1 && ${#rpms[@]} == 1 ]]
deb="${debs[0]}"
rpm="${rpms[0]}"
[[ -f "$deb" && -f "$rpm" ]]
[[ ! -e /usr/bin/cheesewaf && ! -e /usr/lib/systemd/system/$unit && ! -e "$override" ]]
[[ ! -e /var/lib/cheesewaf-pkg && -d /run/systemd/system ]]
if dpkg-query -W cheesewaf >/dev/null 2>&1; then exit 1; fi

# The temporary root has no distro metadata or CA packages: this checks the
# RPM transaction and file ownership, not Fedora dependency resolution.
rpm_root="$(mktemp -d)"
sudo rpm --root "$rpm_root" --dbpath /var/lib/rpm -i --nodeps "$rpm"
cmp "$rpm_root/usr/bin/cheesewaf" "$RUNNER_TEMP/server/cheesewaf"
"$rpm_root/usr/bin/cheesewaf" version
sudo rpm --root "$rpm_root" --dbpath /var/lib/rpm -e cheesewaf
[[ ! -e "$rpm_root/usr/bin/cheesewaf" ]]

cleanup() {
  sudo systemctl stop "$unit" >/dev/null 2>&1 || true
  sudo dpkg --remove cheesewaf >/dev/null 2>&1 || true
}
trap cleanup EXIT
sudo dpkg -i "$deb"
systemd-analyze verify "/usr/lib/systemd/system/$unit"
if systemctl is-enabled --quiet "$unit" || systemctl is-active --quiet "$unit"; then
  echo "Installing the package must not start or enable the service" >&2
  exit 1
fi

# Exercise the installed unit with its own loopback, including a reinstall.
sudo mkdir "$override"
sudo tee "$override/test.conf" >/dev/null <<'EOF'
[Service]
PrivateNetwork=yes
Restart=no
ExecStartPost=/usr/bin/curl --silent --insecure --fail --retry-all-errors --retry 30 --retry-delay 1 --max-time 3 --output /dev/null https://127.0.0.1:9443/health/ready
EOF
start() {
  sudo systemctl daemon-reload
  sudo systemctl start "$unit"
  systemctl is-active --quiet "$unit"
  sudo test -s "$state/config/cheesewaf.yaml"
  [[ "$(systemctl show -p MainPID --value "$unit")" != 0 ]]
}
start
sudo test -s "$state/setup.url"
sudo systemctl stop "$unit"
config_before="$(sudo sha256sum "$state/config/cheesewaf.yaml")"
sudo dpkg -i "$deb"
[[ "$(sudo sha256sum "$state/config/cheesewaf.yaml")" == "$config_before" ]]
start
sudo systemctl stop "$unit"
[[ "$(sudo sha256sum "$state/config/cheesewaf.yaml")" == "$config_before" ]]
sudo dpkg --remove cheesewaf
trap - EXIT
sudo test -s "$state/config/cheesewaf.yaml"
[[ ! -e /usr/bin/cheesewaf ]]
echo "Verified package transactions, explicit startup, readiness and state retention."
