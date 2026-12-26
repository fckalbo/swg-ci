#!/bin/sh
# Build the Linux agent package (W7-LINUX L1 skeleton, L7: guide, arm64).
#   build-deb.sh --binary PATH --version X.Y.Z --out DIR [--arch amd64] [--bundle DIR]
# --bundle: the per-appliance bundle (ca.crt, box-public-key.pem, appliance-address.json), installed
# root 0644 under /usr/share/amastan-agent/bundle; without it the package is generic and enrolment
# needs --bundle DIR. Owners are root:root in the archive (dpkg-deb --root-owner-group).
set -eu
# Package modes must not depend on the builder's umask (002 made ./usr/ 0775).
umask 022

here=$(cd "$(dirname "$0")" && pwd)
binary="" version="" out="" arch="amd64" bundle=""
while [ $# -gt 0 ]; do
	case "$1" in
	--binary) binary=$2; shift 2 ;;
	--version) version=$2; shift 2 ;;
	--out) out=$2; shift 2 ;;
	--arch) arch=$2; shift 2 ;;
	--bundle) bundle=$2; shift 2 ;;
	*) echo "unknown option $1" >&2; exit 2 ;;
	esac
done
[ -n "$binary" ] && [ -f "$binary" ] || { echo "--binary: the amastan-agent binary is required" >&2; exit 2; }
[ -n "$out" ] && [ -d "$out" ] || { echo "--out: an existing directory is required" >&2; exit 2; }
case "$version" in
[0-9]*) ;;
*) echo "--version: a Debian version starting with a digit is required" >&2; exit 2 ;;
esac
case "$version" in
*[!A-Za-z0-9.+~_-]*) echo "--version: unexpected characters" >&2; exit 2 ;;
esac
# The architectures the agent is built for (pure Go, CGO_ENABLED=0).
case "$arch" in
amd64 | arm64) ;;
*) echo "--arch: amd64 or arm64" >&2; exit 2 ;;
esac
if [ -n "$bundle" ]; then
	for f in ca.crt box-public-key.pem appliance-address.json; do
		[ -f "$bundle/$f" ] || { echo "--bundle: $f missing (the enrolment checks need all three)" >&2; exit 2; }
	done
fi

stage=$(mktemp -d "${TMPDIR:-/tmp}/amastan-deb.XXXXXX")
trap 'rm -rf "$stage"' EXIT
chmod 0755 "$stage"
install -d -m 0755 "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/lib/systemd/system"
install -m 0755 "$binary" "$stage/usr/bin/amastan-agent"
install -m 0644 "$here/amastan-agent.service" "$stage/usr/lib/systemd/system/amastan-agent.service"
# The boot restore of the anti-bypass table (L2 N1).
install -m 0644 "$here/amastan-agent-firewall.service" "$stage/usr/lib/systemd/system/amastan-agent-firewall.service"
# The session helper (L4): a systemd --user unit enabled for every user's graphical session (the
# vendor wants link; dpkg removes it with the package), the XDG autostart fallback (hidden under
# systemd sessions), and the menu entry (status window, enrolment window).
install -d -m 0755 "$stage/usr/lib/systemd/user/graphical-session.target.wants" "$stage/etc/xdg/autostart" "$stage/usr/share/applications"
install -m 0644 "$here/amastan-agent-session.service" "$stage/usr/lib/systemd/user/amastan-agent-session.service"
ln -s ../amastan-agent-session.service "$stage/usr/lib/systemd/user/graphical-session.target.wants/amastan-agent-session.service"
install -m 0644 "$here/amastan-agent-session.desktop" "$stage/etc/xdg/autostart/amastan-agent-session.desktop"
install -m 0644 "$here/amastan-agent.desktop" "$stage/usr/share/applications/amastan-agent.desktop"
# The install and mass-deployment guide (L7: preseeded code, Ansible, Landscape).
install -d -m 0755 "$stage/usr/share/doc" "$stage/usr/share/doc/amastan-agent"
install -m 0644 "$here/README.md" "$stage/usr/share/doc/amastan-agent/README.md"
if [ -n "$bundle" ]; then
	install -d -m 0755 "$stage/usr/share/amastan-agent" "$stage/usr/share/amastan-agent/bundle"
	for f in ca.crt box-public-key.pem appliance-address.json; do
		install -m 0644 "$bundle/$f" "$stage/usr/share/amastan-agent/bundle/$f"
	done
fi
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" "$here/debian/control.in" > "$stage/DEBIAN/control"
chmod 0644 "$stage/DEBIAN/control"
for s in postinst prerm postrm; do
	install -m 0755 "$here/debian/$s" "$stage/DEBIAN/$s"
done
dpkg-deb --root-owner-group -Zxz --build "$stage" "$out/amastan-agent_${version}_${arch}.deb" >/dev/null
echo "$out/amastan-agent_${version}_${arch}.deb"
