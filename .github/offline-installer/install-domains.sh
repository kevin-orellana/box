set -euo pipefail
trap 'echo "Installation check failed on line $LINENO" >&2' ERR
fixture_dir="$PWD/fixtures"
pr_ref=22b5edb221d56566c9d0bd549cbc7ab316207d77
source_url="https://raw.githubusercontent.com/strands-agents/box/$pr_ref"
archive_url=https://github.com/strands-agents/box/releases/download/v0.4.1/box-cli-v0.4.1-aarch64-apple-darwin.tar.gz
archive_sha=7744ea80b5b996247a6b45242760ffc281cc1398d62a8095fb8baa9ba6a87183
check_hash() {
  printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -
}
if [[ "$1" == build ]]; then
  mkdir "$fixture_dir" "$RUNNER_TEMP/released-cli"
  curl -fsSL --retry 3 "$archive_url" -o "$RUNNER_TEMP/box.tar.gz"
  check_hash "$archive_sha" "$RUNNER_TEMP/box.tar.gz"
  tar -xzf "$RUNNER_TEMP/box.tar.gz" -C "$RUNNER_TEMP/released-cli"
  shasum -a 256 "$RUNNER_TEMP/released-cli/box" | awk '{ print $1 }' > "$fixture_dir/box.sha256"
  curl -fsSL --retry 3 "$source_url/scripts/macos-release-cli.py" -o "$RUNNER_TEMP/builder.py"
  check_hash 26c46e77862efb776103d02098a2c3207030e76e6067cd18f6c8388d6b0e4d09 "$RUNNER_TEMP/builder.py"
  curl -fsSL --retry 3 "$source_url/install.sh" -o "$fixture_dir/install.sh"
  python3 - "$RUNNER_TEMP" "$fixture_dir" <<'PY'
from pathlib import Path
import runpy
import sys
stage, output = map(Path, sys.argv[1:])
runpy.run_path(str(stage / 'builder.py'))['build_installer'](
    stage / 'released-cli', '0.4.1', output / 'box-component.pkg')
PY
  productbuild --synthesize --package "$fixture_dir/box-component.pkg" "$RUNNER_TEMP/distribution.xml"
  python3 - "$RUNNER_TEMP/distribution.xml" <<'PY'
from xml.etree import ElementTree as ET
import sys
p = sys.argv[1]
tree = ET.parse(p)
root = tree.getroot()
domains = root.find('domains')
if domains is None:
    domains = ET.SubElement(root, 'domains')
domains.attrib.update(enable_anywhere='false', enable_currentUserHome='true', enable_localSystem='true')
tree.write(p, encoding='utf-8', xml_declaration=True)
PY
  productbuild --distribution "$RUNNER_TEMP/distribution.xml" --package-path "$fixture_dir" "$fixture_dir/box-both.pkg"
  exit 0
fi
mode=$1
sw_vers
arch
account=boxstandard
user_home="/Users/$account"
system_root=/Library/Strands/Box
work=$(mktemp -d /private/tmp/box-install-domains.XXXXXXXX)
chmod 755 "$work"
cp "$fixture_dir"/* "$work/"
check_hash "$DUAL_HASH" "$work/box-both.pkg"
check_hash "$COMPONENT_HASH" "$work/box-component.pkg"
test ! -e "$system_root"
test ! -e "$user_home"
# Only account provisioning and the two system installations use administrator privileges.
# sudo -u switches DOWN from the runner account to the dedicated standard user.
sudo /usr/sbin/sysadminctl -addUser "$account" -fullName 'Box installation test' -password "$(openssl rand -hex 24)" -home "$user_home"
sudo /usr/sbin/createhomedir -c -u "$account"
standard() { sudo -H -u "$account" -- "$@"; }
standard id
if standard id -Gn | tr ' ' '\n' | grep -qx admin; then exit 1; fi
standard test -w "$user_home"
if standard test -w /Library; then exit 1; fi
test ! -e "$user_home/Library/Strands/Box"
test ! -e "$user_home/.local/bin/box"
case "$mode" in
  pr-system|dual-system)
    outer="$work/box-component.pkg"
    if [[ "$mode" == dual-system ]]; then outer="$work/box-both.pkg"; fi
    sudo /usr/sbin/installer -pkg "$outer" -target /
    binary="$system_root/cli/box"
    test "$(stat -Lf %u "$binary")" = 0
    if standard test -w "$binary"; then exit 1; fi
    test ! -e "$user_home/Library/Strands/Box"
    ;;
  dual-user)
    standard /usr/sbin/installer -dominfo -pkg "$work/box-both.pkg"
    standard /usr/sbin/installer -pkg "$work/box-both.pkg" -target CurrentUserHomeDirectory
    binary="$user_home/Library/Strands/Box/cli/box"
    test "$(stat -Lf %u "$binary")" = "$(id -u "$account")"
    test ! -e "$system_root"
    ;;
  script-user)
    standard env BOX_VERSION=0.4.1 BOX_NO_MODIFY_PATH=1 /bin/sh "$work/install.sh"
    binary="$user_home/.local/bin/box"
    test "$(stat -Lf %u "$binary")" = "$(id -u "$account")"
    test ! -e "$system_root"
    ;;
  *) exit 2 ;;
esac
standard test ! -u "$binary"
standard /usr/bin/codesign --verify --strict --verbose=2 "$binary"
check_hash "$(cat "$work/box.sha256")" "$binary"
version=$(standard "$binary" --version)
test "$version" = 'box 0.4.1'
printf 'PASS %s: owner=%s launcher_uid=%s path=%s version=%s\n' "$mode" "$(stat -Lf %Su "$binary")" "$(id -u "$account")" "$binary" "$version"
