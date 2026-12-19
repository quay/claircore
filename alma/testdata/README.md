# AlmaLinux fixtures

The XML fixtures trim official AlmaLinux OVAL advisories to the package
conditions under test. `8-modular-layer.tar.gz` is a minimal layer with an
AlmaLinux 8.6 `os-release` and a SQLite RPM database containing one installed
header. It contains no RPM payload.

To regenerate the 25 KB archive, run from the repository root with RPM
6.1.0, `faketime`, GNU tar 1.35, and gzip 1.14. The fixed clock reproduces
the installation timestamp RPM writes into the database.

```bash
set -euo pipefail
work=$(mktemp -d)
url='https://vault.almalinux.org/8.6/AppStream/x86_64/os/Packages/mariadb-10.3.32-2.module_el8.6.0%2B2867%2B72759d2f.x86_64.rpm'
curl -fsSL "$url" -o "$work/mariadb.rpm"
printf '%s  %s\n' 5e8063adc5cbd9b5675794b298379e509619e4bfccf3a4ed239b9587db0bcb24 "$work/mariadb.rpm" |
  sha256sum -c

root="$work/root"
mkdir -p "$root/etc" "$root/var/lib/rpm"
printf '%s\n' 'NAME="AlmaLinux"' 'ID=almalinux' 'VERSION_ID="8.6"' > "$root/etc/os-release"
TZ=UTC FAKETIME_DONT_FAKE_MONOTONIC=1 faketime -f '2026-11-30 17:05:59' \
  rpm --noplugins --define '_db_backend sqlite' --dbpath "$root/var/lib/rpm" \
  --justdb --nodeps --noscripts --notriggers --nosignature -i "$work/mariadb.rpm"
tar --format=gnu --mtime=@0 --owner=root:0 --group=root:0 --mode=0644 \
  -C "$root" -cf - etc/os-release var/lib/rpm/rpmdb.sqlite |
  gzip -n > "$work/8-modular-layer.tar.gz"
cmp "$work/8-modular-layer.tar.gz" alma/testdata/8-modular-layer.tar.gz
```
