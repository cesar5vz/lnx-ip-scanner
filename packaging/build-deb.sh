#!/bin/sh
# Compila y genera target/lnx-ip-scanner_<versión>_<arquitectura>.deb
set -eu
cd "$(dirname "$0")/.."
# Sin esto, el ejecutable incluye la ruta de la carpeta personal de quien compila.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build"
cargo build --release --locked
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
arch=$(dpkg --print-architecture)
root=target/deb
rm -rf "$root"
install -Dm755 target/release/lnx-ip-scanner "$root/usr/bin/lnx-ip-scanner"
install -Dm644 packaging/io.github.lnx_ip_scanner.desktop -t "$root/usr/share/applications"
install -Dm644 packaging/lnx-ip-scanner.svg -t "$root/usr/share/icons/hicolor/scalable/apps"
install -Dm644 LICENSE "$root/usr/share/doc/lnx-ip-scanner/copyright"
mkdir -p "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<EOF
Package: lnx-ip-scanner
Version: $version
Architecture: $arch
Maintainer: LNX IP Scanner <noreply@localhost>
Section: net
Priority: optional
Depends: libgtk-4-1 (>= 4.12), libc6 (>= 2.34)
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Description: Escáner simple y rápido de la red local
 Muestra los equipos activos con su nombre, IP, fabricante, MAC y puertos.
EOF
chmod -R u=rwX,go=rX "$root"
dpkg-deb --root-owner-group --build "$root" "target/lnx-ip-scanner_${version}_${arch}.deb"
