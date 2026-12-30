#!/bin/sh
# Package real backports as a local downstream patch. Keys live only on a build tmpfs.
# The Alpine build stage invokes sh -o pipefail.
set -eu
export LC_ALL=C SOURCE_DATE_EPOCH=1797984000
arch="$(apk --print-arch)"
test "$arch" = x86_64
test -s /pkg/usr/lib/libsqlite3.so.3.55.0
test "$(readlink /pkg/usr/lib/libsqlite3.so.0)" = libsqlite3.so.3.55.0
grep -qs ' /sign tmpfs ' /proc/mounts
mkdir -p /out/keys
cd /sign
(umask 077; openssl genrsa -out local.rsa 3072 2>/dev/null)
openssl rsa -in local.rsa -pubout -out /out/keys/local.rsa.pub 2>/dev/null
(cd /pkg; find usr var -print0 | sort -z | tar -b 1 --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,atime:=0,ctime:=0 --no-recursion --null -T - --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH" -cf - | { abuild-tar --hash --cut && dd if=/dev/zero bs=512 count=2 2>/dev/null; } | gzip -n -9 > /sign/data.tar.gz)
cat >.PKGINFO <<META
pkgname = sqlite-libs
pkgver = 3.55.0_p2-r0
pkgdesc = SQLite 3.55.0 local FTS5 security backport for CVE-2026-152923 and CVE-2026-154739 through 154742
url = https://sqlite.org/
builddate = $SOURCE_DATE_EPOCH
packager = Local downstream build
size = $(du -sk /pkg | awk '{print $1*1024}')
arch = $arch
origin = sqlite
license = blessing
depend = so:libc.so.6
depend = so:libm.so.6
provides = so-ver:libsqlite3.so.0=3.55.0_p2-r0
provides = so:libsqlite3.so.0=0
datahash = $(sha256sum data.tar.gz | cut -f1 -d' ')
META
tar -cf - -b 1 --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,atime:=0,ctime:=0 --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH" .PKGINFO | abuild-tar --cut | gzip -n -9 >control.tar.gz
abuild-sign -q -t RSA256 -k /sign/local.rsa -p /out/keys/local.rsa.pub control.tar.gz
cat control.tar.gz data.tar.gz >/out/sqlite-libs-3.55.0_p2-r0.apk
apk --keys-dir /out/keys verify /out/*.apk
