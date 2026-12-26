#!/bin/sh
# SQLite 3.55.0 from upstream plus pinned security fixes. Preserve Wolfi flags.
set -eu
export LC_ALL=C SOURCE_DATE_EPOCH=1797984000
echo 'b94b80eafe6d38098858611821d2a52b839b0efbf94f41211feafd781339d6ef  /usr/lib/libsqlite3.so.3.55.0' | sha256sum -c -
tar -xzf sqlite.tgz
cd sqlite-autoconf-3550000
python3 -IB ../apply-sqlite.py
export CFLAGS="-O2 -fno-omit-frame-pointer -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIC -DHAVE_ISNAN=1 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_SECURE_DELETE -DSQLITE_ENABLE_UNLOCK_NOTIFY -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_USE_URI -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_MAX_VARIABLE_NUMBER=250000 -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK"
export LDFLAGS="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed"
./configure --prefix=/usr --soname=legacy --enable-threadsafe --enable-readline --enable-static --enable-load-extension --enable-fts3
make clean
make -j2 libsqlite3.so
mkdir -p /pkg/usr/lib
install -m755 -s libsqlite3.so /pkg/usr/lib/libsqlite3.so.3.55.0
ln -sf libsqlite3.so.3.55.0 /pkg/usr/lib/libsqlite3.so.0
