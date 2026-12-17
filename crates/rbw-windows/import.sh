#!/bin/sh
# Run with the rbw archive from Cargo's registry cache. The SHA-256 is from Cargo.lock.
set -eu
archive=${1:?Usage: import.sh /path/to/rbw-1.15.0.crate}
echo "898e7d86dbccf69ff93dead68d3d20aef9a4b2ac8d0ac12ceba5885c9a92e9b9  $archive" | sha256sum -c -
dest=$(dirname "$0")
tar -xzf "$archive" -C "$dest" --strip-components=1 rbw-1.15.0/LICENSE
for module in api base64 cipherstring error identity json locked prelude pwgen; do
    tar -xzf "$archive" -C "$dest" --strip-components=1 "rbw-1.15.0/src/$module.rs"
done
# Keep the entry types. Db file operations require rbw's Unix directories.
tar -xOzf "$archive" rbw-1.15.0/src/db.rs | awk '
    /^#\[derive/ { entries = 1 }
    entries { print }
    /^pub struct HistoryEntry / { last_entry = 1 }
    last_entry && /^}/ { complete = 1; exit }
    END { if (!complete) exit 1 }
' > "$dest/src/db.rs"
# The broker uses character passwords only. Omit Diceware and its 7,776 words.
sed -i '/^    Diceware,$/d; /^        Type::Diceware => {$/,/^        }$/d; /^fn diceware(/,/^}$/d' "$dest/src/pwgen.rs"
