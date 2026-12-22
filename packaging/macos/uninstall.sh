#!/bin/sh
set -eu

if [ "$(/usr/bin/id -u)" != 0 ]; then
    echo 'CAU removal requires root' >&2
    exit 1
fi
pkg_registered=0
if /usr/sbin/pkgutil --pkg-info org.cau.edr >/dev/null 2>&1; then
    pkg_registered=1
else
    echo 'Note: org.cau.edr package receipt not found; removing known installed files only.' >&2
fi
app='/Library/Application Support/CAU'
for path in "$app" "$app/rules" "$app/signatures" /Library/LaunchDaemons; do
    if [ -L "$path" ]; then
        echo "CAU removal requires a real directory at $path" >&2
        exit 1
    fi
    if [ -d "$path" ] && [ "$path" != /Library/LaunchDaemons ]; then
        mode=$(/usr/bin/stat -f %Lp "$path")
        if [ "$(/usr/bin/stat -f %u "$path")" != 0 ] || [ "$((0$mode & 022))" != 0 ]; then
            echo "CAU removal requires a protected directory at $path" >&2
            exit 1
        fi
    fi
done

for label in org.cau.defend org.cau.peer-blocks; do
    plist="/Library/LaunchDaemons/$label.plist"
    if /bin/launchctl print "system/$label" >/dev/null 2>&1; then
        /bin/launchctl bootout system "$plist"
    fi
    /bin/rm -f "$plist"
done
/bin/rm -f "$app/cau" "$app/cau-mcp" "$app/LICENSE" "$app/org.cau.peer-blocks.plist" \
    "$app/cau.conf.default" "$app/rules/"*.yar "$app/signatures/hashes.txt" \
    "$app/signatures/fuzzy.txt" "$app/completions/cau.bash" "$app/completions/cau.zsh" \
    "$app/completions/cau.fish" "$app/uninstall.sh"
if [ -d /etc/newsyslog.d ] && [ ! -L /etc/newsyslog.d ]; then
    /bin/rm -f /etc/newsyslog.d/cau.conf
fi
for path in "$app/completions" "$app/rules" "$app/signatures" "$app"; do
    if [ -d "$path" ]; then
        contents=$(/bin/ls -A "$path")
        if [ -n "$contents" ]; then
            printf 'Retained directory with local files: %s\n' "$path"
        else
            /bin/rmdir "$path"
        fi
    fi
done
if [ "$pkg_registered" = 1 ]; then
    /usr/sbin/pkgutil --forget org.cau.edr >/dev/null
fi
echo 'CAU removed. Logs (/private/var/log/cau), cau.conf, and any quarantine vault are retained.'
