#!/bin/sh
# .deb prerm / .rpm preun: on removal, stop the agents and shims running from /opt/seedkeeper-agent (any user), so that
# none keeps running from deleted files until logout. Not on upgrade (.deb: "upgrade"; .rpm: $1 = 1).
case "$1" in
    remove|purge|0) ;;
    *) exit 0 ;;
esac
# By executable, not command line: an agent started as "seedkeeper-agent" (/usr/bin symlink) has no /opt in its argv
for exe in /proc/[0-9]*/exe; do
    case "$(readlink "$exe" 2>/dev/null)" in
        /opt/seedkeeper-agent/*)
            pid=${exe#/proc/}
            kill "${pid%/exe}" 2>/dev/null || true
            ;;
    esac
done
exit 0
