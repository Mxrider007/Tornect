#!/usr/bin/env bash
# Live upgrade and mixed-version check for Tornect: OLD release vs NEW candidate, over real Tor.
#
#   tests/live/upgrade-check.sh OLD_BIN NEW_BIN
#
# e.g. tests/live/upgrade-check.sh \
#        <unpacked published zip>/tornect target/dist/stage/tornect-0.1.0-linux-x86_64/tornect
#
# Needs: python3, outbound Tor, ptydrive.py beside this file. Builds nothing, touches no tracked
# file. Fresh homes under target/tornect-test/upg3-<run>-*, logs under target/tmp/logs/upg3-<run>-*.
# Takes about 10 to 40 minutes (six host launches, eight sessions; Tor decides). Prints one PASS/FAIL/SKIPPED
# line per step and exits 1 if any step failed. Knobs (env): UPG3_MEDIA_SECS (20),
# UPG3_LOG_FILTER (warn), UPG3_TEST_DIR, UPG3_LOG_DIR.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ $# -ne 2 ]; then
  sed -n '2,13p' "$0"
  exit 2
fi
old="$(realpath "$1")"
new="$(realpath "$2")"
for b in "$old" "$new"; do
  [ -x "$b" ] || { echo "not executable: $b" >&2; exit 2; }
done
[ -f "$here/ptydrive.py" ] || { echo "missing $here/ptydrive.py" >&2; exit 2; }
# Only real tornect processes on an upg3- home (not shells whose command line names this script).
if pgrep -f 'tornect[^ ]* --home [^ ]*/upg3-' >/dev/null; then
  echo "a tornect on an upg3- home is already running; stop it first:" >&2
  pgrep -af 'tornect[^ ]* --home [^ ]*/upg3-' >&2
  exit 2
fi
exec python3 -I "$here/upgrade-check.py" "$old" "$new"
