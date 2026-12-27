#!/bin/sh
# Connects one project folder on this Mac to the hub. The hub fills in the two values below.
#   curl -fsSL <hub>/install | sh -s -- <code> [folder]
# It puts one program in ~/.local/bin, and starts it for you now and each time you log in.
# With a code from a teammate's invite, that program also adds two steps to your Claude Code and Codex settings, at
# the start of a session and before each message, and lets Claude Code run `pingless check`, `ask`, `done` and `drop`
# without asking you.
# To stop and disconnect: ~/.local/bin/pingless remove <project>. Then you can delete that file.
set -eu
HUB='@HUB@'
SHA='@SHA@'

fail() { echo "$1" >&2; exit 1; }

# Everything is in here, so that half a download runs nothing.
main() {
  [ "$(uname -s)" = Darwin ] || fail 'This works on a Mac only for now.'
  [ -n "${1:-}" ] || fail 'The code is missing. Copy the whole line from the hub.'
  folder=${2:-$PWD}
  if [ "$folder" = "$HOME" ] || [ "$folder" = / ]; then
    echo 'Choose the project folder in the window that just opened.'
    folder=$(osascript -e 'activate' -e 'POSIX path of (choose folder with prompt "Which project folder should your agent read? It never reads anything else.")' 2>/dev/null) \
      || fail 'No folder chosen, so nothing was set up. Paste the line again when you are ready.'
  fi
  bin="$HOME/.local/bin"
  mkdir -p "$bin"
  new=$(mktemp "$bin/.pingless.XXXXXX")
  trap 'rm -f "$new"' EXIT
  curl -fsS "$HUB/agent/mac" -o "$new" || fail 'The download did not work. Can this Mac reach the hub? If it is on Tailscale, turn Tailscale on.'
  [ "$(shasum -a 256 "$new" | cut -d ' ' -f 1)" = "$SHA" ] || fail 'The download is damaged. Nothing was installed.'
  chmod 755 "$new"
  mv -f "$new" "$bin/pingless"
  "$bin/pingless" connect "$1" --hub "$HUB" --folder "$folder" --stay
}
main "$@"
