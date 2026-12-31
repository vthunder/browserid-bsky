#!/usr/bin/env bash
# Looks whether an image we ship is built on a pinned base that lacks security
# updates. A pin (`FROM name:tag@sha256:...`) never moves by itself, so
# without this nobody would hear of a fix in the system libraries.
#
#   scripts/base-image-check.sh [Dockerfile...]     default: all in git
#
# Only the last stage counts: what builds the program is not shipped. It fails
# when updates are missing and the tag has an image to move to, and says which.
# When the tag has not been rebuilt yet there is nothing to do: it only says so.
set -euo pipefail

files=("$@")
[ ${#files[@]} -gt 0 ] || while IFS= read -r f; do files+=("$f"); done < <(git ls-files 'Dockerfile' '*/Dockerfile')
[ ${#files[@]} -gt 0 ] || { echo "no Dockerfile found" >&2; exit 2; }

# The packages of an image that have a security update, one on each line.
# Alpine does not say which updates are for security, so there it is all.
missing() {
  docker run --rm --user 0 --entrypoint sh "$1" -euc '
    if command -v apt-get >/dev/null; then
      # Without this a list that cannot be fetched is only a warning.
      apt-get update -qq -o APT::Update::Error-Mode=any
      apt-get -s dist-upgrade | sed -n "/^Inst .*-[Ss]ecurity/s/^Inst \([^ ]*\) \[\([^]]*\)\] (\([^ ]*\).*/\1 \2 -> \3/p"
    elif command -v apk >/dev/null; then
      apk update -q
      apk version -q -l "<"
    else
      echo "neither apt nor apk" >&2; exit 1
    fi'
}

behind=0
bases=$(for f in "${files[@]}"; do
  awk '/^FROM /{for(i=2;i<=NF;i++) if ($i !~ /^--/) {b=$i; break}} END{print b}' "$f"
done | sort -u)
for base in $bases; do
  case $base in
    *:*@sha256:*) ;;
    *) echo "ok      $base: not pinned, each build takes the newest"; continue ;;
  esac
  tag=${base%@*} pinned=${base#*@}
  # Assigned on its own line, so that a failure to look is a failure.
  lacks=$(missing "$base")
  if [ -z "$lacks" ]; then echo "ok      $base"; continue; fi
  now=$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')
  if [ "$now" = "$pinned" ]; then
    echo "wait    $base: updates are out, but $tag has not been rebuilt with them"
  else
    echo "BEHIND  $base"
    echo "        move the pin to $now"
    behind=1
  fi
  printf '%s\n' "$lacks" | sed 's/^/          /'
done
exit $behind
