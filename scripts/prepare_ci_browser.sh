#!/usr/bin/env bash
# Give both revisions the same Chrome settings, including older QA scripts.
set -euo pipefail
chrome=$(command -v google-chrome || command -v google-chrome-stable)
[[ "$chrome" == /* && -x "$chrome" ]]
mkdir -p "$1"
for theme in light dark; do
  mkdir "$1/$theme"
  launcher="$1/$theme/google-chrome"
  # These background requests can still be connecting to the rejecting
  # proxy at shutdown. Keep the fixture's proxy, resolver and NetLog intact.
  {
    printf '#!/bin/bash\nexec %q --disable-features=PreconnectToSearch,AutofillServerCommunication' "$chrome"
    if [[ $theme == dark ]]; then printf ' --force-dark-mode'; fi
    printf ' "$@"\n'
  } > "$launcher"
  chmod 700 "$launcher"
done
