#!/usr/bin/env bash
# Give both revisions the same Chrome settings, including older QA scripts.
set -euo pipefail
chrome=$(command -v google-chrome || command -v google-chrome-stable)
[[ "$chrome" == /* && -x "$chrome" ]]
mkdir -p "$1"
for theme in light dark; do
  mkdir "$1/$theme"
  launcher="$1/$theme/google-chrome"
  # Keep background model requests and account retries out of the fixture.
  # Its fresh profile has no Gaia cookies. Leave proxy, DNS and NetLog intact.
  {
    printf '#!/bin/bash\nexec %q --disable-features=PreconnectToSearch,AutofillServerCommunication,OptimizationHints' "$chrome"
    printf ' --enable-features=SkipListAccountsWithoutGaiaCookies'
    if [[ $theme == dark ]]; then printf ' --force-dark-mode'; fi
    printf ' "$@"\n'
  } > "$launcher"
  chmod 700 "$launcher"
done
