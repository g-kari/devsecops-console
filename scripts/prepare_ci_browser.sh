#!/usr/bin/env bash
# Give both revisions the same Chrome settings, including older QA scripts.
set -euo pipefail
chrome=$(command -v google-chrome || command -v google-chrome-stable)
[[ "$chrome" == /* && -x "$chrome" ]]
mkdir -p "$1"
for theme in light dark; do
  mkdir "$1/$theme"
  launcher="$1/$theme/google-chrome"
  # Optimization Guide also requests models about 10s after startup, near
  # shutdown in this fixture. Leave the proxy, resolver and NetLog intact.
  {
    printf '#!/bin/bash\nexec %q --disable-features=PreconnectToSearch,AutofillServerCommunication,OptimizationHints' "$chrome"
    if [[ $theme == dark ]]; then printf ' --force-dark-mode'; fi
    printf ' "$@"\n'
  } > "$launcher"
  chmod 700 "$launcher"
done
