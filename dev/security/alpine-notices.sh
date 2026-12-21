#!/bin/sh
set -eu
apk add --no-cache spdx-licenses-text
out=/usr/share/doc/o2router/notices/alpine
mkdir -p "$out"
apk query --from installed --all-matches --format json \
  --fields name,version,origin,commit,url,license '*' > "$out/packages.json"
cat > "$out/SOURCES.txt" <<'EOF'
packages.json lists the packages installed in this runtime, their license
expressions and upstream URLs. License texts are in /usr/share/spdx/text.
For each package, the exact Alpine source recipe and patches are under its
origin name at https://gitlab.alpinelinux.org/alpine/aports/-/tree/<commit>
(main/ or community/). The recipe names the upstream source archives.
EOF
