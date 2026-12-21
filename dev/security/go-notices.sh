#!/bin/sh
set -eu
pkg=$2
mkdir -p "$(dirname "$1")"
mkdir "$1"
out=$(cd "$1" && pwd)
cp "$(go env GOROOT)/LICENSE" "$out/Go-LICENSE"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Use the replacement's source and identity when go.mod redirects a module.
go list -deps -f '{{with .Module}}{{if not .Main}}{{if and .Replace .Replace.Version}}{{.Replace.Path}}@{{.Replace.Version}}{{else if .Replace}}{{.Path}}@local{{else}}{{.Path}}@{{.Version}}{{end}} {{.Dir}}{{end}}{{end}}' "$pkg" > "$tmp/deps"
sort -u "$tmp/deps" > "$tmp/modules"
while read -r module dir; do
  [ -n "$module" ] || continue
  printf '%s\n' "$module" >> "$out/modules.txt"
  (
    cd "$dir"
    find . -type f \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' \
      -o -iname 'notice*' -o -iname 'copyright*' -o -iname 'unlicense*' -o -iname 'third_party_notices*' \) \
      ! -iname '*.go' > "$tmp/files"
    if [ -s "$tmp/files" ]; then
      mkdir -p "$out/$module"
      tar -cf "$tmp/texts.tar" -T "$tmp/files"
      tar -xf "$tmp/texts.tar" -C "$out/$module"
    fi
  )
done < "$tmp/modules"
test -s "$out/modules.txt"
