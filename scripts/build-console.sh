#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
cd console
npm install --no-audit --no-fund
npm run test:unit
npm run build
cd ..
test -f console/dist/browser/index.html
dest=enterprise/src/main/resources/web/console
rm -rf "$dest"
mkdir -p "$dest"
cp -R console/dist/browser/. "$dest/"
echo 'Angular console staged; run mvn -B clean verify to package.'
