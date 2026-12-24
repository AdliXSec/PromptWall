#!/bin/sh
# Names one version of the web image: the page's main file plus a fingerprint of the web server's
# settings. The image serves it as /build.txt, and the pipeline compares it with the live site, so
# a deployment that only changes nginx is noticed too. Run after "npm run build".
set -eu
export LC_ALL=C
cd "$(dirname "$0")/.."
page="$(grep -oE 'assets/index-[^"]+\.js' dist/index.html)"
settings="$(cat Dockerfile nginx.conf docker/* | tr -d '\r' | sha256sum | cut -c1-16)"
echo "$page $settings"
