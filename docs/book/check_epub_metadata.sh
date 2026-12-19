#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 path/to/book.epub [expected-title]" >&2
  exit 2
fi

epub="$1"
expected_title="${2:-Typesec}"
epub_path="$(cd "$(dirname "$epub")" && pwd)/$(basename "$epub")"
dist_dir="$(dirname "$epub_path")"

if [[ ! -f "$epub" ]]; then
  echo "EPUB not found: $epub" >&2
  exit 2
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

opf="$tmpdir/content.opf"
opf_flat="$tmpdir/content.flat"
toc="$tmpdir/toc.ncx"
toc_flat="$tmpdir/toc.flat"
nav="$tmpdir/nav.xhtml"
cover="$tmpdir/cover.xhtml"
cover_image="$tmpdir/cover.png"
stylesheet="$tmpdir/stylesheet1.css"

unzip -p "$epub" EPUB/content.opf > "$opf"
unzip -p "$epub" EPUB/toc.ncx > "$toc"
unzip -p "$epub" EPUB/nav.xhtml > "$nav"
unzip -p "$epub" EPUB/text/cover.xhtml > "$cover"
unzip -p "$epub" EPUB/styles/stylesheet1.css > "$stylesheet"
tr '\n\r\t' '   ' < "$opf" > "$opf_flat"
tr '\n\r\t' '   ' < "$toc" > "$toc_flat"

require_pattern() {
  local pattern="$1"
  local file="$2"
  local message="$3"

  if ! grep -Eq "$pattern" "$file"; then
    echo "EPUB metadata check failed: $message" >&2
    exit 1
  fi
}

reject_pattern() {
  local pattern="$1"
  local file="$2"
  local message="$3"

  if grep -Eq "$pattern" "$file"; then
    echo "EPUB metadata check failed: $message" >&2
    exit 1
  fi
}

regex_escape() {
  sed 's/[][(){}.^$*+?|\\]/\\&/g' <<< "$1"
}

expected_title_pattern="$(regex_escape "$expected_title")"
expected_stem="${expected_title% (*}"
stable_epub="$dist_dir/$expected_stem.epub"
version_marker="$dist_dir/VERSION.md"
kindle_epub="$dist_dir/$(
  awk -F: '
    $1 == "epub_link" {
      value = $2
      sub(/^[[:space:]]*/, "", value)
      print value
      exit
    }
  ' "$version_marker"
)"

require_pattern "<dc:title[^>]*>$expected_title_pattern</dc:title>" "$opf" "missing dc:title"
require_pattern "<meta[^>]*refines=\"#epub-title-1\"[^>]*property=\"file-as\"[^>]*>$expected_title_pattern</meta>" "$opf" "missing title sort metadata"
require_pattern '<dc:creator[^>]*>Alexy Khrabrov</dc:creator>' "$opf" "missing dc:creator"
require_pattern '<dc:publisher>First Pair Press</dc:publisher>' "$opf" "missing First Pair Press publisher metadata"
require_pattern '<dc:language>en-US</dc:language>' "$opf" "missing dc:language"
require_pattern '<dc:date[^>]*>[0-9]{4}-[0-9]{2}-[0-9]{2}</dc:date>' "$opf" "missing dc:date"
require_pattern '<meta[^>]+property="dcterms:modified"' "$opf" "missing dcterms:modified"
require_pattern '<meta name="cover" content="[^"]+" />' "$opf" "missing cover metadata"
require_pattern '<item properties="cover-image"[^>]*href="media/[^"]+"' "$opf" "missing cover-image manifest item"
require_pattern '<spine toc="ncx">[[:space:]]*<itemref idref="cover_xhtml" linear="yes" />[[:space:]]*<itemref idref="firstpair-imprint" linear="yes" />[[:space:]]*<itemref idref="nav" linear="no" />[[:space:]]*<itemref idref="ch001_xhtml" />' "$opf_flat" "expected cover, publication information, navigation and first chapter"
require_pattern '<docTitle>[[:space:]]*<text>Typesec</text>[[:space:]]*</docTitle>' "$toc_flat" "NCX title is not Typesec"
require_pattern '<title>Typesec</title>' "$nav" "nav document title is not Typesec"
require_pattern '<h1[^>]*>Typesec</h1>' "$nav" "nav table-of-contents heading is not Typesec"
require_pattern '<body id="cover">' "$cover" "cover XHTML is not the Pandoc image cover"
require_pattern '<div id="cover-image">' "$cover" "cover XHTML is missing its image wrapper"
require_pattern '<svg[^>]*viewBox="0 0 1024 1536"' "$cover" "cover XHTML has the wrong image geometry"
require_pattern '<image[^>]*xlink:href="\.\./media/[^"]+"' "$cover" "cover XHTML does not reference the cover image"
require_pattern 'div\.sourceCode' "$stylesheet" "EPUB stylesheet is missing sourceCode wrapper rules"
require_pattern '^pre[[:space:]]*\{' "$stylesheet" "EPUB stylesheet is missing pre rules"
require_pattern 'line-height:[[:space:]]*1\.12' "$stylesheet" "EPUB stylesheet is missing compact code line-height"
require_pattern 'pre[[:space:]]*>[[:space:]]*code\.sourceCode[[:space:]]*>[[:space:]]*span[[:space:]]*\{' "$stylesheet" "EPUB stylesheet is missing source-line span rules"
require_pattern 'pre[[:space:]]*>[[:space:]]*code\.sourceCode[[:space:]]*>[[:space:]]*span:empty[[:space:]]*\{' "$stylesheet" "EPUB stylesheet is missing empty source-line rules"
require_pattern 'display:[[:space:]]*none' "$stylesheet" "EPUB stylesheet is missing empty source-line suppression"

reject_pattern 'UNTITLED|Unknown' "$opf" "fallback OPF metadata found"
reject_pattern 'UNTITLED|Unknown' "$toc" "fallback NCX metadata found"
reject_pattern 'UNTITLED|Unknown' "$nav" "fallback nav metadata found"
reject_pattern 'display:[[:space:]]*flex' "$cover" "cover uses flexbox, which is fragile on Kindle"

cover_href="$(sed -n 's/.*properties="cover-image"[^>]*href="\([^"]*\)".*/\1/p' "$opf" | head -n 1)"
[[ -n "$cover_href" ]] || { echo "EPUB metadata check failed: cover image href is missing" >&2; exit 1; }
unzip -p "$epub" "EPUB/$cover_href" > "$cover_image"
if ! cmp -s "$cover_image" "$(cd "$(dirname "$0")/../.." && pwd)/cover/typesec-cover.png"; then
  echo "EPUB metadata check failed: packaged cover differs from cover/typesec-cover.png" >&2
  exit 1
fi

if unzip -l "$epub" | awk '{print $4}' | grep -qx 'EPUB/text/title_page.xhtml'; then
  echo "EPUB metadata check failed: generated empty title_page.xhtml is present" >&2
  exit 1
fi

if [[ ! -f "$stable_epub" ]]; then
  echo "EPUB metadata check failed: stable title-stem EPUB is missing: $stable_epub" >&2
  exit 1
fi

if ! cmp -s "$epub_path" "$stable_epub"; then
  echo "EPUB metadata check failed: stable title-stem EPUB differs from canonical EPUB" >&2
  exit 1
fi

if [[ ! -L "$kindle_epub" ]]; then
  echo "EPUB metadata check failed: versioned Kindle EPUB is not a symlink: $kindle_epub" >&2
  exit 1
fi

if [[ "$(readlink "$kindle_epub")" != "$(basename "$stable_epub")" ]]; then
  echo "EPUB metadata check failed: versioned Kindle EPUB does not link to $(basename "$stable_epub")" >&2
  exit 1
fi

if [[ ! -f "$version_marker" ]]; then
  echo "EPUB metadata check failed: VERSION.md is missing" >&2
  exit 1
fi

stem_pattern="$(regex_escape "$expected_stem")"
require_pattern "^kindle_name: $expected_title_pattern$" "$version_marker" "VERSION.md missing Kindle name"
require_pattern '^version_stamp: [0-9]+\.[0-9]+\.[0-9]+-[0-9a-z]+$' "$version_marker" "VERSION.md missing version stamp"
require_pattern '^built_at: [0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$' "$version_marker" "VERSION.md missing build date"
require_pattern "^epub_file: $(regex_escape "$(basename "$stable_epub")")$" "$version_marker" "VERSION.md missing stable EPUB filename"
require_pattern "^pdf_file: ${stem_pattern}\.pdf$" "$version_marker" "VERSION.md missing stable PDF filename"
require_pattern "^epub_link: ${stem_pattern} \(.+\)\.epub$" "$version_marker" "VERSION.md missing versioned EPUB link"
require_pattern "^pdf_link: ${stem_pattern} \(.+\)\.pdf$" "$version_marker" "VERSION.md missing versioned PDF link"

# The versioned delivery links must exist and resolve to the stable files.
epub_link="$(awk -F': ' '/^epub_link:/ { print $2 }' "$version_marker")"
pdf_link="$(awk -F': ' '/^pdf_link:/ { print $2 }' "$version_marker")"
[[ -e "$dist_dir/$epub_link" ]] || { echo "EPUB metadata check failed: missing link $epub_link" >&2; exit 1; }
[[ -e "$dist_dir/$pdf_link" ]]  || { echo "EPUB metadata check failed: missing link $pdf_link" >&2; exit 1; }

echo "EPUB metadata check passed: $epub"
