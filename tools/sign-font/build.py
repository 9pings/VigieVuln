#!/usr/bin/env python3
"""tools/sign-font/build.py — rebuild the severity sign font of the HTML pages.

DEV-TIME ONLY; needs network access (or --source) and fontTools with brotli:

    python3 -m venv "$TMPDIR/sign-font-venv"
    "$TMPDIR/sign-font-venv/bin/pip" install fonttools brotli
    "$TMPDIR/sign-font-venv/bin/python" -I tools/sign-font/build.py

The report, the delta page, the status page and the fleet view write the signs of the severity
scale as Unicode characters (lib/reports/html/app/severity.js), so that a copied text carries them.
This subset of Noto Color Emoji (COLRv1, vector; SIL Open Font License 1.1, no Reserved Font Name)
draws exactly those eight characters the same way in every browser that reads COLRv1 (Chrome,
Edge, Firefox); elsewhere (Safari) the system emoji font draws them. The full font is never
committed: the source is downloaded at a pinned commit and checked against its SHA-256, then
subset with fontTools, and only the subset is written, as base64 in
lib/reports/templates/sign-font.js. BUILD.json records the inputs and the SHA-256 of the
subset; test/sign-font.test.js fails when the committed font differs from that record.

To update: change SOURCE_URL and SOURCE_SHA256 below, run this script, run `npm run notices`,
and commit the result.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import sys
import tempfile
import urllib.request

from fontTools import subset
from fontTools.ttLib import TTFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
COMMIT = 'e20cbc2bbec1926686be9f9bee7d1d2cfa1fea0e'  # googlefonts/noto-emoji, tag v2026-09-24-unicode18_0
SOURCE_URL = f'https://raw.githubusercontent.com/googlefonts/noto-emoji/{COMMIT}/2D/fonts/Noto-COLRv1.ttf'
SOURCE_SHA256 = 'b8e25ea68db82f9e4d0aee921f4420be2be39887bd5c893a2ad98710531f9d0c'
LICENSE_URL = f'https://raw.githubusercontent.com/googlefonts/noto-emoji/{COMMIT}/2D/fonts/LICENSE'
LICENSE_SHA256 = '6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2'
# The signs of lib/reports/html/app/severity.js, and the emoji variation selector that follows
# ⚠ ℹ ☠ ☣ there (the font keeps its variation sequences, cmap format 14).
SIGNS = [0x1F4A3, 0x1F6A8, 0x26A0, 0x1F514, 0x2139, 0x1FAA6, 0x2620, 0x2623]
UNICODES = SIGNS + [0xFE0F]
FAMILY = 'VigieVuln Signs'
TARGET_JS = os.path.join(ROOT, 'lib', 'reports', 'templates', 'sign-font.js')
TARGET_BUILD = os.path.join(ROOT, 'lib', 'reports', 'templates', 'sign-font.BUILD.json')
NOTICES = os.path.join(ROOT, 'licenses', 'noto-emoji')


def fetch(url, sha256, path=None):
	if path:
		with open(path, 'rb') as f:
			data = f.read()
	else:
		with urllib.request.urlopen(url, timeout=120) as response:
			data = response.read()
	digest = hashlib.sha256(data).hexdigest()
	if digest != sha256:
		sys.exit(f'{url}: SHA-256 {digest}, expected {sha256}')
	return data


def main():
	parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
	parser.add_argument('--source', help='a downloaded Noto-COLRv1.ttf (checked against the pinned SHA-256)')
	parser.add_argument('--license', help='its downloaded LICENSE (checked against the pinned SHA-256)')
	args = parser.parse_args()
	source = fetch(SOURCE_URL, SOURCE_SHA256, args.source)
	license_text = fetch(LICENSE_URL, LICENSE_SHA256, args.license).decode('utf-8')

	# The source's own head.modified is kept: the same inputs give the same bytes.
	font = TTFont(io.BytesIO(source), recalcTimestamp=False)
	copyright_line = font['name'].getDebugName(0)
	version = font['name'].getDebugName(5)
	options = subset.Options()
	options.flavor = 'woff2'
	options.layout_features = ['*']
	options.hinting = False
	options.desubroutinize = True
	options.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14]
	options.drop_tables += ['vhea', 'vmtx']
	subsetter = subset.Subsetter(options=options)
	subsetter.populate(unicodes=UNICODES)
	subsetter.subset(font)
	missing = [hex(u) for u in SIGNS if u not in font.getBestCmap()]
	if missing:
		sys.exit(f'the source font lacks {missing}')
	# A modified version is named apart from the original (OFL 1.1, condition 3 asks it only for a
	# Reserved Font Name; Noto Color Emoji has none, the new name avoids any confusion all the same).
	for record in font['name'].names:
		if record.nameID in (1, 4, 16):
			record.string = FAMILY
		elif record.nameID == 6:
			record.string = FAMILY.replace(' ', '')
		elif record.nameID == 3:
			record.string = f'{FAMILY}; subset of Noto Color Emoji {COMMIT[:12]}'
	with tempfile.TemporaryDirectory() as tmp:
		out = os.path.join(tmp, 'signs.woff2')
		font.flavor = 'woff2'
		font.save(out, reorderTables=False)
		with open(out, 'rb') as f:
			woff2 = f.read()
	digest = hashlib.sha256(woff2).hexdigest()
	encoded = base64.b64encode(woff2).decode('ascii')
	unicode_range = ','.join(f'U+{u:X}' for u in sorted(UNICODES))
	with open(TARGET_JS, 'w', encoding='utf-8', newline='\n') as f:
		f.write("'use strict';\n")
		f.write('// lib/reports/templates/sign-font.js — written by tools/sign-font/build.py; do not edit.\n')
		f.write(f'// {FAMILY}: the eight signs of the severity scale, a subset of Noto Color Emoji (COLRv1, SIL OFL 1.1,\n')
		f.write(f'// {copyright_line}; licenses/noto-emoji/). WOFF2, {len(woff2)} bytes, SHA-256 {digest}.\n')
		f.write(f"module.exports = {{\n\tfamily: '{FAMILY}',\n\tunicodeRange: '{unicode_range}',\n\tsha256: '{digest}',\n\twoff2: '{encoded}',\n}};\n")
	record = {
		'_comment': 'Written by tools/sign-font/build.py; do not edit.',
		'name': 'Noto Color Emoji (subset: VigieVuln Signs)',
		'version': version.split(';')[0].replace('Version ', ''),
		'license': 'OFL-1.1',
		'repository': 'https://github.com/googlefonts/noto-emoji',
		'source': SOURCE_URL,
		'sourceSha256': SOURCE_SHA256,
		'unicodes': [f'U+{u:04X}' for u in UNICODES],
		'files': {'sign-font.js (woff2)': digest},
	}
	with open(TARGET_BUILD, 'w', encoding='utf-8', newline='\n') as f:
		f.write(json.dumps(record, indent='\t', ensure_ascii=False) + '\n')
	os.makedirs(NOTICES, exist_ok=True)
	with open(os.path.join(NOTICES, 'COPYRIGHT'), 'w', encoding='utf-8', newline='\n') as f:
		f.write(f'{copyright_line}\n\nNoto Color Emoji, {version}\n{SOURCE_URL}\n\n'
			f'VigieVuln embeds a subset of this font (the {len(SIGNS)} signs of its severity scale), renamed "{FAMILY}",\n'
			'in the HTML pages it writes, as allowed by the SIL Open Font License 1.1.\n')
	with open(os.path.join(NOTICES, 'LICENSE'), 'w', encoding='utf-8', newline='\n') as f:
		f.write(license_text.replace('\r\n', '\n'))
	print(f'{os.path.relpath(TARGET_JS, ROOT)}: {len(woff2)} bytes of WOFF2 ({len(encoded)} in base64), SHA-256 {digest}')


if __name__ == '__main__':
	main()
