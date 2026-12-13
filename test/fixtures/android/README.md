Android feed fixture: `sdk34-june2025.json` retains the complete two June 2025
patch dates (3 groups, 26 CVEs) and one kernel LTS row from the study's saved
SDK-34 response, consulted 2026-12-13:
https://android-api.osv.dev/v1/android_sdk_34.json

Source: Google Android vulnerability data, Android OSV source listed as
CC BY 4.0 (https://google.github.io/osv.dev/data/). Changes: all other dates
and kernel LTS rows removed; JSON formatted. The CVE and ASB arrays remain
independent sets, with no positional pairing. This is a bounded test corpus,
not evidence of current bulletin completeness. No third-party APK is distributed.

`osv-june2025.json` reduces the study's saved records from
`https://api.osv.dev/v1/vulns/ASB-A-331730488`, `ASB-A-391895923` and
`ASB-A-406236621` to IDs/aliases, modification dates, Android packages,
branches, ranges and fixing SPLs (same Android OSV attribution). The test
reconciles these three samples, not the complete ASB. Vanir signatures and
other payloads are omitted. Production assessment uses the SDK feed only;
it does not query these detail endpoints or interpret arbitrary OSV ranges.

`ext4.img.gz` and `sparse.img.gz` are the study's synthetic 8 MiB ext4 filesystem
and its Android sparse encoding. Their only payload is a generated `build.prop`
declaring release 14, SDK 34, SPL 2025-05-05 and an example fingerprint. The study
created ext4 with `mkfs.ext4 -b 4096 -d <synthetic-root>` and encoded each block
as a sparse RAW or FILL chunk. These are smoke fixtures, not real firmware;
the absent codename deliberately prevents advisory branch qualification.
