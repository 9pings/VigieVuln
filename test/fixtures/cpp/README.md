# Small C/C++ declaration fixtures

These are validation cases, not a population benchmark or vulnerability corpus.

- Conan text: pinned, range, user/channel, tool and test requirements following
  the Conan 2 text-format documentation cited by the study.
- Conan locks: reduced examples of documented schema 0.4 (Conan 1 graph) and
  0.5 (Conan 2 requirement lists), with a partial node, recipe/binary revisions,
  host/build contexts and merged versions. These are constructed fixtures, not
  locks produced by running Conan or independently acquired consumer locks.
- `conanfile.py` is an executable trap. The collector must not read or execute it.
- `meson/subprojects/zlib.wrap` is the study's saved GLib 2.80.0 wrap, unchanged:
  https://raw.githubusercontent.com/GNOME/glib/2.80.0/subprojects/zlib.wrap
  It records the zlib 1.2.11 archive and a separate WrapDB patch.
- The other wraps are small declarations using the study's zlib peeled commit
  and explicit tag, plus a floating revision and a path escape.
- `.gitmodules` reduces the gRPC 1.62.0 zlib declaration and adds a relative URL.
  Tests construct index/tree bytes themselves (without git), using gRPC's saved
  gitlink 09155eaa2f9270dc4ed1fa13e2b4b2613e6e4851.
- OSV tests use injected fake providers. Tag-object and commit IDs are from the
  study; no saved response count is treated as an evergreen vulnerability count.

`advisories/` contains reduced projections of the study's saved public OSV and
curl publisher records (observed 2026-12-13). Descriptions, severity and most
enumerated versions are omitted; original Git ranges and provenance references
are retained. These projections are test data, not a complete advisory feed.

| Projection | Original public source | SHA-256 of the study's full input |
|---|---|---|
| zlib CVE-2022-37434 | https://api.osv.dev/v1/vulns/CVE-2022-37434 | dcaaa651f14fee83b9efc8eea1a5f9968e0e740b20c2ddf4064f4a7f13a88ff1 |
| OpenSSL CVE-2022-3602 | https://api.osv.dev/v1/vulns/CVE-2022-3602 | 103b0beff9fc7d43eb0016068a4e976d528951a54cbfc028e4f7e6951c1175af |
| curl CVE-2023-38545 | https://api.osv.dev/v1/vulns/CVE-2023-38545 | 94491c7c6057b62c4ebe24a5fe491b2ee211f54f363a9d8a657b23a6d810b70d |
| curl publisher | https://curl.se/docs/CVE-2023-38545.json | 32ae50baef64660639e0bc472ecd8bb811943c4cea20091c5e9b634703142de0 |

OSV CVE conversions: CC-BY-4.0, attribution to OSV and the origin references in
each record. Curl publisher data: MIT per the OSV source/license register cited
by the study. See https://google.github.io/osv.dev/data/ for per-origin notices.
