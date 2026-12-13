Lifecycle fixtures are selected complete records, with all fields unchanged, from
https://endoflife.date/api/windows-server.json and https://endoflife.date/api/windows.json,
fetched once on 2026-12-13. Full responses are kept in the task planning directory.

`latest` gives major.minor.build, not the installed update revision. Server cycles
include `2022`, `2016`, `23h2-ac`, and `1809-sac`; client cycles include
`11-22h2-w`, `11-22h2-e`, `11-24h2-e-lts`, and `11-24h2-iot-lts`.
`releaseLabel` is display text, `lts` identifies LTSC/LTSB, `support` ends mainstream
support, `eol` ends ordinary security updates, and `extendedSupport` is optional paid ESU.
The E/W edition families are documented at https://endoflife.date/windows.

Nano Server is deliberately unresolved: these feeds do not establish its separate
schedule (Nano Server 2016 ended on 2018-10-09, unlike Server Core):
https://support.microsoft.com/en-us/servicing/os/windows-10/2019/02/february-12-2019-kb4487026-os-build-14393-2791.
Container base images follow their own release/channel dates, including SAC:
https://learn.microsoft.com/en-us/lifecycle/products/windows-server-semiannual-channel
and https://learn.microsoft.com/en-us/virtualization/windowscontainers/deploy-containers/base-image-lifecycle.
For 17763, InstallationType `Server` (Desktop Experience) excludes 1809 SAC and
selects 2019 LTSC: SAC did not offer Desktop Experience
(https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-in-windows-server-2019#desktop-experience).
Server Core remains ambiguous between those cycles; a stale ProductName, the offline
display-name table, ReleaseId 1809, or a `Cor` edition suffix cannot establish SAC.
`ServerStandardCor` and `ServerDatacenterCor` also occur on LTSC Server 2019:
https://www.dell.com/support/kbdoc/en-us/000136346/cannot-convert-server-core-installation-of-windows-server-2019-standard-evaluation-edition-to-non-evaluation-version.
