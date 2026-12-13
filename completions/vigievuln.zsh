#compdef vigievuln
# Zsh completion for vigievuln (VigieVuln — autonomous dependency auditor)
_fad_check() {
	if (( CURRENT == 2 )); then
		compadd scan system watch login logout whoami setup config cache diff serve-cache
		return
	fi
	if [[ ${words[2]} == system && $CURRENT == 3 ]]; then
		compadd collect scan
		return
	fi
	local -a opts
	opts=(
		'--vigievuln-proxy[Use the hosted proxy]::domain:(fr com)'
		'--proxy-cache[Shared proxy URL]:url:'
		'--proxy-cache-token[Proxy authentication key]:token:'
		'-t[output directory]:directory:_directories'
		'--target[output directory]:directory:_directories'
		'-e[regex of groupId to exclude]:regex:'
		'--exclude[regex of groupId to exclude]:regex:'
		'-v[print the version]'
		'--verbose[verbose]'
		'--force-update[revalidate online sources]'
		'(-r --report)'{-r,--report}'[outputs to write: html,doc,xlsx,sbom,csaf,json,sarif]:list:'
		'--report-output[base dir for default-named outputs]:directory:_directories'
		'--report-html[write HTML report]::file:_files'
		'--report-doc[write Word .doc report]::file:_files'
		'--report-xlsx[write Excel .xlsx workbook]::file:_files'
		'--report-sbom[write CycloneDX 1.6 SBOM]::file:_files'
		'--report-csaf[write CSAF 2.0 VEX]::file:_files'
		'--report-json[write flat findings JSON]::file:_files'
		'--report-sarif[write SARIF 2.1.0 log]::file:_files'
		'--no-report[write no output files (gate-only)]'
		'--no-jars[skip embedded .jar/.war/.ear scanning]'
		'--no-binaries[skip committed native-binary scanning]'
		'--no-certs[skip certificate / key-material scanning]'
		'--no-hidden-text[skip the search for runs of invisible characters in text files]'
		'--cert-expiry-days[warn on certs expiring within N days (default 90)]:days:'
		'--retries[retries before an unreachable data source stops the run (default 5)]:count:'
		'--no-nvd-mirror[NVD only, no fkie-cad mirror fallback]'
		'(-d --disable)'{-d,--disable}'[turn features OFF, comma-separated]:list:(all-libs binaries certfr certs checksums composer cpp default-excludes eol epss euvd gcve go gradle hidden-text images jars js kev maven npm nuget nvd nvd-mirror osv osv-db packagist-audit pypi report retire ruby ruby-advisories transitive vendored-js-inventory yarn)'
		'(-a --activate)'{-a,--activate}'[turn ON what is off by default, comma-separated]:list:'
		'(-r --report)'{-r,--report}'[outputs to write: html,doc,xlsx,sbom,csaf,json,sarif]:list:'
		'(-o --report-output)'{-o,--report-output}'[report output directory]:dir:_files -/'
		'--help-all[every option, including the folded ones]'
		'--no-eol[skip the end-of-life check (endoflife.date)]'
		'--eol-support[also report frameworks/runtimes out of active support that still get security fixes]'
		'--no-go[skip the Go codec]'
		'--no-ruby[skip the Ruby codec]'
		'--no-cargo[skip the Rust (Cargo) codec]'
		'--no-cpp[skip Conan, Meson wraps and git submodules]'
		'--fail-on[CI gate level]:level:(none low medium high critical kev)'
		'--fail-on-new[fail CI on new production CVEs vs --baseline]'
		'--baseline[diff this scan against a prior findings JSON]::file:_files'
		'--no-checksums[do not write a SHA256SUMS integrity manifest]'
		'--ignore[suppress findings file]:file:_files'
		'--vex[ingest CSAF VEX]:file:_files'
		'--ignore-test[skip test-scoped deps]'
		'--cve-refresh[force CVE re-download]'
		'--cve-offline[use cached CVE only]'
		'--snyk[run snyk and merge]'
		'--ecosystem[codecs to run]:list:(auto all maven gradle npm yarn nuget composer pypi go ruby cargo cpp binary)'
		'--no-maven[skip the Maven codec]'
		'--no-npm[skip the npm codec]'
		'--no-yarn[skip the Yarn codec]'
		'--no-nuget[skip the NuGet codec]'
		'--no-composer[skip the Composer codec]'
		'--no-pypi[skip the PyPI codec]'
		'--no-js[alias: skip JS/npm/yarn]'
		'--no-retire[skip retire.js vendored-JS scan]'
		'--licenses[run license detection + copyleft policy (off by default)]'
		'--completion[print shell completion]:shell:(bash zsh)'
		'--third-party-notices[print the licenses of the libraries VigieVuln is distributed with]'
	)
	_arguments $opts
}
_fad_check
