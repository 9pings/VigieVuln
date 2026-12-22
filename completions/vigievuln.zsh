#compdef vigievuln
# Zsh completion for vigievuln (VigieVuln — autonomous dependency auditor)
_fad_check() {
	if (( CURRENT == 2 )); then
		compadd scan system watch diff report login logout whoami auth project setup config cache serve-cache
		return
	fi
	if [[ ${words[2]} == system && $CURRENT == 3 ]]; then
		compadd collect scan watch
		return
	fi
	local -a opts
	opts=(
		'--vigievuln-proxy[Use the hosted proxy]::domain:(fr com)'
		'--proxy-cache[Shared proxy URL]:url:'
		'--proxy-cache-token[Proxy authentication key]:token:'
		'-t[extraction directory for the cleaned tree]:directory:_directories'
		'--target[extraction directory for the cleaned tree]:directory:_directories'
		'-e[leave out the dependencies whose groupId or name matches]:regex:'
		'--exclude[leave out the dependencies whose groupId or name matches]:regex:'
		'-v[print the version]'
		'--verbose[print more detail while scanning]'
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
		'--report-template[report template: a directory or a bundled name]:template:_files -/'
		'--report-var[template variable key=value]:variable:'
		'--report-url[address where the HTML report will be published]:url:'
		'--report-html-legacy[the previous HTML report]'
		'--timeout[running-time budget of the lookups (1s to 30d)]:duration:'
		'--source-timeout[budget per source: source=duration,...]:budgets:'
		'--reuse-cache[use cached answers whatever their age; ask only for what is missing]'
		'--max-advisory-age[oldest cached advisory answer accepted]:duration:'
		'--offline[no network: saved data only]'
		'--no-jars[skip embedded .jar/.war/.ear scanning]'
		'--no-binaries[skip committed native-binary scanning]'
		'--no-certs[skip certificate / key-material scanning]'
		'--no-hidden-text[skip the search for runs of invisible characters in text files]'
		'--cert-expiry-days[warn on certs expiring within N days (default 90)]:days:'
		'--retries[retries before an unreachable data source stops the run (default 5)]:count:'
		'--no-nvd-mirror[no fallback to the fkie-cad NVD mirror]'
		'(-d --disable)'{-d,--disable}'[turn off features that are on by default, comma-separated]:list:(all-libs binaries certfr certs checksums composer cpp default-excludes eol epss euvd gcve go gradle hidden-text images jars js kev maven npm nuget nvd nvd-mirror osv osv-db packagist-audit pypi report retire ruby ruby-advisories transitive vendored-js-inventory yarn)'
		'(-a --activate)'{-a,--activate}'[turn on features that are off by default, comma-separated]:list:'
		'(-r --report)'{-r,--report}'[outputs to write: html,doc,xlsx,sbom,csaf,json,sarif]:list:'
		'(-o --report-output)'{-o,--report-output}'[report output directory]:dir:_files -/'
		'--help-all[every option, including the folded ones]'
		'--no-eol[skip the end-of-life check (endoflife.date)]'
		'--eol-support[also report frameworks/runtimes out of active support that still get security fixes]'
		'--no-go[skip the Go codec]'
		'--no-ruby[skip the Ruby codec]'
		'--no-cargo[skip the Rust (Cargo) codec]'
		'--no-cpp[skip Conan, Meson wraps and git submodules]'
		'--fail-on[CI gate level]:level:(none low medium high critical kev eol)'
		'--fail-on-new[exit 1 when a production CVE finding is new since --baseline]'
		'--baseline[compare this scan with a previous findings.json]::file:_files'
		'--no-checksums[do not write a SHA256SUMS integrity manifest]'
		'--ignore[triage file of findings to suppress]:file:_files'
		'--vex[read a CSAF VEX document]:file:_files'
		'--ignore-test[leave test-scoped dependencies out]'
		'--cve-refresh[download the CVE database again]'
		'--cve-offline[use the cached CVE index only]'
		'--snyk[run Snyk on the cleaned POMs and merge its findings]'
		'--ecosystem[codecs to run]:list:(auto all maven gradle npm yarn nuget composer pypi go ruby cargo cpp binary)'
		'--no-maven[skip the Maven codec]'
		'--no-npm[skip the npm codec]'
		'--no-yarn[skip the Yarn codec]'
		'--no-nuget[skip the NuGet codec]'
		'--no-composer[skip the Composer codec]'
		'--no-pypi[skip the PyPI codec]'
		'--no-js[skip the npm and Yarn manifests]'
		'--no-retire[skip the retire.js scan of vendored JavaScript]'
		'--licenses[detect licenses and check the copyleft policy (off by default)]'
		'--completion[print shell completion]:shell:(bash zsh)'
		'--third-party-notices[print the licenses of the libraries VigieVuln is distributed with]'
	)
	_arguments $opts
}
_fad_check
