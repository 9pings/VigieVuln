#!/usr/bin/env bash
# Bash completion for vigievuln (VigieVuln — autonomous dependency auditor)
# Source this file or copy it to /etc/bash_completion.d/vigievuln
_fad_check_complete() {
	local cur prev opts
	COMPREPLY=()
	cur="${COMP_WORDS[COMP_CWORD]}"
	prev="${COMP_WORDS[COMP_CWORD-1]}"
	opts="--activate --adb --add-repo --advisory-config --advisory-query-ttl --allow-insecure-http --app-plugins --auth --baseline --cache-dir --cert-expiry-days --completion --config --cve-offline --cve-refresh --definitions --disable --distribution --docker --docker-socket --drupal-advisories --drupal-advisories-live --ecosystem --enrich --eol-support --exclude --exclude-path --expected-digest --export-anonymized --export-cache --export-inventory --fail-on --fail-on-incomplete --fail-on-new --fleet --force --force-update --freshness --gcve-offline --github-token --help --help-all --host --id --ignore --ignore-test --image --image-platform --image-retire --images --images-only --import-advisories --import-anonymized --import-cache --include-config --include-minor --include-users --insecure --inventory --lang --licenses --limits --list-app-plugins --list-repos --max-advisory-age --max-age --max-body-mb --max-concurrent --max-entries --max-store-mb --max-transfer-mb --name --no-all-libs --no-binaries --no-cargo --no-certfr --no-certs --no-checksums --no-composer --no-cpp --no-default-excludes --no-distro-advisories --no-eol --no-eol-support --no-epss --no-euvd --no-gcve --no-go --no-gradle --no-hidden-text --no-image-retire --no-images --no-jars --no-js --no-kev --no-maven --no-npm --no-nuget --no-nvd --no-nvd-mirror --no-osv --no-osv-db --no-packagist-audit --no-publisher-advisories --no-pypi --no-report --no-retire --no-reuse-stable-advisories --no-ruby --no-ruby-advisories --no-swr --no-transitive --no-vendored-js-inventory --no-yarn --nvd-cpe-match --nvd-key --offline --osv-db --osv-db-refresh --output --platform --port --prefer-sbom --prepare-cache --prepare-offline --prepare-project --prestashop-advisories --prestashop-advisories-live --private-component --projects --proxy --proxy-cache --proxy-cache-token --proxy-rate-limit-wait-ms --public-component --quiet --refresh-after --registry --registry-auth --remove-repo --replace --repo --report --report-csaf --report-doc --report-html --report-html-legacy --report-json --report-output --report-sarif --report-sbom --report-template --report-url --report-var --report-xlsx --reports --retire-refresh --retries --reuse-stable-advisories --root --sbom --scan-context --seed --seed-only --set-nvd-key --set-proxy-cache --set-proxy-cache-token --show-config --snapshot-complete --snyk --source-profile --source-timeout --spip-advisories --spip-advisories-live --src --stable-advisory-age-days --sync-advisories --target --third-party-notices --timeout --title --token --transitive-depth --trust-key --ttl --typo3-advisories --typo3-advisories-live --typosquat --unset-proxy-cache --unset-proxy-cache-token --upstream-proxy --upstream-timeout --verbose --version --vex --vigievuln-proxy --wordfence-api-key --wordfence-feed --wordfence-feed-url --wordfence-key --wordfence-live --wp-checksums --wp-checksums-live --wp-checksums-locale --add-tag --collect --command --delete-hosted --hosted --hosted-project --level --mail --mail-from --no-check --no-command --no-exclude --no-exclude-path --no-freshness --no-hosted --no-ignore-test --no-mail --no-mail-from --no-notify --no-report-template --no-status-title --no-webhook --packages-only --print --refresh --remove-tag --sendmail --status-title --tag --webhook --webhook-format --write"
	if [[ "$COMP_CWORD" -eq 1 ]]; then
		COMPREPLY=( $(compgen -W "scan system watch diff report login logout whoami auth project setup config cache serve-cache" -- "$cur") )
		return 0
	fi
	if [[ "${COMP_WORDS[1]}" == system && "$COMP_CWORD" -eq 2 ]]; then
		COMPREPLY=( $(compgen -W "collect scan watch" -- "$cur") )
		return 0
	fi
	case "$prev" in
		scan|collect)
			COMPREPLY=( $(compgen -f -- "$cur") )
			return 0 ;;
		--target|-t|--report-output|-o)
			COMPREPLY=( $(compgen -d -- "$cur") )
			return 0 ;;
		--vigievuln-proxy)
			COMPREPLY=( $(compgen -W "fr com" -- "$cur") )
			return 0 ;;
		--disable|-d)
			COMPREPLY=( $(compgen -W "all-libs binaries certfr certs checksums composer cpp default-excludes eol epss euvd gcve go gradle hidden-text images jars js kev maven npm nuget nvd nvd-mirror osv osv-db packagist-audit pypi report retire ruby ruby-advisories transitive vendored-js-inventory yarn" -- "$cur") )
			return 0 ;;
		--ecosystem)
			COMPREPLY=( $(compgen -W "auto all maven gradle npm yarn nuget composer pypi go ruby cargo cpp binary" -- "$cur") )
			return 0 ;;
		--completion)
			COMPREPLY=( $(compgen -W "bash zsh" -- "$cur") )
			return 0 ;;
	esac
	if [[ "$cur" == -* ]]; then
		COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
		return 0
	fi
}
complete -F _fad_check_complete vigievuln
