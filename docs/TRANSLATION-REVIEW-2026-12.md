# Review of the CLI's French and English wording — December 2026

Every user-facing text of the CLI was read **where it appears**, in French and in English:

- the new HTML report, rendered from the parity corpus (`test/helpers/report-corpus.js`, 13 scan
  types) and from the ten `findings.json` documents of the report design study with
  `vigievuln report render --lang fr|en`; each report was opened in headless Chrome and every view,
  target tab, side panel, chart (and its text alternative), chart dialog, empty state, copied summary,
  AI prompt, ticket, JSON and CSV hand-over was dumped and read;
- the previous report (`--report-html-legacy`) on the same corpus;
- the alert texts (mail subject and body, Slack, ntfy, terminal, `vigievuln diff`) rendered with
  fixture events (new, worse, fix available, resolved, malicious, KEV, end of life, end of life soon,
  stale inventory, incomplete check, 30 events), with the default and the `atelier-exemple` templates;
- the status page and the fleet view of `watch serve`, rendered with fixture entries;
- the terminal output of `scan`, `system scan`, `system collect`, `watch` and `system watch`,
  `report`, `diff` (and `--lang fr`) run offline on fixtures, every `--help`, and the XLSX sheet.

The hosted site's review (`../server-main/docs/TRANSLATION-REVIEW-2026-12.md`) was followed for the
conventions and the glossary, **except the severity words**, which are the maintainer's decision for
the CLI (see the end of this file for the remaining differences).

## Conventions now applied

| | French | English |
|---|---|---|
| Colon, percent | no-break space U+00A0 before: `Cible : …`, `12 %` | none: `Target: …`, `12%` |
| Semicolon, `?`, `!` | narrow no-break space U+202F before | none |
| Guillemets | `« … »` with U+00A0 inside | `“…”` in reports, ASCII quotes in terminal and help |
| Apostrophe | typographic `’` | as written |
| Decimals and percentages | comma: `12,0 %` | point: `12.0%` |
| CVSS scores | point, the CVSS notation: `9.8` | `9.8` |
| Dates | long in running text (`1er décembre 2021`), ISO in tables, alerts and tickets | `1 December 2021`, ISO in tables |
| Plurals | separate forms; 0 and 1 take the singular; never `(s)` | separate forms; never `(s)` |

The French spacing and apostrophes are applied by one function,
`lib/reports/html/app/typography.js`, to VigieVuln's own wordings **before** their values are filled
in, so that data (a path, a URL, a package name, an advisory text) is never changed. It is used by the
new report (`render.js` `t()`), the hand-over texts (`dispatch.js`), the previous report's catalogue
(`lib/reports/i18n.js` `makeT`), the status page and fleet view (`status/kit.js`) and the alert
templates (`text/index.js`, applied to the template text, not to the values). It only adds a space
when the sign ends a word, so `:warning:`, `a:b` or `?q=` are left alone. In JavaScript sources the
spaces are written as `\u00a0` / `\u202f`, never as invisible characters.

## What changed

### New HTML report (`lib/reports/html/`, templates)

| Where | Before | After | Why |
|---|---|---|---|
| `app/i18n.js` `sev.*`, `chart.band.*`, evidence priority bands | Élevée / Moyenne / Faible / Inconnue; EN Unknown | Majeure / Modérée / Mineure / Non notée; EN Unrated | decided severity words (the badges already used them; filters, chart slices and the side panel did not) |
| `home.exploited`, summaries, hand-over | exploitée (KEV, EUVD) | exploitée (KEV/EUVD); sources joined with `/` everywhere | decided term |
| `x.legend.body` FR / EN | « tête de mort » for KEV; EN described an older badge set | « signe radioactif » / "radioactive sign"; both describe the same scale, non notée included | KEV is the radioactive sign; same meaning in both languages |
| Every hard-coded ` : ` of `render.js`, `charts.js`, `annex.js`, `app.js`, `dispatch.js`, fleet tickets | "Target : x", "Plan action : …", "Hand over · Whole target : x", "1. stdlib : 2 ; 2. …", "- **Target** : …" in **English** | `c.colon` / `c.semi`: "Target: x" in English, « Cible : x » in French | English never has a space before a colon |
| Counts with `(s)` or a wrong plural | « 1 vulnérabilités en production », « 0 vulnérabilités », « 2 changement(s) », « 4 vérification(s) ont échoué », « 10 limite(s) », "1 CVEs", "4 CVE" (EN), « 1 nouvelles · 1 résolues » | singular and plural forms (`a\|b`) chosen by the count; « 1 nouvelle · 1 résolue » | proper plurals |
| Tool sentences and codes in the data (limits, warnings, notices, source states, coverage codes, check reasons) | shown in English in the French view; codes `completed`, `not-run`, `disabled` | `html/messages.js` translates them at build time with the tool-messages catalogue (`core.texts.fr`), shown with `c.msg()` / `c.code()` | a French report must not show the tool's own English sentences |
| Disclaimer | English in the French view | the French text when the document carries the standard disclaimer | the closing note is chrome, not data |
| Whole-target changes (`plan.change`, ticket "Change") | « Changement du modèle de correction : Windows cumulative update » | « Changement : Mise à jour cumulative Windows » (also Android, system packages, image, reboot, « 12 paquets ») | English labels of the remediation model in French; the English view keeps the model's own label |
| Owner the plan could not establish | "Unresolved ownership" in the French view | « Propriétaire non déterminé » | label, not data |
| Chart dialog tabs | raw keys `chart.image-fix`, `chart.image-origin` | the chart titles | missing keys |
| Empty chart text alternative | « Disponibilité des correctifs. . » | « … Aucune donnée. » / "No data." | broken sentence |
| Appendix page | "Annexes" and "Annexes : inventaires et contexte" (two pages called Annexes) | « À propos du rapport » / "About this report" | two pages had the same name |
| Eyebrow (default template) | « Rapport d’audit de sécurité » / "Security audit report" | « Rapport de vulnérabilités » / "Vulnerability report" | the disclaimer says the report is not a security audit; the example consultancy template keeps "audit" |
| `app.generated` | « Produit avec VigieVuln » / "Produced with" | « Généré par VigieVuln » / "Generated by" | « produit » reads as a noun |
| Gestures | « par une mise à jour », « fermé par un redémarrage », « noyau installé, non chargé », « pas de correctif publié » | « par une mise à jour », « par un redémarrage », « noyau installé non chargé », « sans correctif publié »; EN "installed kernel not running", "no published fix" | glossary; parallel forms |
| `g.pairs` | « 2 couples vulnérabilité et paquet source, 2 paquets sources » | « Couples vulnérabilité–paquet source : 2 ; paquets sources : 2 » | two counts, no plural trap |
| Filters, columns | « Sans correctif », « Exploit. », EN "Fix published", "Behind", "To" | « Sans correctif publié », « Exploitée », "Published fix", "Outdated", « Dernière version » / "Latest version" | glossary; the column shows the latest version |
| `plan.hide.done` | « Masquer les faits » | « Masquer les éléments faits » | « faits » read as "facts" |
| `chart.t.cwe` | « (par criticité) », "direct vulns (by criticality)" | « (par sévérité) », "direct vulnerabilities (by severity)" | never « criticité »; no abbreviation |
| `chart.s.modules`, `chart.n.*` | « … des dépendances directes, par module »; "+{n} transitive CVE(s)"; "Shared findings count once" | « … des dépendances directes de production … »; plural forms; "A shared vulnerability counts once per affected module." | same meaning in both; plurals |
| `chart.t.targets.system` EN | "Findings per image or system" | "Vulnerabilities per image or system" | same word as FR |
| `eol.block`, `eol.branchfix`, `eol.components` | « 1 produit à quitter », "product to leave"; « les 1 CVE trouvées demandent » | « produit à migrer » / "product to migrate"; « la CVE trouvée est corrigée en … » | natural wording, plurals |
| `t.sum.eol` | « Log4j 2.14 en fin de vie. » / "… is end of life." (wrong with several names) | « En fin de vie : … » / "End of life: …" | agreement with several products |
| `home.dev` | « 1 autre en développement ou test » | « + 1 dans des dépendances de développement ou de test » | clearer |
| Evidence panel | EN "Known exploited (CISA)", "Advisory-specific candidate", "Patch / Commit", "Suppressed", "100th percentile" (generic "91th"); FR « Avis de publication » | "Known exploited (CISA KEV)" (site wording), "Candidate version of the advisory", "Patch / commit", "Set aside", "percentile 91"; « Avis de l’éditeur du logiciel » | glossary, ordinal error, wrong French |
| EPSS, percentages | « 12.0 % » in French, "12.0 %" in English | « 12,0 % », "12.0%" | numbers per language |
| Dates | « fin de vie depuis le 2021-12-01 » in prose; « 1 décembre » | long dates in prose with « 1er »; ISO kept in tables | dates per language |
| Hand-over (`dispatch.js`) | « Rescanner », « Faits (scan … du 2026-12-21) », Android update worded "apply the system package updates", "— 1 CVE :" with nothing after, EN "report of" | « Relancer le scan », long date, « installer la mise à jour de sécurité Android » / Windows, no dangling colon, "report dated", "scan, <date>" | wording, wrong gesture |
| Changes line on the home page | « Changements (shop) : 1 nouvelles · 1 résolues … » | « … : 1 nouvelle · 1 résolue · 2 inchangées · 0 non comparable » | plurals |
| Changes table rows | raw keys `eol`, `obsolete`, `outdated`, `licenses` | « Fins de vie », « Composants obsolètes », « Versions en retard », « Licences à revoir » | raw codes |
| Annex | « Répertoires ignorés » vs « Répertoires exclus »; `mode` / `online` raw; EN "Source limitations", "Runtime" | one term, « Répertoires exclus »; « Mode : en ligne (online) »; "Source limits", "Environment" | consistency |
| Sidebar, breadcrumb | « Parc » hard-coded in English view | `nav.fleet` | missing translation |
| `data/cwe-names-fr.json` | straight apostrophes (also read by the hosted site) | ’ | typography |

### Alerts, deltas, status page, fleet view

| Where | Before | After | Why |
|---|---|---|---|
| Mail, Slack, ntfy, terminal templates (default, atelier-exemple) | « … et 10 autre(s), voir le rapport. », « exploitée(s) connue(s) », « entrée(s) », « hôte(s) », « paquet(s) » | « … et 10 de plus : voir le rapport. », `kevLine` (« 1 connue comme exploitée »), « Entrées non comparables : 3. », « 2/5 hôtes » | no `(s)` |
| Mail body | « 2 alertes au niveau majeure ou au-dessus » / "at level high or above" | « 2 alertes (seuil suivi : majeures et plus) » / "(level followed: high and above)" | « au niveau majeure » did not agree |
| Mail body | « Corrigé dans : pas de correctif publié à ce jour », "Fixed in: no fix published yet" | « Sans correctif publié à ce jour. », "No published fix yet." | glossary |
| Mail body EN | "☣︎ Malicious (malicious package)" | "☣︎ Malicious package" | repetition |
| Example mail | « depuis notre vérification du  : » when an alert has no baseline date; « en fin de vie depuis le » a future date | the sentence without the date; « arrive en fin de vie le … » | broken sentences |
| Watch notices in a French alert | "the inventory assessed was collected 40 days ago…", "the last 3 checks failed…" | translated; values (count, command, failure) kept | English in French alerts |
| Terminal (`diff`) | « +1 nouvelles -0 disparues 0 inchangées », "(1 previous unassessed, 1 current unassessed)", « Nouvelles vulnérabilités CVE en production » | « 1 en plus, 0 en moins, 0 sans changement », "(baseline: 1, current audit: 1)", « Nouvelles CVE en production »; rows « Composants obsolètes », « Versions en retard » | plurals, same meaning in both |
| Event names | « Inventaire ancien » / "Old inventory" | « Inventaire trop ancien » / "Inventory too old" | the status page's wording |
| Status page | « contrôle », « contrôlé », « Contrôle en échec », « Gravité », « majeure et plus », « relu à chaque contrôle »; EN "1 too old : web-05" | « vérification », « vérifié », « Vérification en échec », « Sévérité », « majeures et plus », « relu à chaque vérification »; "1 too old: web-05" | one word for a check (alerts said « vérification »); glossary |
| Fleet view tickets and prompts | « 1 paquet(s) à mettre à niveau sur 1 hôte(s) », « {hosts} hôte(s) en retard », `**Groupe**: ` (English colon in French) | « 1 paquet à mettre à niveau sur 1 hôte », « 1 hôte à remettre au niveau des pairs », French colon | plurals, typography |
| Changes page (delta) | « devenu fin de vie », « pas de correctif publié », « sans KEV » | « passé en fin de vie depuis la référence », « sans correctif publié », « pas encore KEV » | wording |
| Mail subject | no-break spaces collapsed by the header folding | kept | typography |

### Previous report and shared catalogue (`lib/reports/i18n.js`, `cve-report.js`, `charts.js`, `artifacts/report.js`)

| Where | Before | After | Why |
|---|---|---|---|
| `makeT` (every French entry) | ordinary spaces before « : ; ? ! % », straight apostrophes | `typography.js` applied before the values | one convention |
| Severity labels, charts, Windows and Android tables | Élevées / Moyennes / Faibles / Inconnues, « Gravité maximale », raw `critical: 2` | Majeures / Modérées / Mineures / Non notées, « Sévérité maximale », the labels | decided words |
| Chart tooltips, EPSS, CWE tooltips, coverage lanes | "Critiques: 2/4 (50%)", « 12.0 % » | « Critiques : 2/4 (50 %) », « 12,0 % »; English unchanged | typography, decimals |
| `(s)` in about 15 keys ("finding(s)", "CVE(s)", "package/version(s)", "rows, files"…) | « 1 résultats CVE », « 1 lignes » | singular and plural keys, or « libellé : valeur » when two counts meet | plurals |
| Kinds in CMS charts | "core Drupal", "plugin Acme" in French | « cœur », « extension », « thème », « extension obligatoire » | English in French (also drawn by the new report) |
| Initials of the direct/transitive legend | « 2C 1É » | « 2 crit. 1 maj. … »; EN "2C 1H" | the three M levels |
| Anglicisms and grammar | backdoor, findings, checkout, snapshot, plugin, lockfile, « les transitives », « n’a pas tourné », « DB VigieVuln » | porte dérobée, résultats, extraction, instantané, extension, fichier de verrouillage, dépendances transitives, « n’a pas été exécutée », « base VigieVuln » | anglicisms |
| `tool-messages.js` | 21 English tool sentences shown in French reports | French templates | English in French |
| KEV flag | « Vulnérabilité activement exploitée (CISA KEV) » | « Exploitation connue (CISA KEV) » / "Known exploited (CISA KEV)" | site wording |
| `remediation-report.js`, `risk-report.js` | "Fixed build : …" (English colon in English), « Gravité maximale », "The CVE concerned are listed" | per-language colon, « Sévérité maximale », "The CVEs concerned" | typography, glossary, plural |
| `artifacts/scan.js` (recorded message) | "1 native binaries have no authenticated package/version identity." | "1 native binary has…", with its French template | wrong plural in the data |

### Terminal, help, XLSX

| Where | Before | After | Why |
|---|---|---|---|
| Main `--help`, bare `vigievuln` | list wrapped badly, `diff`, `project`, `serve-cache` missing; "full report: CVE + EOL + obsolete + outdated + licenses" | aligned list of every command; "vulnerabilities, end of life, obsolete, outdated" | broken and incomplete; licences are off by default |
| Scan options | capitals for emphasis ("write NO output files", "LOW PRECISION"), "deps", "coord", "Github", defaults printed twice, "exit non-zero" | plain sentences, words spelled out, "GitHub", one default, "exit 1" (what it does) | consistent style, accuracy |
| `--no-osv`, `--no-all-libs`, `--no-js`, `--lang` | "Google/GitHub aggregated Maven CVE feed", "Maven Central queries", "Chrome + CWE titles" | "the aggregated open-source advisory database", "the registry queries", "the report's own texts and CWE titles" | inaccurate or internal jargon |
| `system scan`, `system collect`, `watch`, `report`, `setup`, `login`, `project`, `cache` help | noun phrases, "write json report", lowercase product names, "zero network access", `--report-output ./rapport` | verbs, "write the findings JSON", Drupal/PrestaShop/TYPO3/SPIP, "no network", `./report` | readability; a French word in English |
| About 60 counts in terminal output | "1 module(s) · 1 direct dep(s)", "match(es)", "library(ies)", "26 vulns" | `ui.count(n, one, many)`: "1 module · 1 direct dependency", "26 vulnerabilities" | plurals |
| `terminal.js` | "4 unknown", "kernel installed, not running", "Debian … 12 (bookworm) 12", "(see report)" | "4 unrated", "installed kernel not running", no doubled version, "(see the report)" | glossary, doubled word |
| Scan results | "EOL frameworks", "(see report ch.1B / 1C / 2.4)", hint "pass -a/--allLibs", "Baseline diff … previous unassessed" | "End of life", "(see the report)", "registries not queried (-d all-libs)", "Changes since the baseline …" | chapter numbers of the old renderer, a flag that did not exist |
| `vigievuln diff --lang fr` | « 2 critique », "✅ diff written" in English | « 2 critiques », « Différences écrites » | agreement, language |
| Login prompt | "Email: " | "E-mail: " | site glossary |
| XLSX | sheets "EOL", "Excluded dirs", "Diff"; columns "Fix version", "EOL date", "Support", "Latest", "Characters", "Generated" | "End of life", "Excluded directories", "Changes"; "Fixed version", "End-of-life date", "End of active support", "Latest version", "Character kinds", "Generated at" | glossary, precision |
| `--licenses` help | "(off by default) (default: false)" | "(default: false)" | said twice |
| `--report-var` help | "(default: [])" | no default shown | noise |
| Completions | `diff`, `report`, `auth`, `project`, `system watch` missing | added | missing commands |

## Glossary FR / EN

| Français | English | Notes |
|---|---|---|
| Critique / Majeure / Modérée / Mineure / Non notée | Critical / High / Medium / Low / Unrated | maintainer's decision; plural critiques, majeures…; the sources' own ratings (CRITICAL, HIGH…) stay as data in tooltips and the previous report's NVD badges |
| sévérité | severity | never « criticité », « gravité » |
| exploitée (KEV/EUVD), exploitation connue (CISA KEV) | exploited (KEV/EUVD), known exploited (CISA KEV) | the sources named are those that report it |
| paquet malveillant; badge « Contaminé » | malicious package; badge "Malicious" | |
| fin de vie, en fin de vie, fin de vie proche | end of life, end-of-life (adjective), end of life soon | badge ⌛ EOL in both languages |
| correctif, correctif publié, sans correctif publié, version corrigée | fix, published fix, no published fix, fixed version | |
| paquet source, paquet du système | source package, system package | |
| mise à jour, redémarrage, noyau installé non chargé, noyau en cours d’exécution | update, reboot, installed kernel not running, running kernel | the gestures that close a vulnerability |
| avis (invariable) | advisory | |
| fiche (fiche CVE, fiche complète) | record | |
| composant, dépendance directe / transitive | component, direct / transitive dependency | |
| cible | target | a project, an instance, an image or a system |
| scan (n.m.) | scan | one VigieVuln run; the command's name |
| référence | baseline | |
| plan de correction, action directe | remediation plan, direct action | |
| échec, incomplet | failure, incomplete | only VigieVuln's own failures |
| limite | limit | of the inputs or the sources |
| Ce qui a été évalué | What was assessed | |
| veille, sous veille | watch, watched | the CLI's `watch` family; the site says « surveillance » for its hosted monitoring |
| vérification | check | one watch check |
| relevé | reading | one collection of a fleet |
| parc, hôte | fleet, host | |
| inventaire, inventaire trop ancien | inventory, inventory too old | |
| gabarit | template | report template |
| consigne IA, ticket | AI prompt, ticket | |
| fichier de verrouillage | lockfile | |
| e-mail | e-mail | never « courriel » or « mail » in French |

## Remaining differences with the hosted site

- **Severity words**: the site says critique / élevée / moyenne / faible / aucune; the CLI says
  Critique / Majeure / Modérée / Mineure / Non notée (maintainer's decision). The site's `cliPage`
  (no longer reached) also says « majeures ».
- **"no published fix"** (CLI) vs **"no fix published"** (site, EN); the French is the same idea
  (« sans correctif publié » / « aucun correctif publié »).
- **« veille » / "watch"** (CLI command family) vs **« surveillance, suivi » / "monitoring"** (site).
- **Semicolon**: both now use U+202F before « ; ? ! » in French.
- **Terminal** says "known exploited" with a ☢︎ KEV badge, not "Known exploited (CISA KEV)".
- **CWE French titles** now have typographic apostrophes in `data/cwe-names-fr.json`, which the site
  reads; its review listed them as straight.

## Left as they are, on purpose or to decide

- **Raw record trees** of the annexes (Images and systems, Totals of the document, complete record of a
  finding) show the data's field names and values as recorded ("Reason", "Not Covered", English
  coverage reasons): they are the record, not chrome.
- **Tool sentences not in the catalogue** (fixed after the review): the sentences real scans record in
  English and the reports show ("GCVE index is older than the advisory query TTL…", "NVD: some native
  affected entries…", "Some advisory candidates have insufficient product identity…", "3 coordinate(s)
  absent from all configured registries…", source details such as "shared store: partial", coverage and
  image update reasons, the WordPress integrity notes, the Windows native-file folders) now have templates
  in `lib/reports/tool-messages.js` and French entries; both reports show them in French, values as
  written. "85 of 89 CVEs consulted; 85 enriched; 4 unavailable" already had its template. Left in
  English: a reason cut short by its producer ("ENISA EUVD is not asked again during this scan: … (--no-euv"),
  the per-CVE record states of a warning ("not listed") and the advisory observation statements of the
  Debian and kernel lanes, which the reports show only in raw record trees.
- **Scan data messages with "(s)"** recorded in findings.json (`vigievuln.js`, `lib/cli-collect.js`,
  `lib/scan/reliability.js`, `lib/findings/cve-record-coverage.js`) were not changed: changing a
  recorded sentence changes the data and the tool-messages patterns that match it. One with a wrong
  plural ("1 native binaries") was fixed with its French template.
- **Curated maintenance notes** (obsolete components: "Jackson 1.x is EOL…") are data of the curated
  lists, in English.
- **AI prompts in French use « tu »**: an instruction to an agent; kept.
- **Terminal output stays English with `--lang fr`** (`--lang` is the report's language), except
  `diff`, the cancellation notices and the setup hint. **XLSX is English only.**
- **⌛ EOL** is the badge text in both languages (decided badge set), also in French alerts.
- **Mail alert counts** (fixed after the review): the subject said "5 alertes, 1 résolue" and the body
  "6 alertes". One count now (`alertCounts`, `lib/reports/delta`): an alert is an event that calls for
  attention, every type but resolved; the resolved are counted apart. Subject, body, Slack, ntfy, the
  terminal of `watch check`, the status page and `summary.alerts` of the alert JSON say the same numbers
  (`test/watch-alert-counts.test.js`).
- **The fleet alert templates** (`fleet.*.txt`) are not rendered by any code path yet; their wording
  was fixed without a render.
- **Tagline "Autonomous Dependency Checker"** kept (brand; system scans are not dependencies).
