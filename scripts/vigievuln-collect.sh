#!/bin/sh
# vigievuln-collect.sh: read-only collection, on a Linux host without Node.js, of the files
# `vigievuln system scan` reads: distribution identity, package databases (dpkg, APK, RPM),
# the running kernel and, on request, the lock files of projects. Assess the result elsewhere:
#   vigievuln system scan host.tar.gz
# POSIX sh (dash, busybox ash). It reads files and writes only its output (plus, for a tar.gz,
# a staging directory removed at the end). No network, nothing executed but standard utilities.
#
# VIGIEVULN_COLLECT_ROOT (tests only): a directory prefixed to every path read, default /.

set -u
umask 077
unset CDPATH
LC_ALL=C
export LC_ALL

COLLECTOR_VERSION=1
PROG=vigievuln-collect

usage() {
	cat <<'EOF'
Usage: vigievuln-collect.sh -o FILE.tar.gz | -o - | -d DIR [options]

Read-only collection of the files `vigievuln system scan` reads on a Linux host
(os-release, dpkg/APK/RPM databases, running kernel, project lock files).
Assess the result on another machine:  vigievuln system scan FILE.tar.gz

Output (exactly one):
  -o, --output FILE      write a tar.gz archive (FILE must not exist)
  -o -                   write the tar.gz to stdout (messages stay on stderr)
  -d, --directory DIR    write a directory tree (DIR must not exist)

Options:
  -p, --projects DIRS    absolute project directories to search for lock files,
                         manifests and runtime version files; comma-separated,
                         repeatable (node_modules, vendor, .git... are skipped)
      --max-depth N      directory levels searched below each project (default 6)
      --hostname         record the host name in vigievuln-collect.txt
  -h, --help             this help

Over SSH (nothing installed on the host):
  ssh host sh -s -- -o - < vigievuln-collect.sh > host.tar.gz
  ssh host sudo sh -s -- -o - -p /srv/app < vigievuln-collect.sh > host.tar.gz

Run as root so that every package database can be read.
Exit codes: 0 done, 1 error (nothing written), 2 usage error or nothing collected.
EOF
}

say() { printf '%s: %s\n' "$PROG" "$*" >&2; }
die() { say "error: $*"; exit 1; }
usage_error() { say "$*"; say "see --help"; exit 2; }

OUT=''
DIR=''
PROJECTS=''
MAX_DEPTH=6
WITH_HOSTNAME=0
while [ $# -gt 0 ]; do
	case $1 in
		-o|--output|-d|--directory|-p|--projects|--max-depth)
			[ $# -ge 2 ] || usage_error "option $1 requires an argument"
			opt_name=$1; opt_value=$2; shift 2 ;;
		--output=*|--directory=*|--projects=*|--max-depth=*)
			opt_name=${1%%=*}; opt_value=${1#*=}; shift ;;
		--hostname) WITH_HOSTNAME=1; shift; continue ;;
		-h|--help) usage; exit 0 ;;
		--) shift; [ $# -eq 0 ] || usage_error "unexpected argument: $1"; break ;;
		*) usage_error "unknown option: $1" ;;
	esac
	case $opt_name in
		-o|--output) [ -z "$OUT" ] || usage_error "-o given twice"; [ -n "$opt_value" ] || usage_error "-o requires a file name"; OUT=$opt_value ;;
		-d|--directory) [ -z "$DIR" ] || usage_error "-d given twice"; [ -n "$opt_value" ] || usage_error "-d requires a directory name"; DIR=$opt_value ;;
		-p|--projects) PROJECTS="$PROJECTS,$opt_value" ;;
		--max-depth)
			case $opt_value in ''|*[!0-9]*) usage_error "--max-depth expects a number: $opt_value" ;; esac
			MAX_DEPTH=$opt_value ;;
	esac
done
if [ -n "$OUT" ] && [ -n "$DIR" ]; then usage_error "give only one of -o and -d"; fi
if [ -z "$OUT" ] && [ -z "$DIR" ]; then usage_error "give an output: -o FILE.tar.gz, -o - or -d DIR"; fi
if [ -n "$OUT" ]; then
	for tool in tar gzip; do
		command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed on this host: use -d DIR and archive the directory elsewhere"
	done
fi

ROOT=${VIGIEVULN_COLLECT_ROOT:-/}
[ -d "$ROOT" ] || usage_error "VIGIEVULN_COLLECT_ROOT is not a directory: $ROOT"
R=${ROOT%/}

# Physical path of an existing directory, empty when it does not exist.
phys() { (cd "$1" 2>/dev/null && pwd -P); }

# The project directories, absolute, one per line.
case $PROJECTS in *'
'*) usage_error "project directory names cannot contain a newline" ;; esac
PROJECT_LIST=''
set -f
old_ifs=$IFS
IFS=,
for p in $PROJECTS; do
	[ -n "$p" ] || continue
	case $p in /*) ;; *) IFS=$old_ifs; usage_error "project directories must be absolute: $p" ;; esac
	while :; do case $p in */) [ "$p" = / ] && break; p=${p%/} ;; *) break ;; esac; done
	[ -d "$R$p" ] || { IFS=$old_ifs; usage_error "project directory does not exist (not a directory): $p"; }
	PROJECT_LIST="$PROJECT_LIST$p
"
done
IFS=$old_ifs
set +f

# Directories whose content is collected: no output may lie inside one.
COLLECTED_DIRS="$R/var/lib/dpkg
$R/lib/apk/db
$R/var/lib/rpm
$R/usr/lib/sysimage/rpm
$R/proc
"
set -f
IFS='
'
for p in $PROJECT_LIST; do COLLECTED_DIRS="$COLLECTED_DIRS$R$p
"; done
IFS=$old_ifs
set +f

# refuse_inside PATH: PATH (its parent must exist) inside a collected directory.
refuse_inside() {
	ri_name=${1##*/}
	case $1 in */*) ri_parent=${1%/*}; [ -n "$ri_parent" ] || ri_parent=/ ;; *) ri_parent=. ;; esac
	ri_phys=$(phys "$ri_parent")
	[ -n "$ri_phys" ] || usage_error "output directory does not exist: $ri_parent"
	ri_abs=${ri_phys%/}/$ri_name
	set -f
	IFS='
'
	for ri_dir in $COLLECTED_DIRS; do
		ri_dphys=$(phys "$ri_dir")
		[ -n "$ri_dphys" ] || continue
		case $ri_abs/ in "${ri_dphys%/}"/*) IFS=$old_ifs; usage_error "output is inside a collected directory ($ri_dir): $1" ;; esac
	done
	IFS=$old_ifs
	set +f
}

STAGE=''
TREE=''
CREATED=''
cleanup() {
	cl_status=$?
	trap - EXIT HUP INT TERM
	[ -z "$STAGE" ] || rm -rf "$STAGE"
	if [ "$cl_status" -ne 0 ] && [ -n "$CREATED" ]; then rm -rf "$CREATED"; fi
	exit "$cl_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -n "$DIR" ]; then
	while :; do case $DIR in ?*/) DIR=${DIR%/} ;; *) break ;; esac; done
	[ ! -e "$DIR" ] && [ ! -h "$DIR" ] || usage_error "output already exists: $DIR"
	refuse_inside "$DIR"
	mkdir "$DIR" || die "cannot create $DIR"
	CREATED=$DIR
	TREE=$DIR
elif [ "$OUT" = - ]; then
	[ ! -t 1 ] || usage_error "-o - writes a binary archive: redirect stdout to a file"
	stage_base=${TMPDIR:-/tmp}
	refuse_inside "$stage_base/.vigievuln-collect.$$"
	STAGE="$stage_base/.vigievuln-collect.$$"
	mkdir "$STAGE" || { STAGE=''; die "cannot create a staging directory in $stage_base (set TMPDIR)"; }
else
	[ ! -e "$OUT" ] && [ ! -h "$OUT" ] || usage_error "output already exists: $OUT"
	refuse_inside "$OUT"
	case $OUT in */*) stage_base=${OUT%/*}; [ -n "$stage_base" ] || stage_base=/ ;; *) stage_base=. ;; esac
	STAGE="$stage_base/.vigievuln-collect.$$"
	mkdir "$STAGE" || { STAGE=''; die "cannot create a staging directory beside $OUT"; }
fi
[ -n "$TREE" ] || { TREE="$STAGE/tree"; mkdir "$TREE" || die "cannot create $TREE"; }
# Absolute: the project search writes into the tree from inside each project directory.
TREE=$(phys "$TREE")
[ -n "$TREE" ] || die "cannot resolve the output directory"

set -C
MANIFEST="$TREE/vigievuln-collect.txt"
{
	printf 'VigieVuln shell collector %s\n' "$COLLECTOR_VERSION"
	printf 'format: vigievuln-collect/1\n'
	printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	printf 'machine: %s\n' "$(uname -m)"
	[ "$WITH_HOSTNAME" -eq 0 ] || printf 'hostname: %s\n' "$(uname -n)"
} > "$MANIFEST" || die "cannot write $MANIFEST"

record() { printf '%s: %s\n' "$1" "$2" >> "$MANIFEST" || die "cannot write $MANIFEST"; }

# copy PATH: copy the content of a regular file (a symbolic link is followed) to the same path in the tree.
copy() {
	cp_src=$R$1
	cp_dst=$TREE$1
	[ -r "$cp_src" ] || die "cannot read $1: run as root"
	mkdir -p "${cp_dst%/*}" || die "cannot create ${cp_dst%/*}"
	cat "$cp_src" > "$cp_dst" </dev/null || die "cannot copy $1"
	record collected "$1"
}
# optional PATH: copy when present, else record it absent.
optional() { if [ -f "$R$1" ]; then copy "$1"; else record absent "$1"; fi; }

FOUND_IDENTITY=0
FOUND_PACKAGES=''

# Distribution identity: system scan reads /etc/os-release, else /usr/lib/os-release.
for f in /etc/os-release /usr/lib/os-release; do
	if [ -f "$R$f" ]; then copy "$f"; FOUND_IDENTITY=1; else record absent "$f"; fi
done
for f in /etc/debian_version /etc/alpine-release /etc/redhat-release /etc/system-release; do optional "$f"; done

# dpkg: the status file, and one control file per package in status.d (distroless images).
if [ -f "$R/var/lib/dpkg/status" ]; then copy /var/lib/dpkg/status; FOUND_PACKAGES="$FOUND_PACKAGES dpkg"; else record absent /var/lib/dpkg/status; fi
if [ -d "$R/var/lib/dpkg/status.d" ]; then
	n=0
	for f in "$R/var/lib/dpkg/status.d"/*; do
		[ -f "$f" ] || continue
		case ${f##*/} in *.md5sums) continue ;; esac
		copy "/var/lib/dpkg/status.d/${f##*/}"; n=$((n + 1))
	done
	[ "$n" -eq 0 ] || FOUND_PACKAGES="$FOUND_PACKAGES dpkg-status.d"
fi

# APK (Alpine, Wolfi).
if [ -f "$R/lib/apk/db/installed" ]; then copy /lib/apk/db/installed; FOUND_PACKAGES="$FOUND_PACKAGES apk"; else record absent /lib/apk/db/installed; fi

# RPM: system scan reads the first of these that exists (lib/system-inventory/rpm-storage.js).
rpm_found=''
for d in /usr/lib/sysimage/rpm /var/lib/rpm; do
	for f in rpmdb.sqlite Packages.db Packages; do
		if [ -z "$rpm_found" ] && [ -f "$R$d/$f" ]; then rpm_found=$d/$f; fi
	done
done
if [ -n "$rpm_found" ]; then
	copy "$rpm_found"
	FOUND_PACKAGES="$FOUND_PACKAGES rpm"
	for sfx in -wal -journal; do
		if [ -s "$R$rpm_found$sfx" ]; then
			copy "$rpm_found$sfx"
			msg="$rpm_found$sfx is not empty: an RPM transaction may be running or was interrupted; system scan will refuse this database as inconsistent. Collect again once no rpm, dnf, yum or zypper command runs."
			say "warning: $msg"
			record note "$msg"
		fi
	done
else
	for d in /usr/lib/sysimage/rpm /var/lib/rpm; do for f in rpmdb.sqlite Packages.db Packages; do record absent "$d/$f"; done; done
fi

# The running kernel (procfs files report a size of 0: copied with cat).
optional /proc/sys/kernel/osrelease
optional /proc/version

# Projects: lock files, manifests and runtime version files, as named by the codecs. Package
# stores and VCS directories are pruned; symbolic links are not followed.
# The project files the search collects, as find operands: one list for the search and for the count
# of what lies below --max-depth. Split unquoted where pathname expansion is off (set -f below).
MANIFEST_FIND='-name Gemfile.lock -o -name Gemfile
 -o -name package-lock.json -o -name npm-shrinkwrap.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name bun.lock -o -name package.json
 -o -name composer.lock -o -name composer.json
 -o -name poetry.lock -o -name uv.lock -o -name pdm.lock -o -name Pipfile.lock -o -name Pipfile
 -o -name requirements*.txt -o -name pyproject.toml
 -o -name go.mod -o -name go.sum -o -name go.work
 -o -name Cargo.lock -o -name Cargo.toml
 -o -name packages.lock.json -o -name packages.config -o -name Directory.Packages.props -o -name project.assets.json
 -o -name *.csproj -o -name *.fsproj -o -name *.vbproj
 -o -name gradle.lockfile -o -name build.gradle -o -name build.gradle.kts -o -name settings.gradle -o -name settings.gradle.kts
 -o -name *.versions.toml -o -name pom.xml
 -o -name conan.lock -o -name conanfile.txt -o -name conanfile.py -o -name .gitmodules -o -path */subprojects/*.wrap
 -o -name .ruby-version -o -name .node-version -o -name .nvmrc -o -name .tool-versions -o -name .python-version -o -name runtime.txt'
prune_pattern='./*'
i=0
while [ "$i" -le "$MAX_DEPTH" ]; do prune_pattern="$prune_pattern/*"; i=$((i + 1)); done
set -f
IFS='
'
for p in $PROJECT_LIST; do
	IFS=$old_ifs
	say "searching $p"
	[ "$p" = / ] && proj_base='' || proj_base=$p
	( cd "$R$p" || exit 1
	  find . \( -type d \( -name node_modules -o -name .git -o -name .hg -o -name .svn -o -name vendor \
	      -o -name bower_components -o -name jspm_packages -o -name site-packages -o -name dist-packages \
	      -o -name __pypackages__ -o -name .cache -o -name .npm -o -name .yarn -o -name .m2 -o -name .gradle -o -name .nuget \) \) -prune \
	    -o -path "$prune_pattern" -prune \
	    -o -type f \( $MANIFEST_FIND \) \
	    -exec sh -c '
	      dest=$1 manifest=$2 base=$3; shift 3
	      for f do
	        rel=${f#./}; d=$dest/$rel
	        [ ! -e "$d" ] || continue
	        mkdir -p "${d%/*}" || exit 1
	        cat "$f" > "$d" || exit 1
	        printf "collected: %s\n" "$base/$rel" >> "$manifest" || exit 1
	      done' "$PROG" "$TREE$proj_base" "$MANIFEST" "$proj_base" {} + ) </dev/null \
	  || die "cannot search $p (unreadable directory or file: run as root)"
	# What lies below --max-depth is not searched: said, never dropped without a trace.
	# Counted in project files the search would have collected, never in directories: a source tree
	# (src/main/java/com/acme/...) is deep without holding anything to collect.
	deep=$( cd "$R$p" && find . \( -type d \( -name node_modules -o -name .git -o -name .hg -o -name .svn -o -name vendor \
	      -o -name bower_components -o -name jspm_packages -o -name site-packages -o -name dist-packages \
	      -o -name __pypackages__ -o -name .cache -o -name .npm -o -name .yarn -o -name .m2 -o -name .gradle -o -name .nuget \) \) -prune \
	    -o -type f -path "$prune_pattern" \( $MANIFEST_FIND \) -print </dev/null 2>/dev/null | wc -l | tr -d ' ' )
	if [ "${deep:-0}" -gt 0 ]; then
		msg="project search under $p stopped at --max-depth $MAX_DEPTH: $deep project files below it were not collected (raise --max-depth to collect them)"
		say "warning: $msg"
		record note "$msg"
	fi
	# Version managers look upwards: the runtime version files of the parent directories, up to /.
	anc=$proj_base
	while [ -n "$anc" ]; do
		anc=${anc%/*}
		for f in .ruby-version .node-version .nvmrc .tool-versions .python-version runtime.txt; do
			# A symbolic link is never followed (as in the search): ~/.nvmrc -> /etc/shadow stays out.
			if [ -f "$R$anc/$f" ] && [ ! -h "$R$anc/$f" ] && [ ! -e "$TREE$anc/$f" ]; then copy "$anc/$f"; fi
		done
	done
	IFS='
'
done
IFS=$old_ifs
set +f

if [ "$FOUND_IDENTITY" -eq 0 ] && [ -z "$FOUND_PACKAGES" ]; then
	say "nothing to assess: no os-release and no dpkg, APK or RPM database under $ROOT"
	exit 2
fi
[ "$FOUND_IDENTITY" -eq 1 ] || say "warning: no os-release: distribution advisories cannot be selected"
[ -n "$FOUND_PACKAGES" ] || say "warning: no dpkg, APK or RPM database found"

count=$(grep -c '^collected: ' "$MANIFEST")
if [ -n "$DIR" ]; then
	say "collected $count files (package databases:${FOUND_PACKAGES:- none}) into $DIR"
	say "assess with: vigievuln system scan $DIR"
	exit 0
fi
( cd "$TREE" && tar -cf ../collect.tar . ) </dev/null || die "tar failed"
if [ "$OUT" = - ]; then
	gzip -c < "$STAGE/collect.tar" || die "gzip failed"
	say "collected $count files (package databases:${FOUND_PACKAGES:- none}) to stdout"
else
	: > "$OUT" || die "cannot create $OUT"
	CREATED=$OUT
	gzip -c < "$STAGE/collect.tar" >| "$OUT" || die "cannot write $OUT"
	say "collected $count files (package databases:${FOUND_PACKAGES:- none}) into $OUT"
	say "assess with: vigievuln system scan $OUT"
fi
exit 0
