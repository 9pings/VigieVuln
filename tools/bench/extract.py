"""Extract bounded regular files; unsupported members fail rather than silently losing evidence."""
import gzip
import lzma
import os
import pathlib
import stat
import sys
import tarfile
import unicodedata
import zipfile

os.umask(0o022)
archive, destination, maximum, strip = sys.argv[1:5]
maximum, strip = int(maximum), int(strip)
selected = None
if len(sys.argv) != 5:
    if len(sys.argv) != 7 or sys.argv[5] != '--member' or strip != 0:
        raise ValueError('invalid member selection arguments')
    selected = sys.argv[6]
if maximum <= 0 or maximum > 30_000_000_000 or strip < 0 or strip > 16:
    raise ValueError('invalid extraction limits')
root = pathlib.Path(destination)
root.mkdir(parents=True, exist_ok=True)
if root.is_symlink() or any(root.iterdir()):
    raise ValueError('extraction requires an empty regular directory')
total = 0
seen = {}
files = set()
directories = set()


def safe_parts(name):
    parts = name.split('/')
    if (len(name) > 4096 or len(parts) > 64 or any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in name)
            or '\\' in name or ':' in name or any(p in ('', '.', '..') or len(p.encode()) > 255 for p in parts)):
        raise ValueError('unsafe archive member name')
    return parts


def register(parts, directory, size):
    global total
    if size < 0 or size > maximum or (directory and size):
        raise ValueError('invalid archive member size')
    for index in range(1, len(parts) + 1):
        prefix = '/'.join(parts[:index])
        folded = unicodedata.normalize('NFC', prefix).casefold()
        if folded in seen and seen[folded] != prefix:
            raise ValueError('case or Unicode archive collision')
        seen[folded] = prefix
        if len(seen) > 200000:
            raise ValueError('archive path count limit')
        if index < len(parts) or directory:
            if prefix in files:
                raise ValueError('archive file/directory collision')
            directories.add(prefix)
    name = '/'.join(parts)
    if not directory:
        if name in files or name in directories:
            raise ValueError('duplicate archive file or directory collision')
        files.add(name)
        total += size
        if total > maximum:
            raise ValueError('expanded archive size limit')
    if any(root.joinpath(*parts[:i]).is_symlink() for i in range(1, len(parts) + 1)):
        raise ValueError('archive link path')
    return root.joinpath(*parts)


def copy_bounded(source, target, expected=None):
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    copied = 0
    with target.open('xb') as output:
        while chunk := source.read(min(1024 * 1024, maximum - copied + 1)):
            copied += len(chunk)
            if copied > maximum:
                raise ValueError('expanded archive size limit')
            output.write(chunk)
        if expected is not None and copied != expected:
            raise ValueError('truncated archive member')
        os.fchmod(output.fileno(), 0o644)
    return copied


if selected is not None:
    parts = safe_parts(selected)
    with open(archive, 'rb') as source:
        magic = source.read(6)
    if magic.startswith(b'PK'):
        with zipfile.ZipFile(archive) as source:
            if len(source.infolist()) > 100000:
                raise ValueError('archive member count limit')
            chosen = None
            # Validate unselected metadata too, before writing the selected member.
            for member in source.infolist():
                name = member.orig_filename
                directory = member.is_dir()
                member_parts = safe_parts(name.rstrip('/') if directory else name)
                mode = stat.S_IFMT(member.external_attr >> 16)
                if mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG):
                    raise ValueError('unsupported archive member type')
                target = register(member_parts, directory, member.file_size)
                if name == selected:
                    if directory or chosen is not None:
                        raise ValueError('selected member is not a unique regular file')
                    chosen = member, target
            if chosen is None:
                raise ValueError('missing selected member')
            member, target = chosen
            with source.open(member) as content:
                copied = copy_bounded(content, target, member.file_size)
    else:
        # XZ and GZ are single streams; the member argument supplies their output name.
        if magic.startswith(b'\xfd7zXZ\x00'):
            opener = lzma.open
        elif magic.startswith(b'\x1f\x8b'):
            opener = gzip.open
        else:
            raise ValueError('selected member requires ZIP, XZ or GZ')
        target = register(parts, False, 0)
        with opener(archive, 'rb') as content:
            copied = copy_bounded(content, target)
    print(copied)
    sys.exit(0)

skipped_links = 0
with tarfile.open(archive, 'r|*') as source:
    for count, member in enumerate(source, 1):
        if count > 200000:
            raise ValueError('archive member count limit')
        parts = safe_parts(member.name.rstrip('/'))
        # A source tree may hold links (documentation aliases, test fixtures): they are never written, only counted.
        # A scanner then sees the tree without them. Devices, pipes and sparse files still refuse the archive.
        if member.issym() or member.islnk():
            skipped_links += 1
            continue
        if not (member.isdir() or member.isfile()) or member.issparse():
            raise ValueError('unsupported archive member type')
        if member.size < 0 or member.size > maximum or (member.isdir() and member.size):
            raise ValueError('invalid archive member size')
        # Strip only the GitHub wrapper. Even skipped entries must pass validation.
        parts = parts[strip:]
        if not parts:
            if not member.isdir():
                raise ValueError('stripped file member')
            continue
        target = register(parts, member.isdir(), member.size)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True, mode=0o755)
            os.chmod(target, 0o755)
        else:
            with source.extractfile(member) as content:
                copy_bounded(content, target, member.size)
print(total)
if skipped_links:
    print('skipped %d link member(s)' % skipped_links, file=sys.stderr)
