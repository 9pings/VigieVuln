"""Extract public archives without executing files or following links."""
import gzip
import lzma
import pathlib
import stat
import sys
import tarfile
import zipfile


def safe_parts(name):
    if (not name or name.startswith('/') or '\\' in name or '\0' in name
            or ':' in name.split('/')[0]
            or any(part in ('', '.', '..') for part in name.split('/'))):
        raise ValueError('unsafe archive member: ' + name)
    return name.split('/')


def extract_member(archive, destination, maximum, name):
    if maximum <= 0:
        raise ValueError('invalid expanded size limit')
    parts = safe_parts(name)
    root = pathlib.Path(destination)
    if root.is_symlink():
        raise ValueError('symlink extraction root')
    root.mkdir(parents=True, exist_ok=True)
    parent = root
    for part in parts[:-1]:
        parent = parent / part
        if parent.is_symlink():
            raise ValueError('symlink extraction parent')
        parent.mkdir(exist_ok=True)
    target = parent / parts[-1]
    if target.is_symlink():
        raise ValueError('symlink extraction target')

    def copy_bounded(source):
        total = 0
        with target.open('xb') as output:
            while chunk := source.read(min(1024 * 1024, maximum - total + 1)):
                total += len(chunk)
                if total > maximum:
                    raise ValueError('expanded archive size limit')
                output.write(chunk)
        return total

    with open(archive, 'rb') as source:
        magic = source.read(6)
    if magic.startswith(b'PK'):
        with zipfile.ZipFile(archive) as source:
            members = source.infolist()
            if len(members) > 100000:
                raise ValueError('archive member count limit')
            # Validate every path, even when only one regular member is selected.
            for member in members:
                safe_parts(member.filename.rstrip('/') if member.is_dir() else member.filename)
            selected = [member for member in members if member.filename == name]
            if len(selected) != 1:
                raise ValueError('missing or duplicate selected member')
            member = selected[0]
            mode = member.external_attr >> 16
            if member.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                raise ValueError('selected member is not a regular file')
            if member.file_size > maximum:
                raise ValueError('expanded archive size limit')
            with source.open(member) as content:
                return copy_bounded(content)
    # XZ and GZ are single streams; member supplies the safe output filename.
    if magic.startswith(b'\xfd7zXZ\x00'):
        opener = lzma.open
    elif magic.startswith(b'\x1f\x8b'):
        opener = gzip.open
    else:
        raise ValueError('selected member requires ZIP, XZ or GZ')
    with opener(archive, 'rb') as content:
        return copy_bounded(content)


if len(sys.argv) == 7 and sys.argv[5] == '--member':
    if sys.argv[4] != '0':
        raise ValueError('member selection cannot strip paths')
    print(extract_member(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[6]))
    sys.exit(0)

archive, destination, maximum, strip = sys.argv[1:]
root = pathlib.Path(destination)
root.mkdir(parents=True, exist_ok=True)
total = 0
with tarfile.open(archive, 'r:*') as source:
    for member in source:
        parts = pathlib.PurePosixPath(member.name).parts
        if not parts or parts[0] == '/' or '..' in parts:
            raise ValueError('unsafe archive member: ' + member.name)
        # Strip the GitHub wrapper only for source archives, never tool releases.
        # Links and devices are omitted; no archived executable is run.
        parts = parts[int(strip):]
        if not parts:
            continue
        target = root.joinpath(*parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif member.isfile():
            total += member.size
            if total > int(maximum):
                raise ValueError('expanded archive size limit')
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as inp, target.open('xb') as out:
                while chunk := inp.read(1024 * 1024):
                    out.write(chunk)
print(total)
