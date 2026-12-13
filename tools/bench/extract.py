"""Extract public source archives without executing files or following links."""
import pathlib
import sys
import tarfile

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
