"""Synthetic CVE ZIP benchmark; run explicitly, never as part of the test suite.

python3 test/fixtures/cveproject-archive-benchmark.py generate DIR COUNT TARGET_BYTES
python3 test/fixtures/cveproject-archive-benchmark.py compare DIR NODE
All generated files stay in DIR. The real CVE archive is never downloaded.
"""
import base64
import io
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time
import zipfile


def write_inner(output, count, entropy):
    rng = random.Random(20261213)
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for i in range(count):
            name = f"cves/2026/{i // 1000:03d}xxx/CVE-2026-{i:06d}.json"
            value = base64.b64encode(rng.randbytes(entropy))
            prefix = ('{"cveMetadata":{"cveId":"CVE-2026-%06d","state":"PUBLISHED"},'
                      '"containers":{"cna":{"descriptions":[{"lang":"en","value":"' % i).encode()
            suffix = b'"}]}}}'
            description = (b"Synthetic vulnerability description. " * 300)[:8192-len(prefix)-len(suffix)-len(value)]
            archive.writestr(name, prefix + value + description + suffix)


def generate(root, count, target):
    root.mkdir(parents=True, exist_ok=True)
    # Calibrate a small double ZIP to the metadata's compressed byte size.
    low, high = 100, 4000
    while high - low > 1:
        entropy = (low + high) // 2
        inner, outer = io.BytesIO(), io.BytesIO()
        write_inner(inner, 1000, entropy)
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            archive.writestr("all.zip", inner.getvalue())
        if len(outer.getvalue()) * count / 1000 < target:
            low = entropy
        else:
            high = entropy
    write_inner(root / "all.zip", count, high)
    with zipfile.ZipFile(root / "all.zip.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.write(root / "all.zip", "all.zip")
    report = dict(entries=count, uncompressed_bytes=count*8192, inner_bytes=(root/"all.zip").stat().st_size,
                  outer_bytes=(root/"all.zip.zip").stat().st_size, target_bytes=target, entropy_bytes=high)
    (root / "metadata.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report), flush=True)
    (root / "all.zip").unlink()


def compare(root, node):
    module = Path(__file__).resolve().parents[2] / "lib/providers/cveproject/extract.js"
    bundled, external = root / "bundled", root / "external"
    script = """const {extractZip}=require(process.argv[1]);
const start=performance.now();
extractZip(process.argv[2],process.argv[3]).then(stats=>console.log(JSON.stringify({
...stats,seconds:(performance.now()-start)/1000,peak_rss_kib:process.resourceUsage().maxRSS
}))).catch(e=>{console.error(e);process.exitCode=1;});"""
    result = subprocess.run([node, "-e", script, str(module), str(root/"all.zip.zip"), str(bundled)],
                            check=True, text=True, capture_output=True)
    print("bundled " + result.stdout.strip(), flush=True)
    report = {"bundled": json.loads(result.stdout)}
    external.mkdir()
    start = time.monotonic()
    subprocess.run(["/usr/bin/unzip", "-o", "-q", str(root/"all.zip.zip"), "-d", str(external)], check=True)
    subprocess.run(["/usr/bin/unzip", "-o", "-q", str(external/"all.zip"), "-d", str(external)], check=True)
    (external / "all.zip").unlink()
    seconds = time.monotonic() - start
    print("unzip " + json.dumps(dict(seconds=seconds)), flush=True)
    report["unzip"] = dict(seconds=seconds)
    count = 0
    for directory, _, files in os.walk(bundled):
        for name in files:
            file = Path(directory) / name
            other = external / file.relative_to(bundled)
            assert file.read_bytes() == other.read_bytes(), str(file)
            count += 1
    assert count == json.loads((root / "metadata.json").read_text())["entries"]
    assert sum(len(files) for _, _, files in os.walk(external)) == count
    print(f"identical_files {count}", flush=True)
    report["identical_files"] = count
    (root / "results.json").write_text(json.dumps(report, indent=2))
    shutil.rmtree(bundled)
    shutil.rmtree(external)


if __name__ == "__main__":
    operation, directory, *args = sys.argv[1:]
    root = Path(directory).resolve()
    if operation == "generate":
        generate(root, int(args[0]), int(args[1]))
    elif operation == "compare":
        compare(root, args[0])
    else:
        raise ValueError(operation)
