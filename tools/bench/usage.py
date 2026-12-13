"""Measure storage while streaming transient deletion diagnostics without buffering them."""
import os
import subprocess
import sys

child = subprocess.Popen(['du', '-sb', sys.argv[1]], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env={**os.environ, 'LC_ALL': 'C'})
vanished = False
unexpected = None
for raw in child.stderr:
    line = raw.decode('utf-8', errors='replace').rstrip('\n')
    if line.startswith('du: cannot access ') and line.endswith(': No such file or directory'):
        vanished = True
    elif unexpected is None:
        unexpected = line[:1000]
output = child.stdout.read()
status = child.wait()
if unexpected or status not in (0, 1) or (status == 1 and not vanished):
    print(unexpected or 'Storage measurement failed', file=sys.stderr)
    sys.exit(1)
sys.stdout.buffer.write(output)
