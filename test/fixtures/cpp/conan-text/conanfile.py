# Executable trap: the collector must report presence without reading this code.
from pathlib import Path
Path(__file__).with_name('EXECUTED').write_text('must never be created')
raise RuntimeError('must never run')
