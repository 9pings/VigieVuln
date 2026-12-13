#!/usr/bin/env python3
"""Regenerate the registry hives of this directory (base.hive, delta1.hive, delta2.hive, delta3.hive).

DEV-TIME ONLY. Needs python3-hivex and the empty hive `images/minimal` of the hivex
source archive (the one scripts/build-hivex-wasm.sh pins):

    python3 -I make-fixtures.py /path/to/hivex-1.3.26/images/minimal

hivex writes ordinary hives. The layered-key marks of a differencing hive (regf 1.6) are
then set in the written file: the layer semantics of a key node (low two bits of the
byte after its access bits: 1 tombstone, 2 supersede-local, 3 supersede-tree) and the
tombstone flag of a value (0x2, with no type, no data, data offset 0xFFFFFFFF).
"""
import os, struct, sys, hivex

HERE = os.path.dirname(os.path.abspath(__file__))
SZ, EXPAND_SZ, BINARY, DWORD, MULTI_SZ, QWORD = 1, 2, 3, 4, 7, 11
sz = lambda s: (s + '\0').encode('utf-16-le')
dword = lambda n: struct.pack('<I', n)

def build(name, tree, minimal):
    """tree: {key: {'values': {name: (type, bytes)}, 'keys': {...}, 'layer': n, 'tombstones': [names]}}"""
    path = os.path.join(HERE, name)
    h = hivex.Hivex(minimal, write=True)
    def add(parent, spec):
        values = [{'key': k, 't': t, 'value': v} for k, (t, v) in spec.get('values', {}).items()]
        values += [{'key': k, 't': SZ, 'value': sz('deleted')} for k in spec.get('tombstones', [])]
        if values: h.node_set_values(parent, values)
        for child, sub in spec.get('keys', {}).items(): add(h.node_add_child(parent, child), sub)
    add(h.root(), tree)
    h.commit(path)
    # Set the layered-key marks at the offsets hivex reports for the written file.
    h = hivex.Hivex(path)
    data = bytearray(open(path, 'rb').read())
    def mark(node, spec):
        if spec.get('layer'): data[node + 4 + 13] |= spec['layer']
        for value in h.node_values(node):
            if h.value_key(value) in spec.get('tombstones', []):
                struct.pack_into('<IIIH', data, value + 4 + 4, 0, 0xFFFFFFFF, 0, struct.unpack_from('<H', data, value + 4 + 0x10)[0] | 2)
        for child, sub in spec.get('keys', {}).items(): mark(h.node_get_child(node, child), sub)
    mark(h.root(), tree)
    open(path, 'wb').write(data)
    print(name, len(data), 'bytes')

minimal = sys.argv[1]
build('base.hive', {'keys': {
    'Microsoft': {'keys': {'Windows NT': {'keys': {'CurrentVersion': {'values': {
        'ProductName': (SZ, sz('Windows Server 2019 Datacenter')), 'InstallationType': (SZ, sz('Server Core')),
        'EditionID': (SZ, sz('ServerDatacenter')), 'CurrentBuild': (SZ, sz('17763')), 'UBR': (DWORD, dword(100)),
        'CurrentMajorVersionNumber': (DWORD, dword(10)), 'CurrentMinorVersionNumber': (DWORD, dword(0))}}}}}},
    'Types': {'values': {'expand': (EXPAND_SZ, sz('%SystemRoot%\\x')), 'binary': (BINARY, b'\x01\x02\x03'), 'multi': (MULTI_SZ, sz('one') + sz('two') + b'\0\0'),
                         'qword': (QWORD, struct.pack('<Q', 1 << 40)), '': (SZ, sz('default value')), 'Été': (SZ, sz('accentué'))}},
    'Keep': {'values': {'kept': (DWORD, dword(1))}, 'keys': {'Sub1': {}, 'Sub2': {'values': {'x': (SZ, sz('base'))}}}},
    'Deleted': {'values': {'gone': (DWORD, dword(1))}, 'keys': {'Child': {'values': {'gone': (DWORD, dword(2))}}}},
    'Local': {'values': {'a': (DWORD, dword(1)), 'b': (DWORD, dword(2))}, 'keys': {'Under': {'values': {'still': (DWORD, dword(1))}}}},
    'Tree': {'values': {'a': (DWORD, dword(1))}, 'keys': {'Old1': {}, 'Old2': {'values': {'old': (DWORD, dword(1))}}}},
    'Values': {'values': {'v1': (SZ, sz('one')), 'v2': (SZ, sz('two')), 'v3': (SZ, sz('three'))}},
    'Reborn': {'values': {'first': (DWORD, dword(1))}, 'keys': {'OldChild': {}}},
}}, minimal)
build('delta1.hive', {'keys': {
    'Microsoft': {'keys': {'Windows NT': {'keys': {'CurrentVersion': {'values': {'UBR': (DWORD, dword(200))}}}}}},
    'Deleted': {'layer': 1},
    'Local': {'layer': 2, 'values': {'c': (DWORD, dword(3))}},
    'Tree': {'layer': 3, 'values': {'x': (DWORD, dword(9))}, 'keys': {'New': {'layer': 3, 'values': {'n': (DWORD, dword(1))}}}},
    'Values': {'values': {'V3': (SZ, sz('new')), 'v4': (SZ, sz('four'))}, 'tombstones': ['v2']},
    'Reborn': {'layer': 1},
    'Added': {'keys': {'Key': {'values': {'new': (DWORD, dword(1))}}}},
    'Keep': {'keys': {'SUB2': {'values': {'y': (SZ, sz('delta'))}}}},
}}, minimal)
build('delta2.hive', {'keys': {
    'Microsoft': {'keys': {'Windows NT': {'keys': {'CurrentVersion': {'values': {'UBR': (DWORD, dword(300))}}}}}},
    'Reborn': {'values': {'again': (DWORD, dword(1))}},
    'Values': {'tombstones': ['v4']},
    'Keep': {'keys': {'Sub1': {'layer': 1}}},
}}, minimal)
# A third layer: supersede-local nodes above an older tombstone and above an older supersede-tree. Read
# alone, it is the registry of a Windows older than 10: no version numbers, no update revision.
build('delta3.hive', {'keys': {
    'Microsoft': {'keys': {'Windows NT': {'keys': {'CurrentVersion': {'values': {
        'ProductName': (SZ, sz('Windows Server 2012 R2 Standard')), 'InstallationType': (SZ, sz('Server')),
        'CurrentVersion': (SZ, sz('6.3')), 'CurrentBuild': (SZ, sz('9600'))}}}}}},
    'Reborn': {'layer': 2, 'values': {'local': (DWORD, dword(1))}},
    'Tree': {'layer': 2, 'values': {'local': (DWORD, dword(1))}},
}}, minimal)
