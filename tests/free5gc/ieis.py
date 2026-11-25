#!/usr/bin/env python3
"""The IEIs of the optional IEs of each message of free5GC's NAS library, from its source,
for tests/free5gc/main.go: a row a field, by tabs, the type of the message, the field of the
IE and its IEI in hexadecimal. A field of the type that has no row is a mandatory IE.

    python3 tests/free5gc/ieis.py DIR OUT.tsv

DIR is the directory of the module github.com/free5gc/nas, as `go mod download -json`
gives it. Each `case` of the loop of UnmarshalBinary over the optional IEs names the
constant of an IEI, and the field that the case gives a value.
"""
import os
import re
import sys

if len(sys.argv) != 3:
    sys.exit(__doc__)
directory = os.path.join(sys.argv[1], 'message')
rows = []
for name in sorted(os.listdir(directory)):
    if not name.endswith('.go') or name.endswith('_test.go'):
        continue
    source = open(os.path.join(directory, name), encoding='utf-8').read()
    constants = dict(re.findall(r'^\s*(\w+)\s+uint8\s*=\s*0x([0-9A-Fa-f]{2})\b', source, re.M))
    for kind, body in re.findall(r'^func \(m \*(\w+)\) UnmarshalBinary\(.*?\n(.*?)^}', source, re.M | re.S):
        cases = re.split(r'^\s*case ', body, flags=re.M)[1:]
        for case in cases:
            label = re.match(r'(\w+)\s*:', case)
            field = re.search(r'^\s*m\.(\w+)\s*=', case, re.M)
            if label and field and label.group(1) in constants:
                rows.append((kind, field.group(1), constants[label.group(1)].lower()))
if not rows:
    sys.exit(f'no IEI in {directory}')
with open(sys.argv[2], 'w', encoding='utf-8') as out:
    for row in rows:
        out.write('\t'.join(row) + '\n')
print(len(rows), 'IEs of', len({row[0] for row in rows}), 'messages')
