#!/usr/bin/env python3
"""Compare what the crate and free5GC's NAS library read of the same 5GS messages, for
src/free5gc_tests.rs.

    python3 -I tests/free5gc/compare.py --crate crate.jsonl --free5gc free5gc.jsonl \\
        --known tests/free5gc/known.tsv --output DIR --ieis ieis.tsv

A line of each file is a message, in the same order. A message that the crate keeps as
ciphered is counted, and compared by neither. Of the others: whether each reads it, an
error that the crate's validate() finds counted as a refusal where free5GC refuses the
message too, and a refusal of free5GC said of the mandatory or optional IE that it names;
when both do, the message type, the mandatory IEs by their order and the optional IEs by
their IEI, each by the octets of its value (the low half for an IE of half an octet). Each
difference is matched with the rows of known.tsv; one that no row explains fails the run,
as a run that compares nothing does. DIR has report.json, each message with its
differences, and summary.txt.
"""
import argparse
import collections
import json
import os
import re
import sys

FIELDS = None


def differences(ours, theirs):
    """What the two read otherwise of one message, as (kind, text) pairs."""
    found = []
    error = ours.get('error')
    if refuse_both(ours, theirs):
        return found
    if error is not None:
        return [('crate-refuses', f'the crate refuses it: {error}')]
    if not theirs['accepted']:
        if panicked(theirs['error']):
            return []
        return [('free5gc-refuses', f'free5GC refuses it{for_ie(theirs["error"])}: {theirs["error"]}')]
    code = ours['codes'][-1].get('message-type')
    if code != theirs['message_type']:
        found.append(('type', f'message type: crate {code}, free5GC {theirs["message_type"]}'))
        return found
    view = ours['view']
    name = theirs['type']
    # The mandatory IEs, in their order
    mandatory = [(n, view[n]['octets']) for n in ours.get('mandatory', []) if isinstance(view.get(n), dict) and 'octets' in view[n]]
    their_mandatory = [ie for ie in theirs.get('ies', []) if ie['iei'] is None]
    if len(mandatory) != len(their_mandatory):
        found.append(('mandatory', f'{name}: mandatory IEs, crate {[n for n, _ in mandatory]}, free5GC {[ie["field"] for ie in their_mandatory]}'))
    else:
        for (n, octets), ie in zip(mandatory, their_mandatory):
            if not same(octets, ie, None):
                found.append(('value', f'{name} {n}: crate {octets}, free5GC {written(octets, ie)}'))
    # The optional IEs, by their IEI
    optional = ours.get('optional', {})
    by_iei = {}
    for n, ieis in optional.items():
        if isinstance(view.get(n), dict) and 'octets' in view[n]:
            for iei in ieis:
                by_iei[iei] = (n, view[n]['octets'])
    theirs_by_iei = {ie['iei']: ie for ie in theirs.get('ies', []) if ie['iei'] is not None}
    not_decoded = set(theirs.get('not_decoded') or [])
    names = {iei: n for n, ieis in optional.items() for iei in ieis}
    for iei in sorted(set(by_iei) | set(theirs_by_iei)):
        n = names.get(iei, f'IEI {iei}')
        if iei not in theirs_by_iei:
            # free5GC names the IEI of an IE of half an octet by its high half
            short = f'{int(iei, 16) & 0xf0:02x}'
            if short in theirs_by_iei and short not in by_iei:
                ie = theirs_by_iei.pop(short)
                if not same(by_iei[iei][1], ie, iei):
                    found.append(('value', f'{name} {n}: crate {by_iei[iei][1]}, free5GC {written(by_iei[iei][1], ie)}'))
                continue
            why = 'leaves it out, as not implemented' if iei in not_decoded or short in not_decoded else 'does not read it'
            found.append(('ie', f'{name} {n}: only the crate has it; free5GC {why}'))
        elif iei not in by_iei:
            # An IE of half an octet is kept with its value in the octet of its IEI
            half = int(iei, 16) >= 0x80
            unknown = any(ie['iei'] == int(iei, 16) or (half and ie['iei'] & 0xf0 == int(iei, 16))
                          for ie in ours.get('unknown', []))
            kept = '; the crate keeps it as an unknown IE' if unknown else ''
            found.append(('ie', f'{name} {theirs_by_iei[iei]["field"]} (IEI {iei}): only free5GC has it{kept}'))
        elif not same(by_iei[iei][1], theirs_by_iei[iei], iei):
            ie = theirs_by_iei[iei]
            found.append(('value', f'{name} {n}: crate {by_iei[iei][1]}, free5GC {written(by_iei[iei][1], ie)}'))
    return found


def refuse_both(ours, theirs):
    """Whether both find the message at fault: the crate does not decode it, or its
    validate() finds an error of a receiver, and free5GC refuses it."""
    return not theirs['accepted'] and ('error' in ours or bool(ours.get('validate')))


def for_ie(error):
    """Of an error of free5GC that names a field of the message, whether the IE is
    mandatory or optional in free5GC's table of the message."""
    found = re.search(r'\b(\w+)\.(\w+)\.Unmarshal', error)
    if not found or FIELDS is None:
        return ''
    optional = (found.group(1), found.group(2)) in FIELDS
    return f' for its {"optional" if optional else "mandatory"} IE {found.group(2)}'


def written(octets, ie):
    """What free5GC writes of the value, and how it stands to the crate's octets."""
    value = ie.get('value')
    if value is None:
        return ie.get('error')
    if len(value) < len(octets) and octets.startswith(value):
        return f'{value} (the first {len(value) // 2} of the {len(octets) // 2} octets)'
    return value


def same(octets, ie, iei):
    """Whether the crate's octets of a value and free5GC's are the same: an IE of half an
    octet by its low half."""
    value = ie.get('value')
    if value is None:
        return False
    if octets == value:
        return True
    half = (iei is None or int(iei, 16) >= 0x80) and len(octets) == 2 and len(value) == 2
    return half and int(octets, 16) & 0x0f == int(value, 16) & 0x0f


def panicked(error):
    """Whether free5GC refused the octets by a panic, which the program of tests/free5gc/
    catches and gives as its error: a refusal, which needs no row."""
    return 'panic: ' in error


def pattern(text):
    """The class of a difference: its numbers and octets as #."""
    return re.sub(r'\b[0-9a-f]{2,}\b|\d+', '#', text)


class Known:
    def __init__(self, path):
        self.rows = []
        for line in open(path, encoding='utf-8'):
            if line.startswith('#') or not line.strip():
                continue
            kind, where, verdict, reference = line.rstrip('\n').split('\t')
            self.rows.append((kind, re.compile(where), verdict, reference))

    def explain(self, kind, text):
        for row in self.rows:
            if row[0] in ('*', kind) and row[1].search(text):
                return row
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    for name in ('crate', 'free5gc', 'known', 'output'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--ieis', help='the table of ieis.py, of the optional fields of free5GC')
    args = parser.parse_args()
    global FIELDS
    if args.ieis:
        FIELDS = set()
        for line in open(args.ieis, encoding='utf-8'):
            kind, field, _ = line.rstrip('\n').split('\t')
            FIELDS.add((kind, field))
    known = Known(args.known)
    os.makedirs(args.output, exist_ok=True)
    counts = collections.Counter()
    explained = collections.Counter()
    unknown = collections.OrderedDict()
    report = []
    with open(args.crate, encoding='utf-8') as crate, open(args.free5gc, encoding='utf-8') as free5gc:
        for line, other in zip(crate, free5gc, strict=True):
            ours, theirs = json.loads(line), json.loads(other)
            if ours['octets'] != theirs['octets']:
                sys.exit(f'the two files differ in their messages at {ours["octets"]}')
            view = ours.get('view') or {}
            if 'ciphered-message' in view:
                counts['ciphered'] += 1
                continue
            found = differences(ours, theirs)
            if refuse_both(ours, theirs):
                counts['both-refuse'] += 1
            elif not found:
                counts['agree'] += 1
            else:
                counts[found[0][0] if found[0][0].endswith('refuses') else 'differs'] += 1
            entry = {'octets': ours['octets'], 'differences': []}
            for kind, text in found:
                row = known.explain(kind, text)
                entry['differences'].append({'kind': kind, 'text': text, 'known': row and row[3]})
                if row:
                    explained[f'{row[2]}: {row[3]}'] += 1
                else:
                    unknown.setdefault((kind, pattern(text)), (text, ours['octets']))
            report.append(entry)
    compared = sum(counts.values()) - counts['ciphered']
    lines = [f'free5GC nas v1.3.0, {compared} messages compared, {counts["ciphered"]} ciphered']
    for kind in ('agree', 'differs', 'both-refuse', 'crate-refuses', 'free5gc-refuses'):
        lines.append(f'{counts[kind]:7}  {kind}')
    lines.append('explained differences:')
    lines += [f'{n:7}  {what}' for what, n in explained.most_common()]
    lines.append(f'{len(unknown)} differences without a row of known.tsv')
    lines += [f'  {kind}\t{text}\t(first: {octets})' for (kind, _), (text, octets) in unknown.items()]
    summary = '\n'.join(lines) + '\n'
    with open(os.path.join(args.output, 'report.json'), 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    print(summary, end='')
    if compared == 0:
        sys.exit('nothing was compared')
    with open(os.path.join(args.output, 'summary.txt'), 'w', encoding='utf-8') as f:
        f.write(summary)
    sys.exit(1 if unknown else 0)


if __name__ == '__main__':
    main()
