#!/usr/bin/env python3
"""The share of false alarms among the labelled warnings of half A that a build still gives.
Usage: measure.py WORK NAME [-v]      (after scan.py WORK A BINARY NAME)
       measure.py WORK --draw NAME    draws the sample again, from the warnings of v0.2.1, and compares it

sample-A.txt has 200 random warnings of v0.2.1 (seed 20261203). A warning counts as still given if the
build gives the same code at the same file, line and column."""
import collections
import csv
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SEED, SIZE = 20261203, 200
UNPARSED = {'SC1071', 'SC1072', 'SC1073', 'SC1077'}


def lines(path):
    with open(path, encoding='utf-8', errors='replace') as h:
        return h.read().splitlines()


def key(line):
    m = re.match(r'(?:\./)?(.+?):(\d+):(\d+): .*\[(SC\d+)\]$', line)
    return m.groups() if m else None


work = os.path.abspath(sys.argv[1])
names = [a for a in sys.argv[2:] if not a.startswith('-')]
given = lines(f'{work}/v1/A-{names[0]}.gcc')
sample = lines(f'{HERE}/sample-A.txt')
if '--draw' in sys.argv:
    pool = sorted(l for l in given if re.match(r'^\./(.*?):(\d+):\d+: \w+: .*\[(SC\d+)\]$', l)
                  and key(l)[3] not in UNPARSED and 'README' not in key(l)[0])
    same = random.Random(SEED).sample(pool, SIZE) == sample
    print(f"{SIZE} of {len(pool)} warnings, seed {SEED}: {'as in sample-A.txt' if same else 'NOT as in sample-A.txt'}")
    sys.exit(not same)

now = {key(l) for l in given}
print(f'warnings on half A: {sum(1 for l in given if key(l))}')
labels = {}
for who in ('claude', 'codex'):
    with open(f'{HERE}/labels-A-{who}.tsv', encoding='utf-8') as h:
        labels[who] = {r['item']: r['class'] for r in csv.DictReader(h, delimiter='\t')}
items = [(f'A-{i}', key(l)) for i, l in enumerate(sample, 1)]
kept = [(i, k) for i, k in items if k in now]


def share(chosen, is_false):
    n = sum(1 for i, _ in chosen if is_false(i))
    return f'{n}/{len(chosen)} = {n / max(1, len(chosen)):.1%}'


for who in ('claude', 'codex'):
    print(f"{who}: false alarms {share(items, lambda i: labels[who][i] == 'false')} of the sample, "
          f"{share(kept, lambda i: labels[who][i] == 'false')} of what's still given")
    gone = collections.Counter(labels[who][i] for i, k in items if k not in now)
    print(f'   no longer given: {dict(gone)}')
either = lambda i: 'false' in (labels['claude'][i], labels['codex'][i])
print(f'either says false: {share(items, either)}, {share(kept, either)}')
both_real = [(i, k) for i, k in items if labels['claude'][i] == labels['codex'][i] == 'real']
print(f"both say real: {len(both_real)}, still given: {sum(k in now for _, k in both_real)}")
same = sum(labels['claude'][i] == labels['codex'][i] for i, _ in items)
expected = sum((sum(labels['claude'][i] == c for i, _ in items) / SIZE) * (sum(labels['codex'][i] == c for i, _ in items) / SIZE)
               for c in ('real', 'minor', 'false', 'unsure'))
print(f'the same class: {same} of {SIZE}, kappa {(same / SIZE - expected) / (1 - expected):.2f}')
if '-v' in sys.argv:
    for i, k in items:
        if labels['claude'][i] != 'false' and k not in now or labels['codex'][i] not in ('false', labels['claude'][i]) and k not in now:
            print('   gone', i, labels['claude'][i], labels['codex'][i], k[3], f'{k[0]}:{k[1]}')
    for i, k in kept:
        if either(i):
            print('   left', i, labels['claude'][i], labels['codex'][i], k[3], f'{k[0]}:{k[1]}')
