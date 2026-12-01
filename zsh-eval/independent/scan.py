#!/usr/bin/env python3
"""The zsh files of one half of the independent corpus, and their warnings with one build.
Usage: scan.py WORK HALF BINARY NAME [JOBS]
Writes WORK/v1/HALF.list (the files) and WORK/v1/HALF-NAME.gcc (the warnings, with --norc -s zsh).

The files are chosen like those of zsh-eval's held-out corpus. Copies of files of zsh-eval's corpora
(WORK/zsh-main.list and WORK/zsh-holdout.list, from run.sh's lists stage) and directories that are named
like a project of these are left out. Half B stays closed until the last measure for v1.0: this refuses it
unless the file WORK/v1/B-OPENED exists. The files are only read as data."""
import concurrent.futures
import hashlib
import os
import re
import subprocess
import sys

work, half, binary, name = os.path.abspath(sys.argv[1]), sys.argv[2], os.path.abspath(sys.argv[3]), sys.argv[4]
jobs = int(sys.argv[5]) if len(sys.argv) > 5 else 4
V = f'{work}/v1'
if half not in ('A', 'B'):
    sys.exit('the half is A or B')
if half == 'B' and not os.path.exists(f'{V}/B-OPENED'):
    sys.exit('half B is closed')
ROOT = f'{V}/{half}'
USED = {'ohmyzsh', 'oh-my-zsh', '.oh-my-zsh', 'prezto', '.zprezto', 'zprezto', 'zimfw', '.zim', 'zsh-completions', 'zsh-src',
        'fzf-tab', 'antibody', 'zsh-autopair', 'zsh-vi-mode', 'zsh-autocomplete', 'antidote', 'powerlevel10k', 'pure',
        'spaceship-prompt', 'fast-syntax-highlighting', 'f-sy-h', 'zinit', 'zinit.git', 'zplug', 'zsh-autosuggestions',
        'zsh-history-substring-search', 'zsh-syntax-highlighting', 'gitstatus'}


def read(path, limit=-1):
    with open(path, 'rb') as h:
        return h.read(limit)


def files(root):
    for d, dirs, names in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x != '.git')
        for n in sorted(names):
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                yield os.path.relpath(p, root)


seen = set()
for corpus in ('zsh-main', 'zsh-holdout'):
    with open(f'{work}/{corpus}.list', encoding='utf-8') as h:
        for p in h:
            seen.add(hashlib.sha1(read(f'{work}/{corpus}/' + p.rstrip('\n'))).digest())
chosen, dropped = [], {'copy': 0, 'vendored': 0}
for p in files(ROOT):
    if ' ' in p or '\n' in p:
        continue
    data = read(f'{ROOT}/{p}', 1_000_001)
    if not data or len(data) > 1_000_000 or b'\0' in data[:8000]:
        continue
    line = data.split(b'\n', 1)[0]
    is_zsh = (p.endswith(('.zsh', '.zsh-theme', '.zshrc')) or (line.startswith(b'#!') and b'zsh' in line)
              or line.startswith((b'#compdef', b'#autoload')))
    if not is_zsh or (line.startswith(b'#!') and b'zsh' not in line):
        continue
    if any(x.lower() in USED for x in p.split('/')[1:-1]):
        dropped['vendored'] += 1
        continue
    h = hashlib.sha1(data).digest()
    if h in seen:
        dropped['copy'] += 1
        continue
    seen.add(h)
    chosen.append(p)
chosen.sort()
with open(f'{V}/{half}.list', 'w', encoding='utf-8') as out:
    out.write(''.join(p + '\n' for p in chosen))
print(f"{half}: {len(chosen)} files of {len({p.split('/')[0] for p in chosen})} projects; left out: {dropped}")
print('list sha256:', hashlib.sha256(read(f'{V}/{half}.list')).hexdigest()[:16])


def scan(p):
    try:
        r = subprocess.run([binary, '--norc', '-s', 'zsh', '-f', 'gcc', f'./{p}'], cwd=ROOT, capture_output=True,
                           timeout=300, stdin=subprocess.DEVNULL)
        return p, r.returncode, r.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        return p, 124, ''


with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    results = list(pool.map(scan, chosen))
with open(f'{V}/{half}-{name}.gcc', 'w', encoding='utf-8') as out:
    out.writelines(text for _, _, text in results)
odd = [(p, code) for p, code, _ in results if code not in (0, 1)]
warnings = [l for _, _, text in results for l in text.splitlines() if re.search(r'\[SC\d+\]$', l)]
unparsed = {l.split(':')[0] for l in warnings if re.search(r'\[SC(1072|1073|1009|1046|1047|1088|1089)\]$', l)}
print(f'{len(warnings)} warnings; {len(unparsed)} files with a parse error; odd exit codes: {len(odd)} {odd[:5]}')
