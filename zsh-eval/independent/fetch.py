#!/usr/bin/env python3
"""Download the projects of corpus.lock into WORK/v1/A and WORK/v1/B, at the commits of the lock.
Usage: fetch.py WORK [A] [B]   (default: A)
Shallow, no submodules, no hooks, no LFS files; nothing of them is ever run."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
work = os.path.abspath(sys.argv[1])
halves = sys.argv[2:] or ['A']
ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'GIT_TERMINAL_PROMPT': '0', 'GIT_LFS_SKIP_SMUDGE': '1',
       'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'LC_ALL': 'C.UTF-8'}
SAFE = ['-c', 'core.hooksPath=/dev/null', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
        '-c', 'core.autocrlf=false', '-c', 'core.fsmonitor=false', '-c', 'submodule.recurse=false',
        '-c', 'fetch.recurseSubmodules=false', '-c', 'advice.detachedHead=false']


def git(*args, cwd):
    return subprocess.run(['git', *SAFE, *args], cwd=cwd, env=ENV, capture_output=True, text=True,
                          timeout=600, stdin=subprocess.DEVNULL)


failed = done = 0
with open(f'{HERE}/corpus.lock', encoding='utf-8') as h:
    lock = [line.split() for line in h if line.strip() and not line.startswith('#')]
for half, name, commit in lock:
    if half not in halves:
        continue
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', name) or '..' in name or not re.fullmatch('[0-9a-f]{40}', commit):
        sys.exit(f'odd line in corpus.lock: {name} {commit}')
    dest = f"{work}/v1/{half}/{name.replace('/', '__')}"
    if os.path.isdir(dest + '/.git') and git('rev-parse', 'HEAD', cwd=dest).stdout.strip() == commit:
        done += 1
        continue
    os.makedirs(dest, exist_ok=True)
    for step in (('init', '-q', '.'), ('remote', 'add', 'origin', f'https://github.com/{name}.git'),
                 ('fetch', '-q', '--depth', '1', '--no-tags', 'origin', commit), ('checkout', '-q', 'FETCH_HEAD')):
        r = git(*step, cwd=dest)
        if r.returncode and step[0] != 'remote':
            print(f'{half} {name}: git {step[0]} failed: {r.stderr.strip()[:200]}', file=sys.stderr)
            failed += 1
            break
    else:
        done += 1
print(f'{done} projects at the commits of the lock, {failed} failed')
sys.exit(failed > 0)
