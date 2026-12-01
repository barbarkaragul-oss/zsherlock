#!/usr/bin/env python3
"""Choose the projects of the independent corpus and split them, by a rule that was fixed before any of
their code was read, and compare the result with corpus.lock. Reads candidates.tsv and ../corpus.lock.

candidates.tsv is what GitHub's search gave on 1 Dec 2026 for the topics zsh-plugin, zsh-plugins,
oh-my-zsh-plugin, ohmyzsh-plugin, zsh-theme, oh-my-zsh-theme, zsh-completions, zsh-config, zshrc and
zsh-prompt: at most 100 repositories each, most starred first, without forks and archived ones."""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def rows(path):
    with open(path, encoding='utf-8') as h:
        return [line.rstrip('\n').split('\t') for line in h if line.strip() and not line.startswith('#')]


# Owners whose projects were used before: those of ../corpus.lock, and of adios-404's corpus
used = {'adios-404', 'zsh-users', 'ohmyzsh', 'robbyrussell', 'romkatv', 'zdharma', 'zdharma-continuum',
        'zimfw', 'sorin-ionescu', 'barbarkaragul-oss', 'koalaman'}
with open(f'{HERE}/../corpus.lock', encoding='utf-8') as h:
    used |= {m.group(1).lower() for m in re.finditer(r'github\.com/([^/\s]+)/', h.read())}

# Shell or no language, at most 20 MB, pushed within five years
eligible = {repo: int(stars) for repo, stars, size, language, pushed in rows(f'{HERE}/candidates.tsv')
            if repo.split('/')[0].lower() not in used and language in ('Shell', '-')
            and 0 < int(size) <= 20480 and pushed >= '2021-12-01'}
popular = sorted(r for r, stars in eligible.items() if stars >= 100)
others = sorted(r for r, stars in eligible.items() if stars < 100)
choice = random.Random(20261201)
chosen = choice.sample(popular, 40) + choice.sample(others, 40)

# A fork of a project in ../corpus.lock
chosen = [r for r in chosen if r != 'z-shell/F-Sy-H']

split = random.Random(20261202)
popular = sorted(r for r in chosen if eligible[r] >= 100)
others = sorted(r for r in chosen if eligible[r] < 100)
split.shuffle(popular)
split.shuffle(others)
halves = {'A': set(popular[:20] + others[:20]), 'B': set(popular[20:] + others[20:])}

locked = {'A': set(), 'B': set()}
for half, repo, _ in (line.split() for line in open(f'{HERE}/corpus.lock', encoding='utf-8') if not line.startswith('#')):
    locked[half].add(repo)
for half in 'AB':
    print(half, len(halves[half]), 'projects', 'as in corpus.lock' if halves[half] == locked[half] else
          f'NOT as in corpus.lock: {sorted(halves[half] ^ locked[half])}')
sys.exit(halves != locked)
