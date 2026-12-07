# Independent corpus

79 zsh projects to measure how often zsherlock is right on code that its rules were not written from.
Its other corpora (`../corpus.lock`) can't tell any more, since the rules were written by looking at them.

## How the projects were chosen

- `candidates.tsv` is what GitHub's search gave on 1 Dec 2026 for ten topics like `zsh-plugin`, at most
  100 repositories each, most starred first, without forks and archived ones: 724 repositories.
- Left out: owners whose projects were used before, other languages than Shell, more than 20 MB, and
  nothing pushed within five years.
- 40 at random with 100 stars or more, and 40 with fewer (seed 20261201). One of these is a fork of a
  project in `../corpus.lock` and was left out, too.
- Split into halves A (40) and B (39), each with the same number of popular ones (seed 20261202).

This was fixed before any of their code was read. `choose.py` repeats it, and `corpus.lock` has the
commits that the default branches had on 1 Dec 2026.

## Half A and half B

- Half A was measured and labelled first with v0.2.1, and with the first rules against false alarms, which
  were frozen before anyone had read half A. Then more rules were written from it. So its first two rows
  below are fair, and the later ones are too good.
- Half B stayed closed until v0.4.0's measure (17.0% false); `scan.py` still refuses it. Sets C to I
  were chosen later from the candidates left, by the same rule, each before its code was read (C and D
  before half B was opened). Their results are in the main README and the changelog; set I, the last,
  gave 4.0% with v1.0.0.

## How to repeat the measure

After `../run.sh fetch lists` (the file lists of the other corpora are needed to leave out copies):

```sh
python3 -I fetch.py WORK                          # half A, about 60 MB; nothing is ever run
python3 -I scan.py WORK A path/to/zsherlock NAME  # its zsh files and their warnings
python3 -I measure.py WORK NAME                   # the labels against these warnings
```

`sample-A.txt` has 200 random ones of the 1,261 warnings that v0.2.1 gives on files it can parse (seed
20261203). `measure.py WORK --draw v021` draws them again after a scan with v0.2.1.

## The labels

Two reviewers, Claude and Codex (both AI models), labelled the sample without seeing each other's
labels (`labels-A-claude.tsv`, `labels-A-codex.tsv`), with the semantics of zsh 5.9:

| class | meaning |
|---|---|
| `real` | an actual defect, always or for realistic input |
| `minor` | the advice is technically valid (style, robustness, portability, a note), but the code works for all realistic input |
| `false` | the problem that the warning describes does not happen here, or following the advice would break the code or change what it's meant to do |
| `unsure` | can't be decided from what's shown |

They agree on 165 of 200 (kappa 0.70), and on whether it's a false alarm on 186. In one case zsh was
asked: A-159, where Codex had said `real`, is a false alarm.

## Results

False alarms among the warnings of the sample that are still given:

| build | by Claude's labels | by Codex's labels | warnings on half A |
|---|---|---|---|
| v0.2.1 | 65 of 200 (32.5%) | 75 of 200 (37.5%) | 1,263 |
| the first rules, written without half A | 26.0% | 32.6% | 1,087 |
| the rules of the next release, also written from half A | 5 of 129 (3.9%) | 8 of 129 (6.2%) | 754 |

All nine warnings that both labelled as real are still given. Of the 71 that are gone, at least one of them
calls 69 a false alarm, and both call the other two minor (A-13, A-111).
