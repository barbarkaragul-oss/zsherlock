# zsh evaluation

One command produces every number we quote about the zsh branch.

```sh
zsh-eval/run.sh                 # everything (needs Docker, git, python3, network)
zsh-eval/run.sh zsh report      # only some stages
python3 -I zsh-eval/report.py WORKDIR 123        # also write a random sample (seed 123)
zsh-eval/run.sh ztst            # compare with `zsh -n` (needs zsh here, and a built candidate)
zsh-eval/run.sh reference speed report   # speed, side by side (REF=commit to compare with)
zsh-eval/adios404.py CORPUS_REPO WORKDIR BINARY [--syntax] [--overlap WORK]   # on adios-404's corpus
```

| file | purpose |
|---|---|
| `corpus.lock` | base commit and every corpus repository, pinned to a commit |
| `fetch.sh`, `lists.py` | clone the corpora and build the file lists |
| `scan.sh` | zsh corpora, every file with `--norc -s zsh` |
| `compare.sh`, `compare-one.sh` | bash/sh corpus, candidate against base, `--norc -o all -f json1` |
| `known-findings.tsv` | real findings that must keep being reported |
| `report.py`, `baseline.json` | summary, compared with the recorded numbers |
| `ztst.py` | every code chunk of zsh's own tests, `zsh -n` against the candidate; writes `out/ztst.tsv` and `out/ztst.json` |
| `speed.py` | the candidate against the `REF` build on the main zsh corpus, and against upstream on a fixed sample of 1,500 bash/sh files; writes `out/speed-*.tsv` and `out/speed-*.json` |
| `adios404.py` | a binary on [adios-404's pinned corpus](https://github.com/adios-404/shellcheck-zsh-corpus): parse stops and comments next to their published numbers, their 46 real bugs (and, counted apart, the ones zsherlock's own checks were written for), their hand-labelled warnings, with `--syntax` their syntax snippets and their split of zsh's own tests, and with `--overlap` how many of their files are in these corpora. Their repository is read as data and none of its code runs; give it a WORKDIR of its own, it never deletes anything |
| `independent/` | 79 projects that the rules weren't written from, chosen blind, with the labels of two reviewers for a sample of the warnings of one half; see [its README](independent/README.md) |

Results land in `$WORK/out/summary.md`. The exit status is 0 only when every
measure equals the baseline. Change `baseline.json` deliberately, together with
the change that moves a number. Run times are reported but not compared.

Absolute times on one machine move with its load, so speed is judged side by
side: `speed.py` checks each file in its own process, as `scan.sh` does, and
the two builds take turns file by file. Only the ratios are meaningful. The
speed stage runs outside Docker, and the heaviest zsh files need about 500 MB
of memory.

Not measured by `run.sh`: how often a warning is right. That is judged by hand on
random samples, see `independent/`.
