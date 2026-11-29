# zsherlock

**zsherlock is ShellCheck with zsh support.** It is an unofficial fork of
[ShellCheck](https://github.com/koalaman/shellcheck) and is not affiliated with or
endorsed by the ShellCheck project. Please report problems here, not upstream.

ShellCheck refuses zsh scripts with SC1071. zsherlock checks them, with zsh's own
rules, and gives bash, sh, dash and ksh scripts exactly the same output as ShellCheck.

## What it checks

- Files starting with `#!/bin/zsh` (or `zsh5`, `zsh-5.9`, ...), files checked with
  `-s zsh`, `.zsh` files, zsh startup files such as `.zshrc`, and completion functions
  starting with `#compdef` or `#autoload`.
- zsh syntax: anonymous functions, the other forms of loops and `if`, `always`,
  `repeat`, glob qualifiers and flags, `$a[1]`, `$x:t`, `${(j:,:)array}` and more.
- zsh's rules for expansion: unquoted variables are not split into words unless
  `SH_WORD_SPLIT` is on, and the checks that depend on bash's array and pattern rules
  only apply when `KSH_ARRAYS` or `GLOB_SUBST` is on. Options set with `setopt`,
  `emulate` or on the `#!` line are taken into account.
- Completion functions, Oh My Zsh themes and powerlevel10k or spaceship
  configurations, without the false alarms ShellCheck's bash rules would give there.

## Install

Download a binary from the [releases](https://github.com/barbarkaragul-oss/zsherlock/releases)
page: Linux (x86_64, aarch64, armv6hf, riscv64), macOS (x86_64, aarch64) and Windows (x86_64).
Each archive contains the `zsherlock` program, its man page and the license.

To build it yourself with [cabal](https://www.haskell.org/cabal/) (GHC 8.0 or newer):

    cabal install

## Use

    zsherlock script.zsh
    zsherlock ~/.zshrc
    zsherlock -s zsh my-plugin

The options are ShellCheck's, see `zsherlock --help` and `man ./zsherlock.1`.
ShellCheck's documentation of each warning applies, for example
<https://www.shellcheck.net/wiki/SC2086>.

For compatibility, zsherlock reads `# shellcheck disable=...` directives and
`.shellcheckrc` files like ShellCheck does. The `version:` line of `zsherlock --version`
shows the version of ShellCheck it is built on, so editor plugins made for ShellCheck can
use it: point their ShellCheck path setting at `zsherlock`.

## How good it is

Measured on two pinned corpora of real zsh code (2,168 files from zsh itself, Oh My Zsh,
prezto, zimfw and zsh-completions; and 394 files from 14 other projects) and on 9,221
bash/sh files. Everything here can be reproduced with `zsh-eval/run.sh`, see
[zsh-eval/README.md](zsh-eval/README.md).

| measure | result |
|---|---|
| zsh files that fail to parse | 1 of 2,168, and it is a README, not a script |
| zsh's own tests, code chunks zsh 5.9 accepts | 2,845 of 2,876 get no syntax error |
| bash/sh output compared with ShellCheck | identical on 9,218 of 9,221 files; the other 3 only list zsh among the supported shells in SC1008 |
| false alarms among 100 random zsh warnings | 33% (main corpus), 47% (the other projects) |
| time, bash/sh files, compared with ShellCheck | 40% less |

The false alarms were judged by two reviewers who did not see each other's labels (Claude
and Codex, both AI models), and disagreements were settled by reading the source. The rules
were written by looking at samples from these corpora, so an independent corpus is still
needed for a fair measure.

### On adios-404's corpus

adios-404 published a pinned zsh corpus of their own: 2,395 files from zsh itself,
zsh-completions, zimfw, Oh My Zsh, prezto, zinit, powerlevel10k, zsh-autosuggestions and
zsh-syntax-highlighting, with a list of 46 real bugs they found in those projects and their
labels for a sample of their branch's warnings
([adios-404/shellcheck-zsh-corpus](https://github.com/adios-404/shellcheck-zsh-corpus),
commit `0a839f0`). zsherlock on the same files, run the same way (`--norc -s zsh`), next to
the numbers they publish there:

| measure | zsherlock | adios-404's branch | ShellCheck, forced to bash |
|---|---:|---:|---:|
| their 46 real bugs: a warning points at the bug | 37 | 37 | 16 |
| files that stop parsing | 0 | 3 | 649 |
| warnings | 4,435 | 8,600 | 20,372 |

- zsherlock points at the same 37 bugs as their branch. Of the other 9, they found six by
  reading the code, two are valid zsh that does the wrong thing, and one is an empty unquoted
  variable in `[ ]`, which ShellCheck's SC2086 catches in bash mode.
- They labelled 244 of their branch's warnings by hand. zsherlock still gives all 11 they
  marked as real bugs and 67 of the 69 marked correct but minor, and no longer gives 97 of
  the 164 marked as false alarms.
- On their 206 syntax snippets and their split of zsh's own tests, zsherlock gives the same
  results as their branch: 206 of 206, and 2,823 of 2,922 blocks agree with `zsh -n`.

The bug list is independent of zsherlock: they found the bugs, and zsherlock's rules were not
tuned to them. The files mostly are not: 1,984 of the 2,395 are in zsherlock's main corpus,
whose samples its rules were written from (zsh, zsh-completions, zimfw and prezto at the
same commits, Oh My Zsh at an earlier one), and 26 more are in its holdout.
`zsh-eval/adios404.py` reproduces these numbers.

## Known limitations

- About a third of zsh warnings in the main corpus are still false alarms. Typical ones:
  names read through `(P)` or inside strings that are evaluated later, variables set in
  another file, literal braces such as `@{upstream}`, and prompt escapes such as `%F{...}`.
- Not reported in zsh: a single-quoted `$HOME` path in an ordinary variable
  (`backup_dir='$HOME/backups'`), completion candidates split at spaces (`compadd $(…)`),
  options left on their own line after a missing backslash (SC2215), options set through
  `eval`, function-local `emulate -L sh`, and an unquoted variable that may be empty inside
  `[ ]` (`[ $a != $b ]`).
- SC2086 still fires in zsh when only `KSH_ARRAYS` is set, and SC1001 is never reported
  for `\=` and `\^` in zsh.
- The messages still use ShellCheck's name, for example in SC1071.

## Credits

- ShellCheck is written by Vidar Holen and a long list of contributors.
- The zsh support was started by Aditya Merchant ([adios-404](https://github.com/adios-404))
  in their ShellCheck fork ([adios-404/shellcheck](https://github.com/adios-404/shellcheck));
  their commits keep their authorship. They have said they will take their work upstream
  themselves ([koalaman/shellcheck#809](https://github.com/koalaman/shellcheck/issues/809)).
  zsherlock is a separate project and is not affiliated with or endorsed by them.
- zsherlock continues that work: parse fixes, more zsh rules against false alarms (their
  branch started them), an adversarial review of those rules, speed-ups and the measurements
  in `zsh-eval/`. Checking the parser against `zsh -n` on zsh's own tests was done first by
  adios-404, and the 46-bug list above is theirs. zsherlock was written by barbarkaragul-oss
  with AI assistance (Claude), and reviewed by Codex and Gemini Code Assist.

## License

GNU General Public License, version 3 or later, like ShellCheck. See [LICENSE](LICENSE).
