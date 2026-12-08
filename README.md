# zsherlock

**zsherlock is an unofficial fork of [ShellCheck](https://github.com/koalaman/shellcheck)
that also checks zsh scripts.** It is not affiliated with or endorsed by the ShellCheck
project. Please report problems here, not upstream.

ShellCheck refuses zsh scripts with SC1071. zsherlock checks them with zsh's own rules.
zsherlock aims to preserve ShellCheck's behavior for bash, sh, dash and ksh. On 9,221
bash/sh test scripts, with every optional check on, its output matched ShellCheck
v0.12.0 on 9,218 files. The other 3 list zsh among the supported shells in SC1008.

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
  configurations, with fewer of the false alarms that ShellCheck's bash rules give there
  (measured below).
- Its own zsh checks catch a missing case separator when the next parenthesized pattern
  parses as a subshell (SC4001), grouped globs that look like a `shift` count or a
  `return` or `exit` status (SC4002), a bare `!` in command position after a pipe,
  assignment, or redirection (SC4003), a compound command such as `[[ ]]` or `( )` after an
  assignment (SC4004), and `nocorrect` before something other than a simple command
  (SC4005). Each check has a page in [doc/checks](doc/checks/README.md).
- Potentially empty unquoted parameters in native zsh single-bracket tests. zsh drops an
  empty expansion, so `[ $a != $b ]` can fail when `$a` is empty. SC2086 suggests double quotes.

## Install

Download a binary from the [releases](https://github.com/barbarkaragul-oss/zsherlock/releases)
page: Linux (x86_64, aarch64, armv6hf, riscv64), macOS (x86_64, aarch64) and Windows (x86_64).
Each binary archive contains the `zsherlock` program, its man page and the license, and has
its checksum next to it in a `.sha512sum` file.

From v0.4.0 on, the release workflow signs a build provenance attestation for each binary
archive that it builds (GitHub's source code archives have none). With the
[GitHub CLI](https://cli.github.com/), this checks that a file was built by this repository's
release workflow, on GitHub's own runners, for the tag that its name gives:

    gh attestation verify zsherlock-v1.0.1.linux.x86_64.tar.xz -R barbarkaragul-oss/zsherlock \
        --signer-workflow barbarkaragul-oss/zsherlock/.github/workflows/build.yml \
        --source-ref refs/tags/v1.0.1 --deny-self-hosted-runners

With `-R` alone it checks only that a workflow of this repository built the file.
`--source-ref` checks the tag that the build ran for. The attestation also records the
commit: `--source-digest` with the commit's full hash checks it. The attestation tells where
a file was built. The programs themselves have no code-signing certificates from Microsoft
or Apple.
- On one Windows 11 PC, Norton 360 held zsherlock v0.2.0 for analysis before first launch.
  No malware verdict was reported.
- On macOS, browser downloads typically carry quarantine metadata, which can trigger
  Gatekeeper. `curl` usually does not add it. The arm64 binary has an ad-hoc signature
  and lacks Developer ID signing and notarization.

To build it yourself with [cabal](https://www.haskell.org/cabal/) (GHC 8.0 or newer), in the
source folder:

    cabal install exe:zsherlock

The Haskell package and library keep ShellCheck's name, so cabal shows `ShellCheck-0.12.0`.

## Use

    zsherlock script.zsh
    zsherlock ~/.zshrc
    zsherlock -s zsh my-plugin

The options are ShellCheck's, see `zsherlock --help` and `man ./zsherlock.1`.
ShellCheck's documentation of each warning applies, for example
<https://www.shellcheck.net/wiki/SC2086>.

For compatibility, zsherlock reads `# shellcheck disable=...` directives, `.shellcheckrc`
files and `SHELLCHECK_OPTS` like ShellCheck does. The second line of `zsherlock --version` is
ShellCheck's `version:` line, with the version of ShellCheck that zsherlock is built on.
Editor plugins for ShellCheck can run zsherlock in its place: [doc/editors.md](doc/editors.md)
has the settings for VS Code, ALE, nvim-lint, Flycheck and Emacs's Flymake.

### In a GitHub workflow

From v0.4.0 on, this repository is also a GitHub Action, for Linux, macOS and Windows
runners. It downloads a zsherlock release, checks the download against its SHA-512 sum and
its build provenance, and runs zsherlock on the zsh files that git tracks: the files that
zsherlock itself checks as zsh, by their `#!` line, by their name (`.zsh`, `.zsh-theme`,
`.zshrc` and the other startup files) or by a first line of `#compdef` or `#autoload`.
Warnings show as annotations on the files, and the step fails when zsherlock reports
anything at or above the severity it is given (`-S`, all of them by default).

    steps:
      - uses: actions/checkout@v7
      - uses: barbarkaragul-oss/zsherlock@v1.0.1
        with:
          args: -S warning

The inputs, all optional:

- `files`: the files to check, one per line, instead of the search. The search does not
  find a file that is zsh only by a `# shellcheck shell=zsh` directive, a `.shellcheckrc`
  or an `-s` option in `args`: name such a file here.
- `path`: the folder or file to search, `.` by default.
- `args`: more zsherlock options, such as `-S warning` or `-e SC1091`, split at spaces and
  line breaks. The action gives zsherlock the files and the output format, so `args` cannot
  name files or hold `--files-from`, `--version`, `--help` or `--list-optional`.
  `SHELLCHECK_OPTS` is not used.
- `version`: the release to run, by default the action's own: `@v1.0.1` runs v1.0.1.
- `verify-provenance`: `true` by default. The check needs the GitHub CLI, which GitHub's
  runners have; set it to `false` on a runner without it.

The output `files-checked` is the number of files checked. Where there are many warnings,
GitHub shows only some of them as annotations; the step's log lists them all. To be sure
that a later change to the tag cannot change the action, give its full commit instead of
`v1.0.1`, as this repository does with the actions it uses.

On a Windows runner, Git checks text files out with CRLF line endings unless the
repository's `.gitattributes` says otherwise, and zsherlock, like ShellCheck, reports each
carriage return (SC1017). Keep the zsh files' LF endings with lines such as
`*.zsh text eol=lf` in `.gitattributes`, or with `git config --global core.autocrlf false`
in a step before `actions/checkout`.

### With pre-commit

From v0.4.0 on, this repository is also a hook for [pre-commit](https://pre-commit.com/). It
runs the zsherlock on your `PATH` (install it as above) on those of pre-commit's text files
that zsherlock checks as zsh, found by the same rules as the GitHub Action's search:

    repos:
      - repo: https://github.com/barbarkaragul-oss/zsherlock
        rev: v1.0.1
        hooks:
          - id: zsherlock
            args: [-S, warning, --]

`rev` is the version of the hook, not of the program. pre-commit puts the hook's `args` before
the file names, so `args`, if you give them, are zsherlock's options, each with its value, and
then `--`, which ends them. Without the `--`, or with something in `args` that is not an
option for checking, such as a file name or `--version`, the hook stops with a message. With a
shell among the options, the hook checks every file that pre-commit gives it, as that shell,
so choose the files yourself, as for autoload functions with no `#!` line:

          - id: zsherlock
            files: ^functions/
            args: [--shell=zsh, --]

The hook is a POSIX `sh` script. On Windows it needs Git's `sh`: Git for Windows puts it on
`PATH` when it runs the hook for `git commit`, but to call `pre-commit run` from PowerShell or
Command Prompt, add Git's `usr\bin` folder to `PATH`. Git for Windows also checks text files
out with CRLF line endings unless told otherwise, and zsherlock reports each carriage return:
keep the zsh files' LF endings as for the GitHub Action.

## How good it is

Measured on two pinned corpora of real zsh code (2,168 files from zsh itself, Oh My Zsh,
prezto, zimfw and zsh-completions; and 394 files from 14 other projects) and on 9,221
bash/sh files. `zsh-eval/run.sh` reproduces the parse, output and speed figures, see
[zsh-eval/README.md](zsh-eval/README.md).

| measure | result |
|---|---|
| zsh files that fail to parse | 1 of 2,168, and it is a README, not a script |
| zsh's own tests, cut into chunks the way zsh's test runner does | of the 2,876 chunks zsh 5.9 accepts, 2,864 get no syntax error |
| bash/sh output with every optional check on, compared with ShellCheck v0.12.0 | identical on 9,218 of 9,221 files; the other 3 only list zsh among the supported shells in SC1008 |
| false alarms among random zsh warnings of v0.2.1 | 33% (main corpus), 47% (the other projects), 32.5% and 37.5% (34 new projects, by each of the two reviewers) |
| false alarms among those of them that are still given | 4.5%, 11.1%, 3.9% and 6.2%; the rules were written from these corpora, so the share on projects that nobody has read is higher (next row) |
| false alarms among 200 random zsh warnings on 39 projects that nobody had read (set I, the last fresh set) | 4.0% by each of the two reviewers (8 of 200; 95% interval 2.0-7.7%) |
| wall time on a fixed sample of 1,500 bash/sh files, side by side with ShellCheck v0.12.0 | about 35% less, the median of three runs |
| peak memory on the heaviest zsh files, zinit.zsh and p10k.zsh | 198 MB and 447 MB |

The false-alarm figures come from labelling random samples by hand, not from the command.
Two reviewers labelled each sample without seeing each other's labels (Claude and Codex, both
AI models). For the samples from the two corpora, disagreements were settled by reading the
source. The rules were written by looking at these corpora. For a fair measure,
[79 more projects](zsh-eval/independent/README.md) were chosen by a fixed rule without reading
them, at fixed commits, and split into two halves. Half A (34 projects with zsh files) was
labelled by both reviewers, for v0.2.1 and for the first rules, which were frozen before anyone
had read it (26.0% and 32.6% false), and only then used for more rules. Half B was opened for
v0.4.0: 17.0% false. Each fresh set after it (E to I) was chosen by the same rule from projects
that nobody had read, measured, and only then used for more rules: E 14.5%, F 7.0%, G 10.6%,
H 14.5%. The last, set I (the 39 projects left), was measured with v1.0's analyzer: each
reviewer labelled 8 of its 200 warnings false, 4.0% (95% interval 2.0-7.7%), all from two
projects.

### On adios-404's corpus

adios-404 published a pinned zsh corpus of their own
([adios-404/shellcheck-zsh-corpus](https://github.com/adios-404/shellcheck-zsh-corpus),
commit `0a839f0`): 2,395 files from zsh itself, zsh-completions, zimfw, Oh My Zsh, prezto,
zinit, powerlevel10k, zsh-autosuggestions and zsh-syntax-highlighting, a list of 46 real bugs
they found in those projects, and their labels for a sample of their branch's warnings.
zsherlock on the same files, run the same way (`--norc -s zsh`), next to the numbers they
publish for their branch and for ShellCheck master (`6e9ef7c`) forced to bash:

| measure | zsherlock | adios-404's branch | ShellCheck, `-s bash` |
|---|---:|---:|---:|
| their 46 real bugs: a comment with the code they list, on the bug's lines | 38 | 37 | 16 |
| files that stop parsing (SC1070, SC1072, SC1088 or SC1089) | 0 | 3 | 649 |
| comments, all levels | 2,329 | 8,600 | 20,372 |

- zsherlock points at the same 37 bugs as their branch, and at #37, an empty unquoted
  variable in `[ ]` that ShellCheck's SC2086 catches in bash mode. Of the other 8, their
  BUGS.md says that six were found while checking a warning and two are valid zsh that does
  the wrong thing.
- After reading their list, we wrote checks for three of the bugs no tool caught before:
  SC2086 in `[ ]` finds #37 (counted in the table), and zsherlock's own SC4001 and SC4002 find
  #23 and #31, which `adios404.py` counts apart because their bugs.tsv gives no code for them.
  That makes 40 of 46. These checks were written for these bugs, so they are not an
  independent test like the 37 found before them. On zsherlock's own corpora (2,562 files)
  the three checks give nine warnings, and eight are right: #23, #31, #37 (on both operands),
  #25 (where SC2317 already pointed at the next line), one in zinit that is not on their
  list, and two values in Oh My Zsh plugins that can be empty. The ninth is a path built from
  `$PWD`, which can't be empty.
- They labelled 244 of their branch's warnings by hand. At the same place (file, line, column
  and code), zsherlock still gives all 11 they marked as real bugs and 64 of the 69 they marked
  correct but minor, and no longer gives 146 of the 164 they marked as false alarms.
- zsherlock passes their 206 syntax snippets, like their branch. On their split of zsh's own
  tests, 2,824 of 2,922 blocks agree with `zsh -n` (their branch: 2,823). zsherlock reads zsh
  5.10's `${ cmd }`, so it also accepts some blocks that zsh 5.9 rejects, with a warning.

The bug list was compiled by adios-404, not by us, and apart from those three checks the rules
were not tuned to it: the commit of their corpus quoted here, `0a839f0`, is from 29 Nov 2026
at 16:26 (UTC+3), and the last rule change before them, `c0c1a3b`, is from 01:56 that day. The
rules since v0.2.1 were written from zsherlock's own corpora, and the list and the labels were
only used to check them. The files are not new to zsherlock. Its main corpus, whose samples its
rules were written from, has 1,443 of them at the same commits (zsh, zsh-completions, zimfw and prezto)
and 541 more Oh My Zsh files at an earlier commit; its holdout has 26.

`zsh-eval/adios404.py CORPUS_REPO WORKDIR BINARY` reproduces zsherlock's figures above: the
run, the bugs and the labels. `--syntax` adds the syntax figures, and `--overlap
ZSH_EVAL_WORK` adds the overlap, counted from the file lists that `zsh-eval/run.sh` makes.
The figures for adios-404's branch and for ShellCheck are read from their repository.

## Known limitations

- False alarms remain. Typical ones: variables that another file sets or reads, since each file is
  checked on its own, and names that are put together or evaluated in ways that the rules don't
  know.
- Not reported in zsh: a single-quoted `$HOME` path in an ordinary variable
  (`backup_dir='$HOME/backups'`) or as an argument of a function (`f '$HOME/x'`), since both are
  mostly code for later, completion candidates split at spaces (`compadd $(…)`),
  options left on their own line after a missing backslash (SC2215), options set through
  `eval`, function-local `emulate -L sh`, and a command substitution used directly in `[ ]`
  that may be empty (`[ $(cmd) = x ]`), since most such commands always print something.
- SC2086 still fires in zsh when only `KSH_ARRAYS` is set, and SC1001 is never reported
  for `\=` and `\^` in zsh.
- Some messages still use ShellCheck's name, for example SC1071 and the `-x` hint of SC1091.
  They keep ShellCheck's wording so that bash and sh output stays the same as ShellCheck's.

## Contributing

Reports about zsh scripts and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md)
for how to report a problem, how changes are tested and measured, and how they are reviewed.

## Credits

- ShellCheck is written by Vidar Holen and a long list of contributors.
- The zsh support was started by Aditya Merchant ([adios-404](https://github.com/adios-404))
  in their ShellCheck fork ([adios-404/shellcheck](https://github.com/adios-404/shellcheck));
  their commits keep their authorship. They have said they will take their work upstream
  themselves ([koalaman/shellcheck#809](https://github.com/koalaman/shellcheck/issues/809)).
  zsherlock is a separate project and is not affiliated with or endorsed by them. Checking
  the parser against `zsh -n` on zsh's own tests was done first by adios-404, and the corpus
  and the 46-bug list above are theirs.
- zsherlock continues that work: parse fixes, more rules against false alarms (their branch
  started them), an adversarial review of those rules, speed-ups, the release builds and the
  measurements in `zsh-eval/`.
- zsherlock is made by a team of four. barbarkaragul-oss leads it: sets the goals, decides,
  and approves every change. Three AI models write and check each other's work:
  - Claude (Anthropic) wrote most of zsherlock's code changes, its measurement scripts and
    its documentation.
  - Codex (OpenAI) labelled the samples behind the false-alarm figures without seeing
    Claude's labels, reviewed the false-alarm rules adversarially and the speed-ups twice,
    and reviewed this release twice. Most fixes in the release come from those reviews, and
    Codex wrote the release job's checks on the files it uploads and its safe re-runs.
  - Gemini Code Assist (Google) reviews the changes on GitHub. Its review of the speed
    measurement found a leaked file descriptor (fixed in `85fbb4e`), and its review of this
    release found two more problems.

## License

GNU General Public License, version 3 or later, like ShellCheck. See [LICENSE](LICENSE).
