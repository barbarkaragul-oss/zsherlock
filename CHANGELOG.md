## zsherlock v1.2.0
Two changes from a blind reading of 20 corpus files by Claude, Codex and Gemini: all
three found the bug behind SC4006 and the SC2164 false alarms. Written by Claude; two
reviews by Codex found cases where it was too broad, which Claude fixed.

SC4007 comes from a test of human-fixed bugs: Claude and Codex, reading files from before
the fix, both missed this one. The three other fixes are false alarms found by running
zsherlock on the test inputs of adios-404's zsh branch (b80de75), checked against zsh 5.9.
Written by Claude.

### Added
- SC4006 (zsh): report `A="${B=default}"` where `A` and `B` have three or more
  `_`-separated parts and differ in one, as in spaceship-prompt's `SPACESHIP_PERL_ASYNC="${SPACESHIP_PHP_ASYNC=true}"`,
  which sets the default of the wrong variable.
- SC4007 (zsh): with `extendedglob`, report `X#` or `X##` at the far end of a
  `${var#pattern}` or `${var%pattern}` pattern, as in `${(M)v#[^.]##.[^.]##}`, which
  reads 3.12 as 3.1 because `#` takes the shortest match. Codex's review found cases
  where it was too broad, which Claude fixed.

### Fixed
- zsh: no SC2164 in the simple, common cases where `err_return` is on at the `cd`, so a
  failing `cd` returns from the function or ends the script: an earlier command in the
  blocks around the `cd` turns it on, as `setopt err_return` or
  `emulate -L zsh -o err_return` do, or, for a function defined at the script's top level,
  a top-level command before the definition. The rule is strict on purpose. SC2164 stays
  when anything in the script might turn the option off: `emulate`, `eval`, `unsetopt`, a
  setopt-like command with an argument zsherlock can't read, `$options`, an alias or a
  function named like one of these. Commands before the one that turns it on, and
  functions that keep their options local and call none of the script's functions, don't
  count. SC2164 also stays when the `cd`'s status is tested or doesn't reach the shell: in
  a condition, after `!`, in `&&` or `||`, in a pipeline of several commands, in the
  background, a coprocess or a substitution. This removes 11 SC2164 warnings on the zsh
  corpora.
- zsh: no SC4005 for a bare `nocorrect` where zsh accepts it: before `)` or a case
  terminator (`;;`, `;&`, `;|`), as in `( nocorrect )`, as the condition of `if`, `elif`,
  `while` or `until`, as in `if nocorrect; then`, and at the end of a backtick
  substitution.
- zsh: no SC2035 after `exec noglob`, which turns globbing off too. SC2035 now reports
  a glob inside a command substitution under `noglob`, as in `noglob echo $(rm *)`,
  where globbing is on again.
- zsh: no SC2283 for `=cmd` (the path of `cmd`) after a command path or a command often
  given a program's path, such as `ldd`, `vim` or `strace`, as in `/usr/bin/file =ls`.
  SC2283 now reports `=1` and other all-digit names, which are rarely command names:
  zsh then stops with `1 not found`.

## zsherlock v1.1.0
zsh parse errors found by zsh-syntax-highlighting's test inputs and adios-404's zsh
branch (b80de75), checked against zsh 5.9. Written by Claude; Codex's review found
false alarms and misses, which Codex fixed. Gemini Code Assist's review on the pull
request found two more, fixed with its suggested code.

### Added
- SC4004 (zsh): report `(`, `((`, `{`, `[[` or a reserved word such as `if` in command
  position after an assignment, as in `foo=bar [[ -n x ]]`, which zsh refuses to parse.
- SC4005 (zsh): report `nocorrect` before anything but a simple command, or with nothing
  after it.
- SC2325 now covers zsh: `! ! cmd` is a parse error there. `! !x` and `!! cmd` are not.

### Fixed
- zsh: a reserved word that closes a block, such as `fi` or `done`, ends the command after
  an assignment or redirection, so `if x; then y=1 fi`, `foreach i (a) v=1 end` and
  `{ if x; then v=1 fi}` parse as zsh does.
- zsh: no SC2283 for `=cmd` after `:`, `command`, `env`, `nice`, `nohup` or `nocorrect`,
  as in `: =ls`, where zsh expands `=ls` to the path of `ls`. Names with `+`, such as
  `=g++`, count too.

With these, zsherlock agrees with `zsh -f -n` on 277 of the 287 zsh-syntax-highlighting
inputs (274 with v1.0.1), and its output on the zsh corpora is unchanged.

## zsherlock v1.0.1
One new zsh check, SC4003. Written by Claude; Codex's review found two false
alarms and two misses, which Codex fixed; reviewed by Gemini Code Assist.

### Added
- SC4003 (zsh): report a bare `!` in command position after a pipe, assignment, or
  redirection. Use `ls | { ! grep x; }` to negate one stage. The initial implementation
  agreed with `zsh -f -n` on 274 of 287 zsh-syntax-highlighting inputs (270 with v1.0.0)
  and reported no SC4003 in the zsh corpora.

## zsherlock v1.0.0
The first release whose false alarms were measured under 10% on zsh code that
nobody had read: projects chosen by a fixed rule, with 200 random warnings
labelled by Claude and Codex without seeing each other's labels. Built on
ShellCheck v0.12.0, with the same bash and sh output on 9,218 of 9,221 files.
Written by Claude and Codex, reviewed by each other and by Gemini Code
Assist, with the maintainer's approval at each step.

False alarms among the 200 warnings of each fresh set:
- Set I, the 39 projects left, with this release: 4.0% (8 of 200) by the
  labels of each, 95% interval 2.0-7.7%. All 8 come from two projects
- The sets before it, each with the analyzer of its day and then used to
  find the fixes below: E 14.5%, F 7.0%, G 10.6%, H 14.5%

### Changed
- Built on ShellCheck v0.12.0 (`434aefb`) instead of `29055e4`. Since then,
  ShellCheck gives SC2337 for `grep -q`, `-m` or `-L` in a pipeline under
  pipefail only when the exit code matters (errexit, or the pipeline is a
  condition), with a new message, and parses `[ '!' = "$x" ]` as a comparison.
  For zsh, SC2337 asks zsherlock's own reading of the options in effect there
- With every optional check on, the bash/sh output matches ShellCheck v0.12.0
  on 9,218 of 9,221 files; the other 3 list zsh among the supported shells in
  SC1008. About 35% less wall time than ShellCheck v0.12.0 on the fixed sample
  of 1,500 bash/sh scripts, using the median of three runs

### Fixed
- zsh: an array named in the last field of a table row, as in
  `'general:General options:general_opts'`, no longer gets SC2034 when a
  `for` loop takes the rows from that literal array and reads the field with
  `${(P)${row##*:}}`, or through a name set from `${row##*:}` in the
  statement just before, by a plain assignment or by a `local`, `typeset`,
  `private` or `declare` with no flags and that one assignment
- zsh: a variable read in the code of an `e` glob qualifier, as in
  `*(Ne['_is $dir'])`, no longer gets SC2034: zsh runs that code when the
  glob expands. Not under `noglob`; with bare glob qualifiers off only the
  explicit `(#qe...)` form counts, and only with `extended_glob`
- zsh: a command that is only `>&1` or `>&2` no longer gets SC2188 when the
  file leaves the null command alone: zsh then runs `cat`, which copies
  stdin. With `sh_nullcmd`, `emulate sh` or a changed `NULLCMD`, SC2188 still
  applies
- zsh: `${(z)name}` no longer gets SC2089 and SC2090 when an outer `(Q)`
  removes the quotes that `(z)` keeps in each word, as in
  `${(@Q)${(z)name}}`, or in the idiom `${$(${(z)cmd} file):Q}` with
  `cmd="stat -c '%Z'"`, where `:Q` directly modifies that one substitution
- zsh: an expansion with a `(q)`, `(qq)`, `(qqq)` or `(q-)` flag that is a
  whole word of ssh's command after a simple literal prefix, as in
  `ssh host cmd "${(q)@}"`, no longer
  gets SC2029: it is quoted for the remote shell on purpose
- zsh: a bare `name=()` or `name+=(...)` no longer counts as a sign that
  `name` is an indexed array, since zsh keeps an associative array's type
  through both. So `h=(); h[$line]=1` no longer gets SC2004 when nothing else
  in the file shows that `h` is indexed (it may be declared with `typeset -A`
  elsewhere, and there `h[line]` is another key). The same evidence decides
  whether a subscript is a key or reads a variable for SC2154 and SC2034.
  `typeset -a`, `local -a h=()`, a bare `h=()` right after `unset h` (for the
  uses that follow it in the same list), and other whole assignments still
  count, the last ones as a heuristic
- zsh: a variable read in a single-quoted piece that is copied into a prompt,
  as in `main='${smiley} >'` and `PROMPT=$(printf '%s' "$main")`, no longer
  gets SC2034: zsh expands `$smiley` each time it shows the prompt. Only when
  PROMPT_SUBST is on (set in the file, or a file without #! that inherits it),
  the piece is set before the prompt in the same list, with no `eval`,
  `source`, call of the file's own functions or `read` into a computed name in
  between, the prompt copies it plainly (`"$main"`, or as the string of a
  `printf` field like `%s`, `%-20s` or `%*s`, whose `*` takes its own width
  argument), and nothing later replaces or unsets the prompt or the names.
  One hop only
- zsh: a command substitution in the word of a here-string, as in
  `sed 's/x//' <<< $(cmd)`, no longer gets SC2046: zsh neither splits nor
  globs that word, even with `shwordsplit` or `globsubst` on or under
  `emulate sh` or `ksh`
- zsh: `$(echo $x)` that is a whole word in a list of words (the arguments of a
  command, an array, `for` or `select`) no longer gets SC2116 when `$x` is a
  plain string: native zsh splits the output of the command substitution but
  not `$x`, so there the echo is what splits it. A name that is ever set to an
  array, `${=x}` and other expansions, quoted output, here-strings,
  redirections, assignments, files or functions that turn on `shwordsplit` or
  emulate sh, and a literal value that was just set with an IFS that doesn't
  split it still get it
- zsh: a command whose name starts with a dash no longer gets SC2215 when the
  file defines a function or an alias by that name, like antigen's
  `--plugin-git`, unless the statement before removed it with `unfunction` or
  `unset -f`, or when the name is built as `-prefix-$var-suffix` and the file
  defines a function or an alias with that prefix and suffix, like
  `-antigen-$ext-execute`
- zsh: `zstat -H`, `builtin stat -H` and `zparseopts -A` fill associative
  arrays, so in a simple command or `(( ))` right after them in the same list
  of statements the subscripts of that name are keys:
  `zstat -H st file; print $(( st[mode] & 077 ))` no longer reads a variable
  `mode` (SC2154). A name that the file sets as a whole, a command that the
  file redefines and a bare `stat`, which may be the system's, don't count
- zsh: `printf "$@"` or `printf "${argv[@]}"` alone, in a function of a file
  that doesn't set `argv`, forwards its caller's format and operands, and no
  longer gets SC2059. Neither does a format with variables that hold literal
  terminal escapes, like `RED="\e[31m"`, when they are set right before the
  printf, or when every write of them that the file shows is a plain
  assignment of such a value, alone in its statement, earlier at the top level
  of the same script. A temporary assignment on a call, an append or an
  element assignment of the name keeps the warning, and so do `"$*"` and a
  value with `%` or from `$'...'`
- zsh: going by the wording, a quoted `~/` is text, not a path (SC2088), in an
  assertion like `assert_eq` whose message says that it prints or displays `~`,
  and in `echo`, `print` or `printf` text that says ` is deprecated` and isn't
  captured or redirected
- zsh: `_message` text that says "$NAME env var" or "environment variable
  $NAME", like `_message 'uses $REVIEW_BASE env var'`, names an environment
  variable for the user, not an expansion (SC2016)

- zsh: a global that an autoload-style file (one that ends by calling the
  function of its own name with `"$@"`) declares with `typeset -g` is no longer
  reported as unused (SC2034), since the files that read it are elsewhere. A
  file that unsets the name or runs `eval`, and a declaration in a subshell or
  an anonymous function, still get it
- zsh: `read -c` and `read -l` (also `-Ac`, `-cn` and `-ln`) take the words or
  the line being completed, which `-r` doesn't change, and no longer get
  SC2162. `read -z` still does, and so does a read whose options come from an
  expansion that zsherlock can't resolve
- zsh: `ret` in a vcs_info hook function (`+vi-*`) is read back by vcs_info and
  no longer gets SC2034, unless the hook unsets it or the file calls the hook
  itself
- zsh: in a file that turns on `shwordsplit` or `globsubst`, an unquoted whole
  array `$list` gets SC2068 with `"${list[@]}"` instead of SC2086, whose
  `"$list"` would join its elements
- zsh: a name with an underscore in front, like `_LABEL`, is no longer taken
  for a misspelling of `LABEL`, so SC2034 counts `LABEL` as a global for other
  files again

## zsherlock v0.4.0
zsherlock as a GitHub Action and as a pre-commit hook, with signed build
provenance for each release archive, and fixes for the causes of false alarms
that a new set of 40 zsh projects showed (set C, chosen by the same rule as
halves A and B, and labelled by Claude and Codex without seeing each other's
labels). bash and sh output is the same as before. Written by Claude and
Codex, reviewed by each other and by Gemini Code Assist, with the maintainer's
approval at each step.

False alarms among 200 random warnings, on projects that nobody had read when
the rules were written:
- Set C, with v0.3.0: 19.5% by the labels of each, and 21.0% once the 8
  warnings that only one of them labelled false were settled by reading the
  code. With these fixes 17.3% of the 191 left, but set C was read to find them
- Set D, 26 projects chosen by the same rule after these fixes: 4.0% by
  Claude's labels and 4.5% by Codex's, the same as with v0.3.0. One project
  gives 124 of the 200 warnings; without it, 7.9%
- Both sets, for v0.3.0: 12.5% (50 of 400). Half B of the independent corpus
  stays closed until v1.0

### Added
- The release workflow signs a build provenance attestation for each binary
  archive that it builds.
  `gh attestation verify FILE -R barbarkaragul-oss/zsherlock --signer-workflow
  barbarkaragul-oss/zsherlock/.github/workflows/build.yml --source-ref
  refs/tags/TAG` checks that the file was built by the release workflow for
  that tag (README, Install)
- A GitHub Action: `uses: barbarkaragul-oss/zsherlock@v0.4.0` downloads that
  release, checks its SHA-512 sum and its build provenance, and runs it on the
  files of the repository that zsherlock checks as zsh, with the warnings as
  annotations (README, In a GitHub workflow)
- A pre-commit hook, `id: zsherlock`: it runs the zsherlock on `PATH` on the
  files that zsherlock checks as zsh, chosen as the GitHub Action chooses them.
  Its `args` are zsherlock's options and then `--` (README, With pre-commit)
- doc/editors.md: how to run zsherlock from VS Code's ShellCheck extension, ALE,
  nvim-lint, Flycheck and Emacs's Flymake, checked against their sources

### Fixed
- zsh: an option that a function turns on after `setopt local_options` or
  `emulate -L` holds only in that function and in the functions of the file
  that it calls (unless they start with `emulate`). errexit, pipefail and
  allexport set there no longer count for the whole file: SC2337 (grep -q
  under pipefail) and SC2251 are no longer given elsewhere, and SC2164,
  SC2103 and SC2034 are no longer kept back elsewhere. Where the function can
  let them out, with an `unsetopt local_options` after them or a `return`
  before a late `setopt local_options`, and in a function defined inside it,
  they still count for the whole file
- zsh: `builtin emulate` and `builtin setopt` change the options like
  `emulate` and `setopt` do, as in `builtin emulate -L zsh -o extendedglob`.
  `command setopt` counts only where POSIX_BUILTINS may be on: elsewhere zsh
  looks for an external command. A newly recognized command like `builtin
  set -e` keeps SC2164, SC2103, SC2312 or SC2034 back only after it ran
- zsh: a `cd` right before `return` or `exit`, with no status or with `$?`, in
  an `if` or a loop no longer gets SC2164 when its status is the one passed
  on: alone, with redirections, or last in an `&&` or `||` list, but not in a
  pipeline or in the background. Nothing runs in the wrong directory, as
  ShellCheck already allows at the end of a function
- zsh: a `case` that opens with `{` can end with `esac`, as zsh allows (SC1010)
- zsh: `printf` reads the arguments of numeric conversions like `%d` as
  arithmetic, so `printf '%d;%d' r g` uses `r` and `g` (SC2034), up to an
  argument that can vanish or become several words, or a `%b` that can stop
  the output. A `printf` function of the file is no builtin
- zsh: an assignment to a variable declared before it on the same path with
  `integer` or `float`, or with `typeset -i`, `-F` or `-E`, is arithmetic, so
  in `n=a?1:2` the `?` is no glob (SC2125), unless an `unset`, `eval`,
  `source` or a call of a function of the file comes in between
- zsh: in `[[ ]]`, `${name[@]:0:4}` of a local that was just set to a string,
  as in `local tag=$(cmd)`, is that one string (SC2199)
- zsh: a global alias that starts with an operator, like `alias -g A2='| awk
  "{print \$2}"'`, is read as code, so its escaped `\$2` is no positional
  parameter (SC2142)
- zsh: `DEFAULT_USER` is a setting that the agnoster and Powerlevel9k/10k
  prompts read, in a script that sets one of them up with `POWERLEVEL9K_*`
  or `ZSH_THEME` (SC2034)
- The release workflow makes its draft through GitHub's API, goes on with the
  release that the API returns, and keeps the draft's ID as an artifact of the
  run before it uploads anything, so that a job that is run again uploads to
  the same draft. Without a kept ID and with no release listed for the tag, it
  makes a draft only if no earlier attempt of the run can have made one. For
  v0.3.0 it stopped with "Could not find the new draft": the list of releases
  left the new draft out, and the release was finished by hand

## zsherlock v0.3.0
Far fewer false alarms in zsh code, and far less memory for all shells: the
first two steps towards v1.0. The rules against false alarms came from three
waves: what was known from the old corpora (written before anyone had read the
new one), then half A of a new corpus, then what was left in all of these.
bash and sh output is the same as before on all 9,221 files. Written by Claude
and Codex, reviewed by each other and by Gemini Code Assist, with the
maintainer's approval at each step.

How much it helps, measured on 79 zsh projects that were chosen by a fixed
rule without reading them, and split into halves A and B:
- Before: of 200 random warnings that v0.2.1 gives on half A, 32.5% were false
  alarms by Claude's labels and 37.5% by Codex's, made without seeing each
  other's (kappa 0.70)
- The first wave, frozen before anyone had read half A: 26.0% and 32.6% of
  those it still gives
- Now 3.9% and 6.2% of those it still gives (129 of the 200). The rules come
  from that half, so these figures are too good. For projects that nobody has
  read, half B decides, which stays closed until v1.0
- The two old samples of 100 warnings, with 33% and 47% false alarms: 4.5% and
  11.1% of those it still gives
- Half A went from 1,263 warnings to 754, and the two old corpora from 5,864 to
  3,510. All warnings that both labelled as real are still given
- adios-404's findings: 40 of 46, as before. Of the 164 warnings that they marked
  as false alarms on their own corpus, 146 are no longer given (97 with v0.2.1), and
  all 11 that they marked as bugs still are
- zsh's own tests: of the 2,876 chunks that zsh 5.9 accepts, 2,864 get no syntax
  error (2,845 with v0.2.1). The other 12 fail when they run, and the tests check
  that, but for two that adios-404 has fixed for ShellCheck, which we'll take

Less memory and time, for all shells, with the same output on all 9,221 bash
and sh files:
- Peak memory: zinit.zsh 218 MB (1,625 MB with v0.2.1), p10k.zsh 452 MB (1,374 MB),
  acme.sh as bash 631 MB (4,943 MB before). nvm.sh with every optional check takes 413 MB;
  it ran out of 7.5 GB before
- Time: 11% less than v0.2.1 on the main zsh corpus and 31% less on the other
  projects; bash and sh 42% less than ShellCheck `29055e4`

### Changed
- The data flow analysis joins the states of the flows that reach a point only
  for the variables that checks ask about, keeps the range of nodes of each
  token, and updates its sets of dependencies strictly. Written by Claude,
  reviewed by Codex

All of the rest is for zsh only:
- zsh's own syntax: a `!` with no command after it, as in `: && !`; here-document
  end words quoted with `$'..'`; `[</dev/null ]`; and zsh 5.10's `${ cmd }` and
  `${| REPLY=x }`, for which SC2127 warns that zsh 5.9 doesn't have them. Written
  by Claude and Codex
- SC2034 knows names that are passed on: in completion specs and actions, guards
  of `_regex_arguments`, arrays of options, `${a:|b}`, `typeset -T`, arithmetic
  without `$`, code that's kept in quotes for later, globals of files that are read
  into a running shell, and zparseopts maps
- SC2154 knows what's set by eval, wrappers of zstyle, vcs_info and others, and
  takes private names and tables as set by other files, unless the script is
  complete or unset parameters are errors
- SC2016 only reports what's clearly a mistake: text that's shown right away with
  a variable that the script sets, file names, search paths and the environment
- SC2119 and SC2120 know that "$@" may be empty, and functions that
  zle, hooks and the completion system call
- SC2329 knows functions that are called by name; SC2030 and SC2031 know REPLY and
  patterns in subscripts
- SC2046, SC2207: output that's split on purpose
- SC1083: braces that are meant to stay, as in `HEAD@{upstream}`
- SC1007, SC1010, SC1111, SC1112, SC1003, SC1014: zsh's own syntax
- SC1102, SC1105: zsh tells `((` from arithmetic by the parentheses
- The parser reads `{fd}>file`, `$(( $base 255 ))` and `((( x )) && ..)`
- SC2004, SC2015, SC2027, SC2054, SC2063, SC2064, SC2088, SC2089, SC2090, SC2094,
  SC2097, SC2098, SC2100, SC2101, SC2102, SC2104, SC2124, SC2139, SC2140,
  SC2142, SC2145, SC2153, SC2157, SC2181, SC2189, SC2191, SC2199, SC2203,
  SC2209, SC2214, SC2218, SC2269, SC2275, SC2283, SC2296, SC2309, SC2324,
  SC2327, SC2328: smaller things, each with its tests

## zsherlock v0.2.1
Brought up to ShellCheck's master of 30 Nov 2026 (`29055e4`). The merge alone
left the output on zsherlock's two pinned zsh corpora as it was in v0.2.0; a
fix for zsh's options then changes five warnings there. On adios-404's corpus,
the bug count stays at 40 of 46 and the syntax totals are unchanged. With
every optional check on, the bash/sh output matches ShellCheck `29055e4` on
9,218 of 9,221 files. The other 3 list zsh among the supported shells in
SC1008. Written and reviewed by Claude, Codex and Gemini Code Assist, with
the maintainer's approval at each step.

### Added
- CI runs the packaged programs before a release can be drafted: on Linux
  (x86_64, aarch64), macOS (x86_64, aarch64) and Windows (x86_64).
  `test/programtest` checks the archive's checksum, unpacks it and compares
  what the program prints for small scripts. Before, the builders only ran
  `--version` (under QEMU or Wine where needed), and the macOS programs did
  not run anywhere
- README: the programs lack certificate-based signatures, and what that
  means on Windows and macOS

### Changed
- Built on ShellCheck `29055e4` instead of `400706c`. Since then, ShellCheck:
  - requires the option name as well as the enabling flag when checking
    `set -o` and `shopt -s` for SC2311 and related checks
  - reports SC2320 for `printf` too and skips `echo` and `printf` commands
    with explicit redirections
  - limits the first-argument look-ahead to `builtin`, avoiding repeated
    parses at each level of ordinary nested command substitutions
    (adios-404's fix)
- About 38% less wall time than ShellCheck `29055e4` on a fixed sample of
  1,500 bash/sh scripts, using the median of three runs

### Fixed
- zsh: errexit, pipefail, allexport and noglob are recognized in zsh's own
  forms, such as `setopt PIPE_FAIL`, `unsetopt GLOB` or `emulate -L zsh -o
  ERR_EXIT`, and `#!/bin/zsh -f` no longer counts as noglob, which is `-F` in
  zsh. On the two zsh corpora this gives four new warnings (SC2034 twice,
  SC2035 and SC2337), all of them right, and drops one SC2034 on a variable
  for tests. Written by Codex

## zsherlock v0.2.0
zsherlock's first own zsh checks, for code that zsh accepts but that does the
wrong thing. They were written for three bugs on adios-404's list that no tool
caught before, so on adios-404's corpus zsherlock now points at 40 of their 46
bugs instead of 37; since they were written after reading that list, 37 stays
the independent figure. The bash/sh output is unchanged on 9,221 files. Written
and reviewed by the team: Claude, Codex and Gemini Code Assist, with the
maintainer's approval at each step.

### Added
- zsherlock's own zsh checks, from SC4001 up, a range ShellCheck does not use:
  - SC4001: a missing case separator can turn a parenthesized pattern into
    a subshell (adios-404's bug #23)
  - SC4002: a grouped glob appears where a `shift` count or a `return` or
    `exit` status is expected. The fix adds `$` when the replacement passes
    arithmetic validation and contains no `*`, `/`, or `%`
    (adios-404's bug #31)
- zsh: SC2086 (info) for a potentially empty unquoted parameter in `[ ]`.
  zsh drops the empty expansion, so `[ $a != $b ]` can fail when `$a` is
  empty (adios-404's bug #37). Native-zsh data-flow analysis now tracks
  whether a value can be empty and recognizes `integer` and `float`
  declarations. Written by Codex
- `doc/checks/`: terminal diagnostics link to zsherlock's pages for SC1900,
  SC4001, and SC4002
- `zsh-eval/adios404.py` counts, apart from adios-404's own codes, the bugs in
  their list that zsherlock's own checks were written for
- `CONTRIBUTING.md`: how to report a problem, how changes are tested,
  measured and reviewed, and how contributors are named
- Issue templates for zsherlock: a bug report and a feature request that
  ask for the zsh version and what zsh itself does, and links to ShellCheck
  for warnings' meanings and for bash/sh problems

### Fixed
- zsh: SC2324 recognizes variables declared with `integer` when checking
  `n+=1`. This removes 17 false alarms in zinit
- The release job looks again for up to half a minute when a new draft
  release does not show in GitHub's list at once; the first run of v0.1.0
  stopped there

## zsherlock v0.1.0
The first release of zsherlock, an unofficial fork of ShellCheck with zsh
support. It is built on ShellCheck's master branch after 0.11.0 (`400706c`,
the "Git" section below) and on adios-404's zsh branch.

### Added
- zsh support, as listed in the "Git" section below, from adios-404's zsh branch
- zsh: `end[x]=1` in a loop, `[[ $x == \] ]]`, an `if` with no `then` before an
  enclosing `fi`/`done`/`}` (SC1049) and `a=1 time make` (new SC1900) are read
  the way zsh reads them
- zsh rules against false alarms in completion functions, Oh My Zsh themes,
  powerlevel10k and spaceship settings, glob qualifiers, joins, integer
  parameters and deferred code in single quotes
- `zsh-eval/`: one command that measures parsing, warnings, bash/sh output
  against upstream, `zsh -n` on zsh's own tests, and speed side by side
- `zsh-eval/adios404.py`: parse stops and comments on adios-404's pinned corpus
  next to their published numbers, their 46 real bugs, their hand labels, with
  `--syntax` their syntax snippets and their split of zsh's own tests, and with
  `--overlap` how many of their files are in zsherlock's corpora
- Release builds: a `vX.Y.Z` tag builds and tests everything and drafts a
  GitHub release with archives for 7 platforms, checked file by file, which is
  then published by hand

### Changed
- The program is called `zsherlock`. `--version` names it, and its `version:`
  line keeps the ShellCheck version so that editor plugins keep working
- About 40% less time than ShellCheck on bash/sh scripts, and the speed-ups do
  not change the output: the data-flow states are computed only when a check asks for them,
  the "did you mean" hint of SC2153/SC2154 skips names that cannot match, the
  runtime clock is off, and GHC specialises the library for the program

## Git
### Added

### Changed

### Fixed

### Added


## v0.12.0 - 2026-12-02
### Added
- Add `--files-from` option to read input files from a file
- Add `--extended-analysis=local` directive/flag to run dataflow analysis
  on the current script only, without considering any `source`d includes.
- `--list-optional` now lists the SC error code for optional checks
- Support EditorConfig `shellcheck.*` keys
- SC2336: Suggest `cp -R` over implementation specific `cp -r`
- SC2337: Warn about `grep -q` in pipelines under pipefail
- SC2338: Optionally suggest `[[ x == y ]]` over `[[ x = y ]]`
  (bash `require-double-equals`)
- SC2339/SC2340/SC2341/SC3426: Improved exit/return validation across shells
- Support zsh: `#!/bin/zsh`, `--shell=zsh`, `.zsh` and zsh startup files,
  and `#compdef`/`#autoload` functions are checked instead of refused with
  SC1071. zsh syntax (anonymous functions, alternate forms of loops and
  `if`, `always`, `repeat`, glob qualifiers and flags, unbraced `$a[1]`
  and `$x:t`, ...) is parsed, zsh's variables and assigning builtins are
  known, and checks that don't apply to zsh's expansion rules are off

### Changed
- SC2024/SC2232: sudo redirection/builtin now also apply to doas and run0
- SC2114/SC2115: Unintentional `rm` warning now also triggers on globs like
  `rm /bin/*$empty*` and non-canonical paths like `rm -rf /home/foo/$empty/..`
- SC2236/SC2237: warning for negated -n/-z in `[ ]` now also triggers for `test`
- SC2312: `cmd || echo ..` is now considered handling failure
- SC3040: Support `pipefail` as specified in POSIX.1-2024

### Fixed
- `|&` now parses correctly as coprocess separator it Ksh
- Malformed shebangs retain warnings, but are no longer counted as shebangs
- `json1` output no longer contains duplicates instances of warnings
- SC1072 about an invalid `disable=` value now names the value instead
  of a missing `=`
- SC2031: No longer warns that assignments to `_` may be lost in a subshell
- SC2034: Unused variables no longer warn when `allexport` is enabled
- SC2035: Unprotected globs no longer warn when `noglob` is enabled
- SC2064: readonly variables no longer warn about expanding in `trap`
- SC2147: Check for tilde in $PATH now also triggers for declare/local/export
- SC2164: Status of `cd` is considered handled when returned from a function
- SC2178: Overwriting built-in bash arrays no longer warns in non-bash shells
- SC2185: `find -files0-from` no longer triggers check about missing path
- SC2218: Won't trigger on `bats` tests invoking functions defined later
- SC2317: No longer reports commands as unreachable when a `case` catch-all
  is followed by `;;&` and a non-default final clause
- SC3001: busybox sh now considered to support `<(process substitution)`

### Removed
- SC3003: removed since ANSI C string is specified in POSIX.1-2024


## v0.11.0 - 2025-08-03
### Added
- SC2327/SC2328: Warn about capturing the output of redirected commands.
- SC2329: Warn when (non-escaping) functions are never invoked.
- SC2330: Warn about unsupported glob matches with [[ .. ]] in BusyBox.
- SC2331: Suggest using standard -e instead of unary -a in tests.
- SC2332: Warn about `[ ! -o opt ]` being unconditionally true in Bash.
- SC3062: Warn about bashism `[ -o opt ]`.
- Optional `avoid-negated-conditions`: suggest replacing `[ ! a -eq b ]`
  with `[ a -ne b ]`, and similar for -ge/-lt/=/!=/etc (SC2335).
- Precompiled binaries for Linux riscv64 (linux.riscv64)

### Changed
- SC2002 about Useless Use Of Cat is now disabled by default. It can be
  re-enabled with `--enable=useless-use-of-cat` or equivalent directive.
- SC2236/SC2237 about replacing `[ ! -n .. ]` with `[ -z ]` and vice versa
  is now optional under `avoid-negated-conditions`.
- SC2015 about `A && B || C` no longer triggers when B is a test command.
- SC3012: Do not warn about `\<` and `\>` in test/[] as specified in POSIX.1-2024
- Diff output now uses / as path separator on Windows

### Fixed
- SC2218 about function use-before-define is now more accurate.
- SC2317 about unreachable commands is now less spammy for nested ones.
- SC2292, optional suggestion for [[ ]], now triggers for Busybox.
- Updates for Bash 5.3, including `${| cmd; }` and `source -p`

### Removed
- SC3013: removed since the operators `-ot/-nt/-ef` are specified in POSIX.1-2024


## v0.10.0 - 2024-03-07
### Added
- Precompiled binaries for macOS ARM64 (darwin.aarch64)
- Added support for busybox sh
- Added flag --rcfile to specify an rc file by name.
- Added `extended-analysis=true` directive to enable/disable dataflow analysis
  (with a corresponding --extended-analysis flag).
- SC2324: Warn when x+=1 appends instead of increments
- SC2325: Warn about multiple `!`s in dash/sh.
- SC2326: Warn about `foo | ! bar` in bash/dash/sh.
- SC3012: Warn about lexicographic-compare bashism in test like in [ ]
- SC3013: Warn bashism `test _ -op/-nt/-ef _` like in [ ]
- SC3014: Warn bashism `test _ == _` like in [ ]
- SC3015: Warn bashism `test _ =~ _` like in [ ]
- SC3016: Warn bashism `test -v _` like in [ ]
- SC3017: Warn bashism `test -a _` like in [ ]

### Fixed
- source statements with here docs now work correctly
- "(Array.!): undefined array element" error should no longer occur


## v0.9.0 - 2022-12-12
### Added
- SC2316: Warn about 'local readonly foo' and similar (thanks, patrickxia!)
- SC2317: Warn about unreachable commands
- SC2318: Warn about backreferences in 'declare x=1 y=$x'
- SC2319/SC2320: Warn when $? refers to echo/printf/[ ]/[[ ]]/test
- SC2321: Suggest removing $((..)) in array[$((idx))]=val
- SC2322: Suggest collapsing double parentheses in arithmetic contexts
- SC2323: Suggest removing wrapping parentheses in a[(x+1)]=val

### Fixed
- SC2086: Now uses DFA to make more accurate predictions about values
- SC2086: No longer warns about values declared as integer with declare -i

### Changed
- ShellCheck now has a Data Flow Analysis engine to make smarter decisions
  based on control flow rather than just syntax. Existing checks will
  gradually start using it, which may cause them to trigger differently
  (but more accurately).
- Values in directives/shellcheckrc can now be quoted with '' or ""


## v0.8.0 - 2021-11-06
### Added
- `disable=all` now conveniently disables all warnings
- `external-sources=true` directive can be added to .shellcheckrc to make
  shellcheck behave as if `-x` was specified.
- Optional `check-extra-masked-returns` for pointing out commands with
  suppressed exit codes (SC2312).
- Optional `require-double-brackets` for recommending \[\[ ]] (SC2292).
- SC2286-SC2288: Warn when command name ends in a symbol like `/.)'"`
- SC2289: Warn when command name contains tabs or linefeeds
- SC2291: Warn about repeated unquoted spaces between words in echo
- SC2292: Suggest [[ over [ in Bash/Ksh scripts (optional)
- SC2293/SC2294: Warn when calling `eval` with arrays
- SC2295: Warn about "${x#$y}" treating $y as a pattern when not quoted
- SC2296-SC2301: Improved warnings for bad parameter expansions
- SC2302/SC2303: Warn about loops over array values when using them as keys
- SC2304-SC2306: Warn about unquoted globs in expr arguments
- SC2307: Warn about insufficient number of arguments to expr
- SC2308: Suggest other approaches for non-standard expr extensions
- SC2313: Warn about `read` with unquoted, array indexed variable

### Fixed
- SC2102 about repetitions in ranges no longer triggers on [[ -v arr[xx] ]]
- SC2155 now recognizes `typeset` and local read-only `declare` statements
- SC2181 now tries to avoid triggering for error handling functions
- SC2290: Warn about misused = in declare & co, which were not caught by SC2270+
- The flag --color=auto no longer outputs color when TERM is "dumb" or unset

### Changed
- SC2048: Warning about $\* now also applies to ${array[\*]}
- SC2181 now only triggers on single condition tests like `[ $? = 0 ]`.
- Quote warnings are now emitted for declaration utilities in sh
- Leading `_` can now be used to suppress warnings about unused variables
- TTY output now includes warning level in text as well as color

### Removed
- SC1004: Literal backslash+linefeed in '' was found to be usually correct


## v0.7.2 - 2021-04-19
### Added
- `disable` directives can now be a range, e.g. `disable=SC3000-SC4000`
- SC1143: Warn about line continuations in comments
- SC2259/SC2260: Warn when redirections override pipes
- SC2261: Warn about multiple competing redirections
- SC2262/SC2263: Warn about aliases declared and used in the same parsing unit
- SC2264: Warn about wrapper functions that blatantly recurse
- SC2265/SC2266: Warn when using & or | with test statements
- SC2267: Warn when using xargs -i instead of -I
- SC2268: Warn about unnecessary x-comparisons like `[ x$var = xval ]`

### Fixed
- SC1072/SC1073 now respond to disable annotations, though ignoring parse errors
  is still purely cosmetic and does not allow ShellCheck to continue.
- Improved error reporting for trailing tokens after ]/]] and compound commands
- `#!/usr/bin/env -S shell` is now handled correctly
- Here docs with \r are now parsed correctly and give better warnings

### Changed
- Assignments are now parsed to spec, without leniency for leading $ or spaces
- POSIX/dash unsupported feature warnings now have individual SC3xxx codes
- SC1090: A leading `$x/` or `$(x)/` is now treated as `./` when locating files
- SC2154: Variables appearing in -z/-n tests are no longer considered unassigned
- SC2270-SC2285: Improved warnings about misused `=`, e.g. `${var}=42`


## v0.7.1 - 2020-04-04
### Fixed
- `-f diff` no longer claims that it found more issues when it didn't
- Known empty variables now correctly trigger SC2086
- ShellCheck should now be compatible with Cabal 3
- SC2154 and all command-specific checks now trigger for builtins
  called with `builtin`

### Added
- SC1136: Warn about unexpected characters after ]/]]
- SC2254: Suggest quoting expansions in case statements
- SC2255: Suggest using `$((..))` in `[ 2*3 -eq 6 ]`
- SC2256: Warn about translated strings that are known variables
- SC2257: Warn about arithmetic mutation in redirections
- SC2258: Warn about trailing commas in for loop elements

### Changed
- SC2230: 'command -v' suggestion is now off by default (-i deprecate-which)
- SC1081: Keywords are now correctly parsed case sensitively, with a warning


## v0.7.0 - 2019-07-28
### Added
- Precompiled binaries for macOS and Linux aarch64
- Preliminary support for fix suggestions
- New `-f diff` unified diff format for auto-fixes
- Files containing Bats tests can now be checked
- Directory wide directives can now be placed in a `.shellcheckrc`
- Optional checks: Use `--list-optional` to show a list of tests,
                   Enable with `-o` flags or `enable=name` directives
- Source paths: Use `-P dir1:dir2` or a `source-path=dir1` directive
                to specify search paths for sourced files.
- json1 format like --format=json but treats tabs as single characters
- Recognize FLAGS variables created by the shflags library.
- Site-specific changes can now be made in Custom.hs for ease of patching
- SC2154: Also warn about unassigned uppercase variables (optional)
- SC2252: Warn about `[ $a != x ] || [ $a != y ]`, similar to SC2055
- SC2251: Inform about ineffectual ! in front of commands
- SC2250: Warn about variable references without braces (optional)
- SC2249: Warn about `case` with missing default case (optional)
- SC2248: Warn about unquoted variables without special chars (optional)
- SC2247: Warn about $"(cmd)" and $"{var}"
- SC2246: Warn if a shebang's interpreter ends with /
- SC2245: Warn that Ksh ignores all but the first glob result in `[`
- SC2243/SC2244: Suggest using explicit -n for `[ $foo ]` (optional)
- SC1135: Suggest not ending double quotes just to make $ literal

### Changed
- If a directive or shebang is not specified, a `.bash/.bats/.dash/.ksh`
  extension will be used to infer the shell type when present.
- Disabling SC2120 on a function now disables SC2119 on call sites

### Fixed
- SC2183 no longer warns about missing printf args for `%()T`

## v0.6.0 - 2018-12-02
### Added
- Command line option --severity/-S for filtering by minimum severity
- Command line option --wiki-link-count/-W for showing wiki links
- SC2152/SC2151: Warn about bad `exit` values like `1234` and `"foo"`
- SC2236/SC2237: Suggest -n/-z instead of ! -z/-n
- SC2238: Warn when redirecting to a known command name, e.g. ls > rm
- SC2239: Warn if the shebang is not an absolute path, e.g. #!bin/sh
- SC2240: Warn when passing additional arguments to dot (.) in sh/dash
- SC1133: Better diagnostics when starting a line with |/||/&&

### Changed
- Most warnings now have useful end positions
- SC1117 about unknown double-quoted escape sequences has been retired

### Fixed
- SC2021 no longer triggers for equivalence classes like `[=e=]`
- SC2221/SC2222 no longer mistriggers on fall-through case branches
- SC2081 about glob matches in `[ .. ]` now also triggers for `!=`
- SC2086 no longer warns about spaces in `$#`
- SC2164 no longer suggests subshells for `cd ..; cmd; cd ..`
- `read -a` is now correctly considered an array assignment
- SC2039 no longer warns about LINENO now that it's POSIX

## v0.5.0 - 2018-05-31
### Added
- SC2233/SC2234/SC2235: Suggest removing or replacing (..) around tests
- SC2232: Warn about invalid arguments to sudo
- SC2231: Suggest quoting expansions in for loop globs
- SC2229: Warn about 'read $var'
- SC2227: Warn about redirections in the middle of 'find' commands
- SC2224/SC2225/SC2226: Warn when using mv/cp/ln without a destination
- SC2223: Quote warning specific to `: ${var=value}`
- SC1131: Warn when using `elseif` or `elsif`
- SC1128: Warn about blanks/comments before shebang
- SC1127: Warn about C-style comments

### Fixed
- Annotations intended for a command's here documents now work
- Escaped characters inside groups in =~ regexes now parse
- Associative arrays are now respected in arithmetic contexts
- SC1087 about `$var[@]` now correctly triggers on any index
- Bad expansions in here documents are no longer ignored
- FD move operations like {fd}>1- now parse correctly

### Changed
- Here docs are now terminated as per spec, rather than by presumed intent
- SC1073: 'else if' is now parsed correctly and not like 'elif'
- SC2163: 'export $name' can now be silenced with 'export ${name?}'
- SC2183: Now warns when printf arg count is not a multiple of format count

## v0.4.7 - 2017-12-08
### Added
- Statically linked binaries for Linux and Windows (see README.md)!
- `-a` flag to also include warnings in `source`d files
- SC2221/SC2222: Warn about overridden case branches
- SC2220: Warn about unhandled error cases in getopt loops
- SC2218: Warn when using functions before they're defined
- SC2216/SC2217: Warn when piping/redirecting to mv/cp and other non-readers
- SC2215: Warn about commands starting with leading dash
- SC2214: Warn about superfluous getopt flags
- SC2213: Warn about unhandled getopt flags
- SC2212: Suggest `false` over `[ ]`
- SC2211: Warn when using a glob as a command name
- SC2210: Warn when redirecting to an integer, e.g. `foo 1>2`
- SC2206/SC2207: Suggest alternatives when using word splitting in arrays
- SC1117: Warn about double quoted, undefined backslash sequences
- SC1113/SC1114/SC1115: Recognized more malformed shebangs

### Fixed
- `[ -v foo ]` no longer warns if `foo` is undefined
- SC2037 is now suppressed by quotes, e.g. `PAGER="cat" man foo`
- Ksh nested array declarations now parse correctly
- Parameter Expansion without colons are now recognized, e.g. `${foo+bar}`
- The `lastpipe` option is now respected with regard to subshell warnings
- `\(` is now respected for grouping in `[`
- Leading `\` is now ignored for commands, to allow alias suppression
- Comments are now allowed after directives to e.g. explain 'disable'


## v0.4.6 - 2017-03-26
### Added
- SC2204/SC2205: Warn about `( -z foo )` and `( foo -eq bar )`
- SC2200/SC2201: Warn about brace expansion in [/[[
- SC2198/SC2199: Warn about arrays in [/[[
- SC2196/SC2197: Warn about deprecated egrep/fgrep
- SC2195: Warn about unmatchable case branches
- SC2194: Warn about constant 'case' statements
- SC2193: Warn about `[[ file.png == *.mp3 ]]` and other unmatchables
- SC2188/SC2189: Warn about redirections without commands
- SC2186: Warn about deprecated `tempfile`
- SC1109: Warn when finding `&amp;`/`&gt;`/`&lt;` unquoted
- SC1108: Warn about missing spaces in `[ var= foo ]`

### Changed
- All files are now read as UTF-8 with lenient latin1 fallback, ignoring locale
- Unicode quotes are no longer considered syntactic quotes
- `ash` scripts will now be checked as `dash` with a warning

### Fixed
- `-c` no longer suggested when using `grep -o | wc`
- Comments and whitespace are now allowed before filewide directives
- Here doc delimiters with esoteric quoting like `foo""` are now handled
- SC2095 about `ssh` in while read loops is now suppressed when using `-n`
- `%(%Y%M%D)T` now recognized as a single formatter in `printf` checks
- `grep -F` now suppresses regex related suggestions
- Command name checks now recognize busybox applet names


## v0.4.5 - 2016-10-21
### Added
- A Docker build (thanks, kpankonen!)
- SC2185: Suggest explicitly adding path for `find`
- SC2184: Warn about unsetting globs (e.g. `unset foo[1]`)
- SC2183: Warn about `printf` with more formatters than variables
- SC2182: Warn about ignored arguments with `printf`
- SC2181: Suggest using command directly instead of `if [ $? -eq 0 ]`
- SC1106: Warn when using `test` operators in `(( 1 -eq 2 ))`

### Changed
- Unrecognized directives now causes a warning rather than parse failure.

### Fixed
- Indices in associative arrays are now parsed correctly
- Missing shebang warning squashed when specifying with a directive
- Ksh multidimensional arrays are now supported
- Variables in substring ${a:x:y} expansions now count as referenced
- SC1102 now also handles ambiguous `$((`
- Using `$(seq ..)` will no longer suggest quoting
- SC2148 (missing shebang) is now suppressed when using shell directives
- `[ a '>' b ]` is now recognized as being correctly escaped


## v0.4.4 - 2016-05-15
### Added
- Haskell Stack support (thanks,  Arguggi!)
- SC2179/SC2178: Warn when assigning/appending strings to arrays
- SC1102: Warn about ambiguous `$(((`
- SC1101: Warn when \\ linebreaks have trailing spaces

### Changed
- Directives directly after the shebang now apply to the entire file

### Fixed
- `{$i..10}` is now flagged similar to `{1..$i}`


## v0.4.3 - 2016-01-13
### Fixed
- Build now works on GHC 7.6.3 as found on Debian Stable/Ubuntu LTS


## v0.4.2 - 2016-01-09
### Added
- First class support for the `dash` shell
- The `--color` flag similar to ls/grep's (thanks, haguenau!)
- SC2174: Warn about unexpected behavior of `mkdir -pm` (thanks, eatnumber1!)
- SC2172: Warn about non-portable use of signal numbers in `trap`
- SC2171: Warn about `]]` without leading `[[`
- SC2168: Warn about `local` outside functions

### Fixed
- Warnings about unchecked `cd` will no longer trigger with `set -e`
- `[ a -nt/-ot/-ef b ]` no longer warns about being constant
- Quoted test operators like `[ foo "<" bar ]` now parse
- Escaped quotes in backticks now parse correctly


## v0.4.1 - 2015-09-05
### Fixed
- Added missing files to Cabal, fixing the build


## v0.4.0 - 2015-09-05
### Added
- Support for following `source`d files
- Support for setting default flags in `SHELLCHECK_OPTS`
- An `--external-sources` flag for following arbitrary `source`d files
- A `source` directive to override the filename to `source`
- SC2166: Suggest using `[ p ] && [ q ]` over `[ p -a q ]`
- SC2165: Warn when nested `for` loops use the same variable name
- SC2164: Warn when using `cd` without checking that it succeeds
- SC2163: Warn about `export $var`
- SC2162: Warn when using `read` without `-r`
- SC2157: Warn about `[ "$var " ]` and similar never-empty string matches

### Fixed
- `cat -vnE file` and similar will no longer flag as UUOC
- Nested trinary operators in `(( ))` now parse correctly
- Ksh `${ ..; }` command expansions now parse


## v0.3.8 - 2015-06-20
### Changed
- ShellCheck's license has changed from AGPLv3 to GPLv3.

### Added
- SC2156: Warn about injecting filenames in `find -exec sh -c "{}" \;`

### Fixed
- Variables and command substitutions in brace expansions are now parsed
- ANSI colors are now disabled on Windows
- Empty scripts now parse


## v0.3.7 - 2015-04-16
### Fixed
- Build now works on GHC 7.10
- Use `regex-tdfa` over `regex-compat` since the latter crashes on OS X.

## v0.3.6 - 2015-03-28
### Added
- SC2155: Warn about masked return values in `export foo=$(exit 1)`
- SC2154: Warn when a lowercase variable is referenced but not assigned
- SC2152/SC2151: Warn about bad `return` values like `1234` and `"foo"`
- SC2150: Warn about `find -exec "shell command" \;`

### Fixed
- `coproc` is now supported
- Trinary operator now recognized in `((..))`

### Removed
- Zsh support has been removed


## v0.3.5 - 2014-11-09
### Added
- SC2148: Warn when not including a shebang
- SC2147: Warn about literal ~ in PATH
- SC1086: Warn about `$` in for loop variables, e.g. `for $i in ..`
- SC1084: Warn when the shebang uses `!#` instead of `#!`

### Fixed
- Empty and comment-only backtick expansions now parse
- Variables used in PS1/PROMPT\_COMMAND/trap now count as referenced
- ShellCheck now skips unreadable files and directories
- `-f gcc` on empty files no longer crashes
- Variables in $".." are now considered quoted
- Warnings about expansions in single quotes now include backticks


## v0.3.4 - 2014-07-08
### Added
- SC2146: Warn about precedence when combining `find -o` with actions
- SC2145: Warn when concatenating arrays and strings

### Fixed
- Case statements now support `;&` and `;;&`
- Indices in array declarations now parse correctly
- `let` expressions now parsed as arithmetic expressions
- Escaping is now respected in here documents

### Changed
- Completely drop Makefile in favor of Cabal (thanks rodrigosetti!)


## v0.3.3 - 2014-05-29
### Added
- SC2144: Warn when using globs in `[/[[`
- SC2143: Suggesting using `grep -q` over `[ "$(.. | grep)" ]`
- SC2142: Warn when referencing positional parameters in aliases
- SC2141: Warn about suspicious IFS assignments like `IFS="\n"`
- SC2140: Warn about bad embedded quotes like `echo "var="value""`
- SC2130: Warn when using `-eq` on strings
- SC2139: Warn about define time expansions in alias definitions
- SC2129: Suggest command grouping over `a >> log; b >> log; c >> log`
- SC2128: Warn when expanding arrays without an index
- SC2126: Suggest `grep -c` over `grep|wc`
- SC2123: Warn about accidentally overriding `$PATH`, e.g. `PATH=/my/dir`
- SC1083: Warn about literal `{/}` outside of quotes
- SC1082: Warn about UTF-8 BOMs

### Fixed
- SC2051 no longer triggers for `{1,$n}`, only `{1..$n}`
- Improved detection of single quoted `sed` variables, e.g. `sed '$s///'`
- Stop warning about single quoted variables in `PS1` and similar
- Support for Zsh short form loops, `=(..)`

### Removed
- SC1000 about unescaped lonely `$`, e.g. `grep "^foo$"`


## v0.3.2 - 2014-03-22
### Added
- SC2121: Warn about trying to `set` variables, e.g. `set var = value`
- SC2120/SC2119: Warn when a function uses `$1..` if none are ever passed
- SC2117: Warn when using `su` in interactive mode, e.g. `su foo; whoami`
- SC2116: Detect useless use of echo, e.g. `for i in $(echo $var)`
- SC2115/SC2114: Detect some catastrophic `rm -r "$empty/"` mistakes
- SC1081: Warn when capitalizing keywords like `While`
- SC1077: Warn when using acute accents instead of backticks

### Fixed
- Shells are now properly recognized in shebangs containing flags
- Stop warning about math on decimals in ksh/zsh
- Stop warning about decimal comparisons with `=`, e.g. `[ $version = 1.2 ]`
- Parsing of `|&`
- `${a[x]}` not counting as a reference of `x`
- `(( x[0] ))` not counting as a reference of `x`


## v0.3.1 - 2014-02-03
### Added
- The `-s` flag to specify shell dialect
- SC2105/SC2104: Warn about `break/continue` outside loops
- SC1076: Detect invalid `[/[[` arithmetic like `[ 1 + 2 = 3 ]`
- SC1075: Suggest using `elif` over `else if`

### Fixed
- Don't warn when comma separating elements in brace expansions
- Improved detection of single quoted `sed` variables, e.g. `sed '$d'`
- Parsing of arithmetic for loops using `{..}` instead of `do..done`
- Don't treat the last pipeline stage as a subshell in ksh/zsh


## v0.3.0 - 2014-01-19
### Added
- A man page (thanks Dridi!)
- GCC compatible error reporting (`shellcheck -f gcc`)
- CheckStyle compatible XML error reporting (`shellcheck -f checkstyle`)
- Error codes for each warning, e.g. SC1234
- Allow disabling warnings with `# shellcheck disable=SC1234`
- Allow disabling warnings with `--exclude`
- SC2103: Suggest using subshells over `cd foo; bar; cd ..`
- SC2102: Warn about duplicates in char ranges, e.g. `[10-15]`
- SC2101: Warn about named classes not inside a char range, e.g. `[:digit:]`
- SC2100/SC2099: Warn about bad math expressions like `i=i+5`
- SC2098/SC2097: Warn about `foo=bar echo $foo`
- SC2095: Warn when using `ssh`/`ffmpeg` in `while read` loops
- Better warnings for missing here doc tokens

### Fixed
- Don't warn when single quoting variables with `ssh/perl/eval`
- `${!var}` is now counted as a variable reference

### Removed
- Suggestions about using parameter expansion over basename
- The `jsoncheck` binary. Use `shellcheck -f json` instead.


## v0.2.0 - 2013-10-27
### Added
- Suggest `./*` instead of `*` when passing globs to commands
- Suggest `pgrep` over `ps | grep`
- Warn about unicode quotes
- Warn about assigned but unused variables
- Inform about client side expansion when using `ssh`

### Fixed
- CLI tool now uses exit codes and stderr canonically
- Parsing of extglobs containing empty patterns
- Parsing of bash style `eval foo=(bar)`
- Parsing of expansions in here documents
- Parsing of function names containing :+-
- Don't warn about `find|xargs` when using `-print0`


## v0.1.0 - 2013-07-23
### Added
- First release
