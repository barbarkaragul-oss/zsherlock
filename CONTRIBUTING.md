# Contributing to zsherlock

Thank you for helping. zsherlock is ShellCheck with zsh support, made by a small team:
barbarkaragul-oss leads it and approves every change, and three AI models (Claude, Codex and
Gemini Code Assist) write and review. Contributions from anyone are welcome.

## Reporting a problem

Use the issue templates. The most useful report has:
- the smallest script that shows the problem;
- what zsherlock says;
- what zsh itself does: `zsh -n script` for syntax, or a short `zsh -f -c '...'` run for
  behaviour.

zsherlock gives bash, sh, dash and ksh scripts the same output as ShellCheck. A problem that
also shows up for bash or sh belongs to ShellCheck: please report it at
<https://github.com/koalaman/shellcheck/issues>.

## Changing the code

For anything larger than a small fix, open an issue first, so that we can agree on the approach.

- **Build and test** with [cabal](https://www.haskell.org/cabal/) (GHC 8.0 or newer):

      cabal build exe:zsherlock
      cabal test

- **Tests.** Add tests in ShellCheck's `prop_` style for each change. Include a test that the
  same input still behaves as before in bash.
- **zsh syntax.** zsh itself is the judge. Code that `zsh -n` accepts must parse, and code
  that it rejects should not parse quietly. Say which zsh version you checked.
- **Measure.** Measure the change with `zsh-eval/run.sh` (see [zsh-eval/README.md](zsh-eval/README.md);
  it needs Docker). The run compares its numbers with `zsh-eval/baseline.json`. If your change
  moves a number on purpose, update `baseline.json` in the same pull request and say why.
- **bash, sh, dash and ksh.** Their output must stay the same as ShellCheck's.
  `zsh-eval/run.sh` checks this on 9,221 scripts.

## Pull requests

- Open the pull request against `main`. CI tests it on six GHC versions, builds it for seven
  platforms, and runs the packaged programs on Linux (x86_64, aarch64), macOS and Windows
  (`test/programtest`).
- Gemini Code Assist reviews pull requests on GitHub, and Codex reviews larger changes. The
  maintainer approves the merge. Nobody approves their own change.
- Findings are checked with a test, a measurement or `zsh -n`. A finding that is not applied
  gets a reply that says why.
- Say if an AI tool helped you. Everyone who took part in a commit is named in it, with a
  `Co-authored-by:` trailer, the form GitHub documents (GitHub reads it in any letter case).

## Releases

A `vX.Y.Z` tag makes CI build and test everything again. CI tries every expected archive
on the platforms with native runners before drafting a GitHub release. The draft has
archives for seven platforms, checked file by file. The maintainer publishes it.

## License

zsherlock is under the GNU General Public License, version 3 or later, like ShellCheck. By
contributing, you agree that your contribution is under the same license.
