---
name: Bug report
about: A wrong warning, a missed problem, a script zsherlock cannot parse, or a crash
title: ''
labels: ''
assignees: ''

---

#### What kind of problem is it?

- [ ] A false alarm: a warning on code that is right
- [ ] A missed problem: no warning on code that is wrong
- [ ] A parse error on a script that zsh accepts (`zsh -n script` prints nothing)
- [ ] A crash, or something else

#### Versions

- `zsherlock --version`, the first two lines:
- `zsh --version`, if the script is for zsh:
- The rule, if any (for example SC2086):

#### The script, as small as you can make it

```zsh
#!/bin/zsh
your script here
```

How you ran zsherlock (for example `zsherlock -s zsh script`):

#### What zsherlock says



#### What you expected, and why

For zsh, a short `zsh -f -c '...'` run that shows what zsh really does helps a lot.

#### Is it about zsh?

- [ ] It happens only for zsh: `-s zsh`, a zsh `#!` line, a `.zsh` file or a `#compdef` function
- [ ] It also happens for bash or sh scripts. zsherlock gives those the same output as ShellCheck,
      so it is probably a ShellCheck issue: please look at https://github.com/koalaman/shellcheck/issues first.
