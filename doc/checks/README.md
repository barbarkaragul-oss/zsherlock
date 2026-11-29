# zsherlock's own codes

zsherlock gives all of ShellCheck's warnings, which are explained on
[ShellCheck's wiki](https://www.shellcheck.net/wiki/). The codes below are zsherlock's own, so
they are explained here instead, and zsherlock's output links here for them. Its own checks
use SC4001 and up, a range ShellCheck does not use.

| Code | Level | Message |
|------|-------|---------|
| [SC1900](SC1900.md) | error | zsh doesn't allow 'time' after an assignment. Move it first, as in 'time VAR=value cmd'. |
| [SC4001](SC4001.md) | warning | This runs as a subshell, not as a new case item. Did you forget ;; before it? |
| [SC4002](SC4002.md) | warning | In zsh, (( )) in an argument is a glob pattern, not arithmetic. Use $(( )) instead. |

They can be turned off like any other code, for example with `# shellcheck disable=SC4001`
or `--exclude=SC4001`.

## SC2086 in zsh

zsh doesn't split an unquoted `$var` into words, so ShellCheck's
[SC2086](https://www.shellcheck.net/wiki/SC2086) is off in zsh unless `SH_WORD_SPLIT` is on.
zsh still drops an unquoted value that is empty, though, and in `[ ]` that changes the test:
with an empty `$a`, `[ $a != $b ]` becomes `[ != x ]`, which zsh rejects. So zsherlock reports
SC2086 there, at info level, with the same fix: double quotes.

It stays quiet when the value can't be empty: `-z`, a count like `$#x`, `$?`, a non-empty
default like `${x:-none}`, an `integer` or `float` variable, zsh's own numeric parameters such
as `$UID` and `$CURRENT`, and a variable whose every assignment has a non-empty part, like
`file=$dir/name`. A command substitution used directly, as in `[ $(cmd) = x ]`, is left
alone too, since most such commands always print something.
