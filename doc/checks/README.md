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
