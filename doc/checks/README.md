# zsherlock's own codes

[ShellCheck's wiki](https://www.shellcheck.net/wiki/) documents the inherited warning codes.
zsherlock documents its own codes here and links to these pages in terminal diagnostics.

| Code | Level | Summary |
|------|-------|---------|
| [SC1900](SC1900.md) | error | zsh doesn't allow 'time' after an assignment. Move it first, as in 'time VAR=value cmd'. |
| [SC4001](SC4001.md) | warning | This runs as a subshell, not as a new case item. Did you forget ;; before it? |
| [SC4002](SC4002.md) | warning | A grouped glob looks like a builtin count or status. Use an arithmetic expansion to pass the number. |

They can be turned off like any other code, for example with `# shellcheck disable=SC4001`
or `--exclude=SC4001`.
