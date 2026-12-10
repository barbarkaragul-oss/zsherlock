# zsherlock's own codes

[ShellCheck's wiki](https://www.shellcheck.net/wiki/) documents the inherited warning codes.
zsherlock documents its own codes here and links to these pages in terminal diagnostics.

| Code | Level | Summary |
|------|-------|---------|
| [SC1900](SC1900.md) | error | zsh doesn't allow 'time' after an assignment. Move it first, as in 'time VAR=value cmd'. |
| [SC4001](SC4001.md) | warning | This runs as a subshell, not as a new case item. Did you forget ;; before it? |
| [SC4002](SC4002.md) | warning | A grouped glob looks like a builtin count or status. Use an arithmetic expansion to pass the number. |
| [SC4003](SC4003.md) | error | A bare `!` in command position after a pipe, assignment, or redirection is a zsh syntax error. Use a group to negate one pipeline stage. |
| [SC4004](SC4004.md) | error | `(`, `((`, `{`, `[[` or a reserved word like `if` after an assignment is a zsh syntax error. Put the assignment inside or on a line of its own. |
| [SC4005](SC4005.md) | error | zsh's `nocorrect` goes only before a simple command, and needs one. |
| [SC4006](SC4006.md) | warning | This sets the default of another variable. Did you mean ${NAME=...} with the assigned name? |

They can be turned off like any other code, for example with `# shellcheck disable=SC4001`
or `--exclude=SC4001`.

## SC2086 in zsh

Native zsh ordinarily leaves an unquoted scalar expansion unsplit. An empty expansion can
disappear altogether. If `$a` is empty and `$b` is `x`, `[ $a != $b ]` becomes
`[ != x ]`, which zsh rejects. zsherlock reports
[SC2086](https://www.shellcheck.net/wiki/SC2086) at info level and suggests double quotes.
The usual word-splitting and globbing checks apply in sh-compatible modes, such as with
`SH_WORD_SPLIT` or `emulate sh`.

This native-zsh check applies to a single unquoted parameter expansion in a binary `[ ]` test
or as the operand of a unary test such as `-n` or `-f`. `[ -z $x ]` still tests true when
an empty `$x` disappears, and `[ $x ]` still tests false. Double-bracket tests keep empty
operands. The rule targets parameter expansions, so direct command substitutions such as
`[ $(cmd) = x ]` are outside its scope.

The check recognizes values that cannot be empty. Examples include a count such as `$#x`,
`$?`, a non-empty literal default such as `${x:-none}`, `integer` and `float` variables,
and numeric zsh parameters such as `$UID` and `$CURRENT`. It also uses data-flow information
for values such as `file=$dir/name`, where the literal part makes the result non-empty.
