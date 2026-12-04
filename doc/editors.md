# zsherlock in your editor

Editor plugins for ShellCheck can run zsherlock in its place: zsherlock takes ShellCheck's
options and gives its output formats. This page has the settings for five of them. zsherlock
checks sh and bash scripts as ShellCheck does, so it can take ShellCheck's place for those as
well, or run for zsh buffers alone, as most examples here do. Install zsherlock first (see the
README) so that the editor finds it on `PATH`, or give the plugin its full path.

Most of these plugins send zsherlock the buffer's text, not the file, so zsherlock does not see
the file's name. Unless the plugin passes `--shell=zsh` (`-s zsh`), zsherlock then checks the
buffer as zsh only when its first line is a zsh `#!` line, `#compdef` or `#autoload`, or when a
directive before the first command names the shell:

    # shellcheck shell=zsh

The settings below were checked against the plugins' sources in December 2026: the ShellCheck
extension 0.48.4 for VS Code, ALE 4.0.0, nvim-lint as of November 2026, Flycheck 39.0, Vim 9.2,
Neovim 0.12 and Emacs 31.1.

## VS Code

The [ShellCheck extension](https://marketplace.visualstudio.com/items?itemName=timonwong.shellcheck)
checks the files that VS Code takes as shell scripts. Those include names ending in `.zsh`,
`.zsh-theme`, `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin` and `.zlogout`, the names `zshrc`,
`zshenv`, `zprofile`, `zlogin` and `zlogout`, and files whose first line is a zsh `#!` line. But
by default the extension skips all those zsh names (`shellcheck.ignorePatterns`), though not a
file with another name and a zsh `#!` line, such as a script in `bin/`. In the user or workspace
settings, set them to `false`, and point the extension at zsherlock:

    {
      "shellcheck.executablePath": "zsherlock",
      "shellcheck.ignorePatterns": {
        "**/*.zsh": false, "**/*.zsh-theme": false,
        "**/*.zshrc": false, "**/zshrc": false,
        "**/*.zshenv": false, "**/zshenv": false,
        "**/*.zprofile": false, "**/zprofile": false,
        "**/*.zlogin": false, "**/zlogin": false,
        "**/*.zlogout": false, "**/zlogout": false
      }
    }

The extension adds these patterns to its own. `shellcheck.executablePath` takes a program on
`PATH` or a full path. In Restricted Mode the extension reads it from the user settings only,
and with `"shellcheck.runtime": "wasm"`, as always in VS Code for the Web, it runs its own
ShellCheck instead.

The extension sends the buffer's text. In a workspace of zsh scripts alone,
`"shellcheck.customArgs": ["--shell=zsh"]` checks every file as zsh. Elsewhere, give a zsh file
with no zsh `#!` line, such as most `.zshrc` files, the directive above. For a file that VS Code
does not take as a shell script, such as an autoload function, choose **Shell Script** with
**Change Language Mode**, or map its name with `files.associations`, such as
`"**/functions/*": "shellscript"`.

The extension reads the `version:` line of `zsherlock -V`: the version of ShellCheck that
zsherlock is built on. When a later release of the extension comes with a newer ShellCheck, it
offers to update; `"shellcheck.disableVersionCheck": true` stops that.

## Vim and Neovim with ALE

[ALE](https://github.com/dense-analysis/ale) runs only `zsh -n` on zsh buffers unless told
otherwise. Add its ShellCheck linter for them, and run zsherlock there:

    let g:ale_linters = get(g:, 'ale_linters', {})
    let g:ale_linters.zsh = ['shell', 'shellcheck']
    augroup zsherlock
      autocmd!
      autocmd FileType zsh let b:ale_sh_shellcheck_executable = 'zsherlock'
    augroup END

ALE sends the buffer's text with `-s` and the shell that a `shellcheck shell=` directive in the
first 50 lines names, else the `#!` line, else the file type: `-s zsh` for a zsh buffer, unless
a directive or the `#!` line names another shell. `let b:ale_sh_shellcheck_dialect = 'zsh'`
makes it zsh for a buffer. To run zsherlock for sh and bash buffers too, set
`g:ale_sh_shellcheck_executable` instead of the autocommand. ALE takes the first version in
`zsherlock --version`, zsherlock's own, for ShellCheck's version; that changes only which of
ShellCheck's options and output formats it uses, and zsherlock has them all.

Vim 9.2 and Neovim 0.12 give the file type `zsh` to the zsh startup files, to names ending in
`.zsh` or `.zsh-theme`, and to files whose first line is a zsh `#!` line, `#compdef` or
`#autoload`. For another zsh file, `:set filetype=zsh`.

## Neovim with nvim-lint

[nvim-lint](https://github.com/mfussenegger/nvim-lint) runs no linter for zsh buffers until you
choose one. Make a copy of its ShellCheck linter that runs zsherlock as zsh:

    local lint = require('lint')
    local zsherlock = vim.deepcopy(lint.linters.shellcheck)
    zsherlock.name = 'zsherlock'
    zsherlock.cmd = 'zsherlock'
    table.insert(zsherlock.args, 1, '--shell=zsh')
    lint.linters.zsherlock = zsherlock
    lint.linters_by_ft.zsh = { 'zsherlock' }

For a buffer with a file on disk that it can read, nvim-lint gives zsherlock the file's name,
not the buffer's text, so zsherlock checks the file as last saved: run the linters after
writing, as in nvim-lint's own example (`BufWritePost`). For other buffers it sends the text.

## Emacs

Emacs takes the shell of a `sh-mode` buffer from its `#!` line, else from a name with `.zsh`,
`.zshrc` or `.zshenv`, else from `sh-shell-file`, which is `$SHELL` by default. So `.zprofile`,
`.zlogin` and `.zlogout` files with no `#!` line are zsh only when `$SHELL` is zsh, and Emacs
does not open `.zsh-theme` files and completion functions (`#compdef`) with no `#!` line in
`sh-mode` at all. For those, use `M-x sh-mode` and `C-c :` with `zsh`, or the file variables
`mode: sh` and `sh-shell: zsh`.

### Flycheck

[Flycheck](https://www.flycheck.org/)'s own ShellCheck checker, `sh-shellcheck`, does not run
for zsh buffers. Define one that does:

    (with-eval-after-load 'flycheck
      (flycheck-define-checker sh-zsherlock
        "A zsh checker using zsherlock."
        :command ("zsherlock" "--format" "checkstyle" "--shell" "zsh"
                  "--external-sources" "-")
        :standard-input t
        :error-parser flycheck-parse-checkstyle
        :error-filter
        (lambda (errors)
          (flycheck-remove-error-file-names
           "-" (flycheck-dequalify-error-ids errors)))
        :modes sh-mode
        :predicate (lambda () (eq sh-shell 'zsh)))
      (add-to-list 'flycheck-checkers 'sh-zsherlock))

It sends the buffer's text, and runs for `sh-mode` buffers whose shell is zsh, in place of
Flycheck's `zsh -n` checker. To give zsherlock's full path, set
`flycheck-sh-zsherlock-executable`. `M-x flycheck-verify-setup` shows which checkers run for a
buffer.

### Flymake

With `flymake-mode` on, Emacs 29 and later check `sh-mode` buffers with ShellCheck. They pass a
zsh buffer's text to ShellCheck as ksh. Run zsherlock with `--shell=zsh` for zsh buffers alone;
a later `--shell` wins over an earlier one:

    (defun zsherlock-flymake-setup ()
      (if (eq sh-shell 'zsh)
          (setq-local sh-shellcheck-program "zsherlock"
                      sh-shellcheck-arguments '("--shell=zsh"))
        (kill-local-variable 'sh-shellcheck-program)
        (kill-local-variable 'sh-shellcheck-arguments)))
    (add-hook 'sh-set-shell-hook #'zsherlock-flymake-setup)

Emacs runs `sh-set-shell-hook` whenever it sets a buffer's shell: when it opens the file, after
`C-c :`, and after a file variable `sh-shell`.
