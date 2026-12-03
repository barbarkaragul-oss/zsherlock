#!/bin/zsh
# A file the action must pass.
greet() {
  local name=${1:-world}
  print -r -- "Hello, $name"
}
greet "$@"
