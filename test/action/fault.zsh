#!/bin/zsh
# A file the action must fail: the cd can fail and ls then lists the wrong folder (SC2164).
cd "$1"
ls
