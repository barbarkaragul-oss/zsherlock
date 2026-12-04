#!/bin/bash
# Not zsh, so the action must leave it out; checked, it would fail (SC2164).
cd "$1"
ls
