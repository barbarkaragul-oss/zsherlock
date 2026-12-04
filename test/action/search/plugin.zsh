# A plugin: found by its name.
typeset -g PLUGIN_GREETING=hello
plugin_greet() {
  print -r -- "$PLUGIN_GREETING"
}
