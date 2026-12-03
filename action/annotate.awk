# Turns zsherlock's gcc output, "file:line:column: level: message [SCnnnn]", into GitHub
# annotations: errors stay errors, warnings warnings, and notes (info and style) become notices.
# Other lines are left out. POSIX awk only, for macOS and Git Bash on Windows as well.

function data(s) {
    gsub(/%/, "%25", s)
    gsub(/\r/, "%0D", s)
    gsub(/\n/, "%0A", s)
    return s
}

function property(s) {
    s = data(s)
    gsub(/:/, "%3A", s)
    gsub(/,/, "%2C", s)
    return s
}

{
    sub(/\r$/, "")
    if (!match($0, /:[0-9]+:[0-9]+: (error|warning|note): /))
        next
    file = substr($0, 1, RSTART - 1)
    rest = substr($0, RSTART + 1)
    match(rest, /^[0-9]+/)
    line = substr(rest, 1, RLENGTH)
    rest = substr(rest, RLENGTH + 2)
    match(rest, /^[0-9]+/)
    column = substr(rest, 1, RLENGTH)
    rest = substr(rest, RLENGTH + 3)
    match(rest, /^[a-z]+/)
    level = substr(rest, 1, RLENGTH)
    message = substr(rest, RLENGTH + 3)
    code = ""
    if (match(message, / \[SC[0-9]+\]$/)) {
        code = substr(message, RSTART + 2, RLENGTH - 3)
        message = substr(message, 1, RSTART - 1)
    }
    kind = level == "error" ? "error" : level == "warning" ? "warning" : "notice"
    title = code == "" ? "zsherlock" : "zsherlock " code
    printf "::%s file=%s,line=%s,col=%s,title=%s::%s\n", kind, property(file), line, column, property(title), data(message)
}
