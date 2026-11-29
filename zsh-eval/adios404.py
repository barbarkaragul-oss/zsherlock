#!/usr/bin/env python3
"""zsherlock on adios-404's pinned zsh corpus and bug list.

adios-404's repository (https://github.com/adios-404/shellcheck-zsh-corpus) pins every source
to a commit, lists every file with its SHA-256, and holds their list of 46 real bugs
(BUGS.md, handcheck/bugs.tsv), their hand labels for a sample of their branch's warnings,
their syntax snippets and their published numbers. This script reads that repository as
data; none of its code runs.

Usage: zsh-eval/adios404.py CORPUS_REPO WORKDIR ZSHERLOCK [--syntax]
  CORPUS_REPO  a clone of their repository (the top-level README quotes commit 0a839f0)
  WORKDIR      sources go to WORKDIR/src/{main,heldout}/NAME, the layout their
               scripts/fetch.sh uses, and output to WORKDIR/out
  ZSHERLOCK    the binary to measure
  --syntax     also their 206 syntax snippets and zsh's own tests, both judged by zsh -n
               (needs zsh 5.9 on PATH)

It fetches each source at its pinned commit (skipped when it is already there), checks every
file's SHA-256, and runs ZSHERLOCK --norc -s zsh -f json1 --files-from LIST over each list
from its source folder, the way their scripts/run.py runs their branch. Then it prints:
  - files that stop parsing (SC1070, SC1072, SC1088 or SC1089, as their summarize.py counts
    them) and warnings, next to their published numbers for their branch and for ShellCheck
    with -s bash;
  - for each of the 46 bugs, whether zsherlock gives the warning code they list on the lines
    BUGS.md names;
  - which of their hand-labelled branch warnings zsherlock still gives (same file, line and
    code), by their label.
"""
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

LISTS = ("main", "heldout")
STOP = {1070, 1072, 1088, 1089}
LABELS = ("bug", "minor", "fp-zsh", "fp-bash")


def read_tsv(path):
    with open(path, encoding="utf-8") as f:
        header = f.readline().rstrip("\n").split("\t")
        return [dict(zip(header, line.rstrip("\n").split("\t"))) for line in f if line.strip()]


def git(*args):
    return subprocess.run(["git", *args], check=True, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True).stdout.strip()


def fetch(repo, work):
    for r in read_tsv(os.path.join(repo, "manifest", "sources.tsv")):
        if r["set"] not in LISTS:
            continue
        dest = os.path.join(work, "src", r["set"], r["dir"])
        if os.path.isdir(os.path.join(dest, ".git")) and git("-C", dest, "rev-parse", "HEAD") == r["commit"]:
            continue
        shutil.rmtree(dest, ignore_errors=True)
        os.makedirs(dest)
        git("init", "-q", dest)
        # GitHub serves any commit by its full hash, so only that commit is fetched.
        git("-C", dest, "fetch", "-q", "--depth", "1", r["url"], r["commit"])
        git("-C", dest, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD")
        print(f"fetched {r['set']}/{r['dir']} at {r['commit'][:12]}")
    bad = total = 0
    for lst in LISTS:
        with open(os.path.join(repo, "manifest", lst + ".sha256")) as f:
            for line in f:
                want, path = line.rstrip("\n").split("  ", 1)
                total += 1
                try:
                    with open(os.path.join(work, "src", lst, path), "rb") as g:
                        ok = hashlib.sha256(g.read()).hexdigest() == want
                except OSError:
                    ok = False
                if not ok:
                    bad += 1
                    print(f"  missing or changed: {lst}/{path}")
    print(f"{total - bad} of {total} files have the listed SHA-256")
    if bad:
        sys.exit(1)


def run(repo, work, binary):
    os.makedirs(os.path.join(work, "out"), exist_ok=True)
    for lst in LISTS:
        out = os.path.join(work, "out", lst + ".json")
        cmd = [binary, "--norc", "-s", "zsh", "-f", "json1",
               "--files-from", os.path.join(repo, "manifest", lst + ".txt")]
        with open(out + ".tmp", "wb") as f:
            p = subprocess.run(cmd, cwd=os.path.join(work, "src", lst), stdout=f, stderr=subprocess.PIPE)
        if p.returncode not in (0, 1):
            sys.exit(f"{lst}: exit {p.returncode}: {p.stderr.decode(errors='replace')[:500]}")
        os.replace(out + ".tmp", out)


def load(work, lst):
    with open(os.path.join(work, "out", lst + ".json")) as f:
        return json.load(f)["comments"]


def numbers(repo, work):
    with open(os.path.join(repo, "results", "numbers.json")) as f:
        theirs = json.load(f)["zsh"]
    print(f"\n{'':10} {'run':22} {'files':>6} {'stops':>6} {'warnings':>9}")
    total = collections.Counter()
    for lst in LISTS:
        with open(os.path.join(repo, "manifest", lst + ".txt")) as f:
            files = sum(1 for line in f if line.strip())
        cs = load(work, lst)
        rows = [("zsherlock -s zsh", files, len({c["file"] for c in cs if c["code"] in STOP}), len(cs))]
        for name in ("branch zsh", "master bash"):
            t = theirs[lst][name]
            rows.append((f"their {name}", t["files"], t["stops_parsing"], t["comments"]))
        for name, n, stops, warnings in rows:
            print(f"{lst:10} {name:22} {n:6} {stops:6} {warnings:9}")
            total[name, "files"] += n
            total[name, "stops"] += stops
            total[name, "warnings"] += warnings
    for name in ("zsherlock -s zsh", "their branch zsh", "their master bash"):
        print(f"{'both':10} {name:22} {total[name, 'files']:6} {total[name, 'stops']:6} "
              f"{total[name, 'warnings']:9}")


SPEC = re.compile(r"^\| (\d+) \| `[^`:]+:([0-9][0-9,\- ]*)` \|")


def bug_lines(repo):
    """BUGS.md: bug number -> the line ranges its File:line column names."""
    out = {}
    with open(os.path.join(repo, "BUGS.md"), encoding="utf-8") as f:
        for line in f:
            m = SPEC.match(line)
            if m:
                out[int(m.group(1))] = [(int(a), int(b or a)) for a, _, b in
                                        (p.partition("-") for p in m.group(2).replace(" ", "").split(","))]
    return out


def bugs(repo, work):
    spans = bug_lines(repo)
    by_file = collections.defaultdict(list)
    for lst in LISTS:
        for c in load(work, lst):
            by_file[lst, c["file"]].append(c)
    rows = read_tsv(os.path.join(repo, "handcheck", "bugs.tsv"))
    print(f"\nthe {len(rows)} bugs ({len(spans)} rows in BUGS.md): their code on the bug's lines?")
    ours = 0
    for r in rows:
        n = int(r["n"])
        lines = spans.get(n, [(int(r["line"]), int(r["line"]))])
        near = [c for c in by_file[r["set"], r["file"]]
                if any(c["line"] <= b and a <= c["endLine"] for a, b in lines)]
        hit = r["code"] != "-" and any(f"SC{c['code']}" == r["code"] for c in near)
        ours += hit
        found = ",".join(sorted({f"SC{c['code']}@{c['line']}" for c in near})) or "-"
        print(f"  {n:2} {'yes' if hit else ' - '}  (theirs: {r['branch']:4}) {r['code']:7} "
              f"{r['file']}:{r['line']}  zsherlock: {found}")
    print(f"zsherlock points at {ours} of {len(rows)}; their bugs.tsv: their branch "
          f"{sum(r['branch'] == 'yes' for r in rows)}, ShellCheck -s bash "
          f"{sum(r['master'] == 'same warning' for r in rows)}")


def labels(repo, work):
    hc = os.path.join(repo, "handcheck")
    label = {r["id"]: r["label"] for r in read_tsv(os.path.join(hc, "labels-branch.tsv"))}
    sample = read_tsv(os.path.join(hc, "sample-branch.tsv"))
    given = {(c["file"], c["line"], c["code"]) for c in load(work, "heldout")}
    raw = {k: collections.Counter() for k in LABELS}
    for r in sample:
        kept = (r["file"], int(r["line"]), int(r["code"][2:])) in given
        raw[label[r["id"]]][kept] += 1
    print(f"\ntheir {len(sample)} hand-labelled warnings of their branch: does zsherlock still give each?")
    for k in LABELS:
        print(f"  {k:8} {raw[k][True] + raw[k][False]:4}   still given {raw[k][True]:4}, "
              f"no longer given {raw[k][False]:4}")


def judge(binary, code):
    """zsh -n's verdict on some code, and zsherlock's error-level SC1xxx comments on it."""
    with tempfile.NamedTemporaryFile("wb", suffix=".zsh", delete=False) as t:
        t.write(code)
    try:
        try:
            zsh_ok = subprocess.run(["zsh", "-f", "-n", t.name], capture_output=True,
                                    timeout=20).returncode == 0
        except subprocess.TimeoutExpired:
            zsh_ok = False
        try:
            s = subprocess.run([binary, "--norc", "-s", "zsh", "-f", "json1", t.name],
                               capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            return zsh_ok, True
        if s.returncode not in (0, 1):
            raise RuntimeError(f"zsherlock failed ({s.returncode}): {s.stderr[:300]!r}")
        return zsh_ok, any(c["level"] == "error" and 1000 <= c["code"] < 2000
                           for c in json.loads(s.stdout)["comments"])
    finally:
        os.unlink(t.name)


def snippets(repo, binary):
    cases = []
    with open(os.path.join(repo, "tests", "zsh-syntax.cases"), encoding="utf-8") as f:
        for line in f:
            m = re.match(r"### (valid|invalid): (\S+)", line)
            if m:
                cases.append((m.group(1), m.group(2), []))
            elif cases:
                cases[-1][2].append(line)
    passed = 0
    for label, name, body in cases:
        zsh_ok, rejected = judge(binary, "".join(body).encode("utf-8"))
        if (zsh_ok == (label == "valid")) and (rejected == (label == "invalid")):
            passed += 1
        else:
            print(f"  fails: {label} {name} (zsh -n {'accepts' if zsh_ok else 'rejects'}, "
                  f"zsherlock {'rejects' if rejected else 'accepts'})")
    print(f"\nsyntax snippets: {passed} of {len(cases)} pass")


SECTIONS = (b"%prep", b"%test", b"%clean")


def ztst_blocks(path):
    """Blocks as in their 26 Nov run: a run of indented lines in %prep, %test or %clean, blank
    lines inside it kept, comment lines skipped; any other line ends it."""
    with open(path, "rb") as f:
        lines = f.read().split(b"\n")
    blocks, code, start, section = [], [], None, None

    def flush():
        if any(line.strip() for line in code):
            blocks.append((start, b"\n".join(code).rstrip() + b"\n"))
        code.clear()

    for i, line in enumerate(lines, 1):
        if line.startswith(b"%"):
            flush()
            section = line.strip()
        elif section not in SECTIONS or line.startswith(b"#"):
            continue
        elif line[:1] in (b" ", b"\t"):
            if not code:
                start = i
            code.append(line)
        elif not line.strip():
            if code:
                code.append(line)
        else:
            flush()
    flush()
    return blocks


def ztst(work, binary):
    test_dir = os.path.join(work, "src", "heldout", "zsh-src", "Test")
    items = [code for fn in sorted(os.listdir(test_dir)) if fn.endswith(".ztst")
             for _, code in ztst_blocks(os.path.join(test_dir, fn))]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda code: judge(binary, code), items))
    agree = sum(zsh_ok != rejected for zsh_ok, rejected in results)
    print(f"zsh's own tests: {agree} of {len(results)} blocks agree with zsh -n "
          f"({sum(z and r for z, r in results)} errors on blocks zsh accepts, "
          f"{sum(not z and not r for z, r in results)} accepted blocks zsh rejects)")


def main():
    args = [a for a in sys.argv[1:] if a != "--syntax"]
    if len(args) != 3:
        sys.exit(__doc__)
    # Absolute paths: each list runs from its own source folder.
    repo, work, binary = (os.path.abspath(a) for a in args)
    fetch(repo, work)
    run(repo, work, binary)
    numbers(repo, work)
    bugs(repo, work)
    labels(repo, work)
    if "--syntax" in sys.argv[1:]:
        snippets(repo, binary)
        ztst(work, binary)


if __name__ == "__main__":
    main()
