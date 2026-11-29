#!/usr/bin/env python3
"""zsherlock on adios-404's pinned zsh corpus and bug list.

adios-404's repository (https://github.com/adios-404/shellcheck-zsh-corpus) pins every source
to a commit, lists every file with its SHA-256, and holds their list of 46 real bugs
(BUGS.md, handcheck/bugs.tsv), their hand labels for a sample of their branch's warnings,
their syntax snippets and their published numbers. This script reads that repository as
data; none of its code runs. The top-level README quotes it at commit 0a839f0.

Usage: zsh-eval/adios404.py CORPUS_REPO WORKDIR ZSHERLOCK [--syntax] [--overlap ZSH_EVAL_WORK]
  CORPUS_REPO  a clone of their repository
  WORKDIR      a folder for this script only. The sources go to WORKDIR/src/{main,heldout}/NAME
               (the layout of their scripts/fetch.sh), the output to WORKDIR/out. It never
               deletes or replaces a source folder: one at another commit, or with local
               changes, stops it. It removes only its own temporary files, and rewrites
               WORKDIR/out.
  ZSHERLOCK    the binary to measure
  --syntax     also their 206 syntax snippets and zsh's own tests, both judged by zsh -n
               (needs zsh 5.9 on PATH)
  --overlap W  also count how many of their files are in zsherlock's own corpora
               (W is the WORK folder of zsh-eval/run.sh, with zsh-main.list and zsh-holdout.list)

What it prints:
  - files that stop parsing (a comment SC1070, SC1072, SC1088 or SC1089, as their summarize.py
    counts them) and comments of all levels, next to their published numbers for their branch
    and for ShellCheck forced to bash;
  - for each of the 46 bugs, whether zsherlock gives the code their bugs.tsv lists, with the
    comment's first line on a line BUGS.md names, and for each miss BUGS.md's own reason;
    then, counted apart, the bugs with no code in bugs.tsv that zsherlock's own checks were
    written for (OWN_CHECKS below);
  - which of their hand-labelled branch warnings zsherlock still gives (same file, line,
    column and code), by their label.
Each run is ZSHERLOCK --norc -s zsh -f json1 --files-from LIST from the list's source folder,
the way their scripts/run.py runs their branch, with SHELLCHECK_OPTS removed from the
environment. Exit status 0 means the measurement finished, whatever the numbers are.

git, zsh -n and the binary run with your user's rights and your git configuration. Use a
corpus and a binary you trust, and a WORKDIR of its own.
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

EXPECTED_CORPUS = "0a839f04125e28052b762888fb0e1e1a922a2c38"
LISTS = ("main", "heldout")
STOP = {1070, 1072, 1088, 1089}
LABELS = ("bug", "minor", "fp-zsh", "fp-bash")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
URL = re.compile(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
# A user's SHELLCHECK_OPTS (for example -e SC2034) would change the counts.
ENV = {k: v for k, v in os.environ.items() if k != "SHELLCHECK_OPTS"}
# bugs.tsv gives no code ("-") for the bugs no tool caught before. zsherlock's own checks were
# written for two of them; this table, not adios-404's data, names their codes and lines. For
# #23, BUGS.md names the ";" that ends the case item too early (line 641); SC4001 points at the
# "(create-iptun)" that this turns into a command (line 644).
OWN_CHECKS = {23: ("SC4001", [(641, 644)]), 31: ("SC4002", [(137, 137)])}


def die(message):
    sys.exit(f"adios404.py: {message}")


def read_tsv(path):
    with open(path, encoding="utf-8") as f:
        header = f.readline().rstrip("\n").split("\t")
        return [dict(zip(header, line.rstrip("\n").split("\t"))) for line in f if line.strip()]


def git(*args):
    return subprocess.run(["git", *args], check=True, stdin=subprocess.DEVNULL, env=ENV,
                          capture_output=True, text=True).stdout.strip()


def norm(path):
    return path[2:] if path.startswith("./") else path


def inside(root, rel):
    """root/rel, refusing absolute paths, '..' and anything that resolves outside root."""
    # A drive letter (D:file) is not absolute to os.path.isabs on Windows, but leaves the root.
    if os.path.isabs(rel) or ".." in rel.split("/") or os.path.splitdrive(rel)[0]:
        die(f"unsafe path in the corpus lists: {rel}")
    full = os.path.join(root, rel)
    real_root = os.path.realpath(root)
    if os.path.commonpath([os.path.realpath(full), real_root]) != real_root:
        die(f"path leads outside its folder: {rel}")
    return full


def file_list(repo, lst):
    """The list as zsherlock reads it (blank and '#' lines skipped), checked against the
    .sha256 list: the same paths, each once."""
    with open(os.path.join(repo, "manifest", lst + ".txt"), encoding="utf-8") as f:
        paths = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    hashes = {}
    with open(os.path.join(repo, "manifest", lst + ".sha256"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                want, path = line.rstrip("\n").split("  ", 1)
                if path in hashes:
                    die(f"{lst}.sha256 lists {path} twice")
                hashes[path] = want
    if len(set(paths)) != len(paths):
        die(f"{lst}.txt lists a file twice")
    if set(paths) != set(hashes):
        die(f"{lst}.txt and {lst}.sha256 list different files")
    return paths, hashes


def fetch(repo, work, lists):
    for r in read_tsv(os.path.join(repo, "manifest", "sources.tsv")):
        if r["set"] not in LISTS:
            continue
        if not (NAME.match(r["dir"]) and URL.match(r["url"]) and COMMIT.match(r["commit"])):
            die(f"unexpected row in sources.tsv: {r}")
        dest = os.path.join(work, "src", r["set"], r["dir"])
        if os.path.lexists(dest):
            if not os.path.isdir(os.path.join(dest, ".git")) or git("-C", dest, "rev-parse", "HEAD") != r["commit"]:
                die(f"{dest} exists but is not a checkout of {r['commit']}; move it away or use another WORKDIR")
            if git("-C", dest, "status", "--porcelain", "--untracked-files=no"):
                die(f"{dest} has local changes")
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        # Fetch into a new folder of our own next to it, and move it into place only when
        # complete. On any failure that folder, and only that folder, is removed.
        tmp = tempfile.mkdtemp(prefix=f".fetch-{r['dir']}-", dir=os.path.dirname(dest))
        try:
            git("init", "-q", "--template=", tmp)
            # GitHub serves any commit by its full hash, so only that commit is fetched.
            git("-C", tmp, "fetch", "-q", "--depth", "1", r["url"], r["commit"])
            git("-C", tmp, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD")
            if git("-C", tmp, "rev-parse", "HEAD") != r["commit"]:
                die(f"{r['url']} did not give {r['commit']}")
            if os.path.lexists(dest):
                die(f"{dest} appeared while fetching; move it away or use another WORKDIR")
            os.rename(tmp, dest)
        except subprocess.CalledProcessError as e:
            die(f"fetching {r['url']} at {r['commit']} failed: {(e.stderr or '').strip()[:300]}")
        finally:
            if os.path.lexists(tmp):
                shutil.rmtree(tmp)
        print(f"fetched {r['set']}/{r['dir']} at {r['commit'][:12]}")
    total = 0
    for lst in LISTS:
        root = os.path.join(work, "src", lst)
        for path, want in lists[lst][1].items():
            with open(inside(root, path), "rb") as g:
                if hashlib.sha256(g.read()).hexdigest() != want:
                    die(f"{lst}/{path} does not have the listed SHA-256")
            total += 1
    print(f"{total} of {total} files have the listed SHA-256")


def run(repo, work, binary, lists):
    out_dir = os.path.join(work, "out")
    os.makedirs(out_dir, exist_ok=True)
    done = {}
    try:
        for lst in LISTS:
            cmd = [binary, "--norc", "-s", "zsh", "-f", "json1",
                   "--files-from", os.path.join(repo, "manifest", lst + ".txt")]
            with tempfile.NamedTemporaryFile(dir=out_dir, prefix=lst + ".", suffix=".tmp", delete=False) as f:
                done[lst] = f.name
                p = subprocess.run(cmd, cwd=os.path.join(work, "src", lst), stdout=f, stderr=subprocess.PIPE,
                                   stdin=subprocess.DEVNULL, env=ENV, timeout=4 * 3600)
            if p.returncode not in (0, 1):
                die(f"{lst}: exit {p.returncode}: {p.stderr.decode(errors='replace')[:500]}")
            try:
                with open(done[lst], encoding="utf-8") as g:
                    comments = json.load(g)["comments"]
            except (ValueError, KeyError):
                die(f"{lst}: {binary} did not print json1 output")
            if not isinstance(comments, list) or not all(
                    isinstance(c, dict) and {"file", "line", "endLine", "column", "code", "level"} <= set(c)
                    for c in comments):
                die(f"{lst}: the json1 output does not have the expected comments")
            strays = {c["file"] for c in comments} - set(lists[lst][0])
            if strays:
                die(f"{lst}: comments for files that are not in the list: {sorted(strays)[:5]}")
        # Both lists finished: only now do both results replace the previous ones, so the
        # two files always come from the same run.
        for lst, tmp in done.items():
            os.replace(tmp, os.path.join(out_dir, lst + ".json"))
    finally:
        # A timeout, bad output or a stop above leaves no half-written file behind.
        for tmp in done.values():
            if os.path.exists(tmp):
                os.unlink(tmp)


def load(work, lst):
    with open(os.path.join(work, "out", lst + ".json"), encoding="utf-8") as f:
        return json.load(f)["comments"]


def numbers(repo, work, lists):
    with open(os.path.join(repo, "results", "numbers.json"), encoding="utf-8") as f:
        theirs = json.load(f)["zsh"]
    print(f"\n{'':10} {'run':22} {'files':>6} {'stops':>6} {'comments':>9}")
    total = collections.Counter()
    for lst in LISTS:
        cs = load(work, lst)
        rows = [("zsherlock -s zsh", len(lists[lst][0]),
                 len({c["file"] for c in cs if c["code"] in STOP}), len(cs))]
        for name in ("branch zsh", "master bash"):
            t = theirs[lst][name]
            rows.append((f"their {name}", t["files"], t["stops_parsing"], t["comments"]))
        for name, n, stops, comments in rows:
            print(f"{lst:10} {name:22} {n:6} {stops:6} {comments:9}")
            total[name, "files"] += n
            total[name, "stops"] += stops
            total[name, "comments"] += comments
    for name in ("zsherlock -s zsh", "their branch zsh", "their master bash"):
        print(f"{'both':10} {name:22} {total[name, 'files']:6} {total[name, 'stops']:6} "
              f"{total[name, 'comments']:9}")


def bugs_md(repo):
    """BUGS.md rows: number -> (path, line ranges, the Branch column)."""
    rows = {}
    with open(os.path.join(repo, "BUGS.md"), encoding="utf-8") as f:
        for line in f:
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.rstrip("\n"))]
            if len(cells) < 7 or not cells[1].isdigit():
                continue
            m = re.fullmatch(r"`([^`:]+):([0-9][0-9,\- ]*)`", cells[2])
            if not m:
                die(f"cannot read BUGS.md row {cells[1]}")
            n = int(cells[1])
            if n in rows:
                die(f"BUGS.md has row {n} twice")
            spans = []
            for part in m.group(2).replace(" ", "").split(","):
                a, _, b = part.partition("-")
                if not a.isdigit() or not (b or a).isdigit() or not 1 <= int(a) <= int(b or a):
                    die(f"BUGS.md row {n} has a line range that is empty or reversed: {part}")
                spans.append((int(a), int(b or a)))
            rows[n] = (m.group(1), spans, cells[4])
    return rows


def bugs(repo, work):
    md = bugs_md(repo)
    tsv = read_tsv(os.path.join(repo, "handcheck", "bugs.tsv"))
    if sorted(md) != sorted(int(r["n"]) for r in tsv) or len(tsv) != len(md):
        die("BUGS.md and handcheck/bugs.tsv do not list the same bugs")
    by_file = collections.defaultdict(list)
    for lst in LISTS:
        for c in load(work, lst):
            by_file[lst, norm(c["file"])].append(c)
    print(f"\nthe {len(tsv)} bugs: does zsherlock give the code bugs.tsv lists, starting on a line BUGS.md names?")
    hits, reasons = 0, collections.Counter()
    for r in tsv:
        n, line = int(r["n"]), int(r["line"])
        path, spans, reason = md[n]
        if not norm(r["file"]).endswith("/" + path) or not any(a <= line <= b for a, b in spans):
            die(f"bug {n}: bugs.tsv and BUGS.md disagree on the file or the line")
        near = [c for c in by_file[r["set"], norm(r["file"])] if any(a <= c["line"] <= b for a, b in spans)]
        hit = r["code"] != "-" and any(f"SC{c['code']}" == r["code"] for c in near)
        hits += hit
        found = ",".join(f"SC{code}@{at}" for at, code in sorted({(c["line"], c["code"]) for c in near})) or "-"
        print(f"  {n:2} {'yes' if hit else ' - '}  (their branch: {r['branch']:4}) {r['code']:7} "
              f"{r['file']}:{line}  zsherlock: {found}")
        if not hit:
            reasons[reason] += 1
    print(f"zsherlock points at {hits} of {len(tsv)}; their bugs.tsv: their branch "
          f"{sum(r['branch'] == 'yes' for r in tsv)}, ShellCheck -s bash {sum(r['master'] == 'same warning' for r in tsv)}")
    for reason, count in reasons.most_common():
        print(f"  missed {count}, BUGS.md says for their branch: {reason}")
    own = 0
    print(f"\nbugs.tsv gives no code for {sum(r['code'] == '-' for r in tsv)} bugs. zsherlock's own checks "
          f"for {len(OWN_CHECKS)} of them, counted apart (the codes and lines are zsherlock's):")
    for r in tsv:
        n = int(r["n"])
        if n not in OWN_CHECKS:
            continue
        code, spans = OWN_CHECKS[n]
        if r["code"] != "-" or not any(a <= int(r["line"]) <= b for a, b in spans):
            die(f"bug {n}: OWN_CHECKS no longer fits bugs.tsv")
        near = [c for c in by_file[r["set"], norm(r["file"])] if any(a <= c["line"] <= b for a, b in spans)]
        hit = any(f"SC{c['code']}" == code for c in near)
        own += hit
        found = ",".join(f"SC{given}@{at}" for at, given in sorted({(c["line"], c["code"]) for c in near})) or "-"
        lines = ",".join(f"{a}-{b}" if a != b else f"{a}" for a, b in spans)
        print(f"  {n:2} {'yes' if hit else ' - '}  {code} on line {lines}  {r['file']}  zsherlock: {found}")
    print(f"zsherlock's own checks point at {own} of {len(OWN_CHECKS)}; with the {hits} above, "
          f"{hits + own} of {len(tsv)}")


def labels(repo, work):
    hc = os.path.join(repo, "handcheck")
    sample = read_tsv(os.path.join(hc, "sample-branch.tsv"))
    label_rows = read_tsv(os.path.join(hc, "labels-branch.tsv"))
    label = {r["id"]: r["label"] for r in label_rows}
    if len(label) != len(label_rows) or len({r["id"] for r in sample}) != len(sample):
        die("an id appears twice in the sample or in the labels")
    if set(label) != {r["id"] for r in sample} or set(label.values()) - set(LABELS):
        die("the labels do not match the sample")
    exact, same_line = set(), set()
    for c in load(work, "heldout"):
        exact.add((norm(c["file"]), c["line"], c["column"], c["code"]))
        same_line.add((norm(c["file"]), c["line"], c["code"]))
    # Two sample rows at the same place would both be matched by one comment: say so.
    places = collections.Counter((norm(r["file"]), r["line"], r["column"], r["code"]) for r in sample)
    shared = sum(count for count in places.values() if count > 1)
    if shared:
        print(f"  note: {shared} sample rows share their file, line, column and code with another")
    raw = {k: collections.Counter() for k in LABELS}
    for r in sample:
        key = (norm(r["file"]), int(r["line"]), int(r["code"][2:]))
        given = (key[0], key[1], int(r["column"]), key[2]) in exact
        raw[label[r["id"]]][given] += 1
        raw[label[r["id"]]]["other column"] += not given and key in same_line
    print(f"\ntheir {len(sample)} hand-labelled warnings of their branch: does zsherlock still give each "
          "(same file, line, column and code)?")
    for k in LABELS:
        print(f"  {k:8} {raw[k][True] + raw[k][False]:4}   still given {raw[k][True]:4}, "
              f"no longer given {raw[k][False]:4} (of which the same code on the same line "
              f"at another column: {raw[k]['other column']})")


def judge(binary, code):
    """zsh -n's verdict on some code (valid, invalid, or timeout when it hangs or is killed by a
    signal), and zsherlock's (accepts, rejects or timeout). zsherlock rejects code when it gives
    an error-level SC1xxx comment."""
    with tempfile.NamedTemporaryFile("wb", suffix=".zsh", delete=False) as t:
        t.write(code)
    try:
        try:
            status = subprocess.run(["zsh", "-f", "-n", t.name], capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=20).returncode
            # A negative status is a signal, not a syntax error: count it with the timeouts.
            zsh = "valid" if status == 0 else "invalid" if status > 0 else "timeout"
        except subprocess.TimeoutExpired:
            zsh = "timeout"
        try:
            s = subprocess.run([binary, "--norc", "-s", "zsh", "-f", "json1", t.name], capture_output=True,
                               stdin=subprocess.DEVNULL, env=ENV, timeout=60)
        except subprocess.TimeoutExpired:
            return zsh, "timeout"
        if s.returncode not in (0, 1):
            raise RuntimeError(f"zsherlock failed ({s.returncode}): {s.stderr[:300]!r}")
        errors = any(c["level"] == "error" and 1000 <= c["code"] < 2000
                     for c in json.loads(s.stdout)["comments"])
        return zsh, "rejects" if errors else "accepts"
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
    # Each "### valid|invalid: NAME" header starts a case. A name used twice is reported, not
    # merged: their snippets.py counts every case (206 at commit 0a839f0).
    names = collections.Counter(name for _, name, _ in cases)
    twice = sorted(name for name, count in names.items() if count > 1)
    if twice:
        print(f"  note: names used by more than one of the {len(cases)} snippets: {', '.join(twice)}")
    results = collections.Counter()
    for label, name, body in cases:
        zsh, ours = judge(binary, "".join(body).encode("utf-8"))
        if "timeout" in (zsh, ours):
            results["timeout"] += 1
            print(f"  timed out: {name} (zsh {zsh}, zsherlock {ours})")
        elif zsh == label and ours == ("accepts" if label == "valid" else "rejects"):
            results["pass"] += 1
        else:
            results["fail"] += 1
            print(f"  fails: {label} {name} (zsh -n says {zsh}, zsherlock {ours})")
    print(f"\nsyntax snippets: {results['pass']} of {len(cases)} pass "
          f"({results['fail']} fail, {results['timeout']} timed out)")


SECTIONS = (b"%prep", b"%test", b"%clean")


def ztst_blocks(path):
    """Blocks as in their 26 Nov run: a run of indented lines in %prep, %test or %clean, blank
    lines inside it kept, comment lines skipped, any other line ends it; trailing whitespace of
    the block is dropped, as their run did."""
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
    zsh_src = os.path.join(work, "src", "heldout", "zsh-src")
    # Only the test files of the pinned commit, never a file added next to them.
    names = sorted(n for n in git("-C", zsh_src, "ls-files", "--", "Test/*.ztst").split("\n") if n)
    if not names:
        die("no Test/*.ztst files in the zsh checkout")
    items = [code for name in names for _, code in ztst_blocks(inside(zsh_src, name))]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda code: judge(binary, code), items))
    counted = [(z, o) for z, o in results if "timeout" not in (z, o)]
    agree = sum((z == "valid") == (o == "accepts") for z, o in counted)
    print(f"zsh's own tests, {len(names)} files, {len(results)} blocks: {agree} agree with zsh -n "
          f"({sum(z == 'valid' and o == 'rejects' for z, o in counted)} errors on blocks zsh accepts, "
          f"{sum(z == 'invalid' and o == 'accepts' for z, o in counted)} accepted blocks zsh rejects, "
          f"{len(results) - len(counted)} timed out)")


def overlap(repo, zsh_eval_work, lists):
    """How many of their listed files are also in zsherlock's corpora, matched by repository URL."""
    ours = {}
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus.lock"), encoding="utf-8") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                group, name, url, commit = line.split()
                ours[url] = (group, name, commit)
    listed = {}
    for group in ("zsh-main", "zsh-holdout"):
        with open(os.path.join(zsh_eval_work, group + ".list"), encoding="utf-8") as f:
            paths = (norm(line.strip()) for line in f if line.strip())
            listed[group] = {p[len(group) + 1:] if p.startswith(group + "/") else p for p in paths}
    total = collections.Counter()
    print("\nadios-404's files that are also in zsherlock's corpora:")
    for r in read_tsv(os.path.join(repo, "manifest", "sources.tsv")):
        if r["set"] not in LISTS:
            continue
        paths = lists[r["set"]][0]
        mine = [norm(p)[len(r["dir"]) + 1:] for p in paths if norm(p).startswith(r["dir"] + "/")]
        if r["url"] not in ours:
            print(f"  {r['dir']:24} {len(mine):5} files, none in zsherlock's corpora")
            total["none"] += len(mine)
            continue
        group, name, commit = ours[r["url"]]
        n = sum(f"{name}/{p}" in listed[group] for p in mine)
        when = "same commit" if commit == r["commit"] else "another commit"
        print(f"  {r['dir']:24} {len(mine):5} files, {n:5} in zsherlock's {group} ({when})")
        total[group, when] += n
        total["none"] += len(mine) - n
    print(f"  in zsherlock's main corpus: {total['zsh-main', 'same commit']} at the same commit, "
          f"{total['zsh-main', 'another commit']} at another; in its holdout: "
          f"{total['zsh-holdout', 'same commit'] + total['zsh-holdout', 'another commit']}; "
          f"in neither: {total['none']}")


def main():
    args = sys.argv[1:]
    syntax = "--syntax" in args
    args = [a for a in args if a != "--syntax"]
    zsh_eval_work = None
    if "--overlap" in args:
        i = args.index("--overlap")
        if i + 1 >= len(args):
            sys.exit(__doc__)
        zsh_eval_work = os.path.abspath(args.pop(i + 1))
        args.pop(i)
    if len(args) != 3:
        sys.exit(__doc__)
    # Absolute paths: each list runs from its own source folder.
    repo, work, binary = (os.path.abspath(a) for a in args)
    head = git("-C", repo, "rev-parse", "HEAD")
    with open(binary, "rb") as f:
        binary_sha = hashlib.sha256(f.read()).hexdigest()
    v = subprocess.run([binary, "--version"], capture_output=True, text=True, env=ENV,
                       stdin=subprocess.DEVNULL, timeout=60)
    if v.returncode != 0:
        die(f"{binary} --version failed with exit {v.returncode}")
    version = v.stdout.split("\n")[0]
    print(f"corpus repository at {head}" + ("" if head == EXPECTED_CORPUS else
          f" (the README's numbers are for {EXPECTED_CORPUS[:7]})"))
    print(f"binary {binary}: {version}, sha256 {binary_sha}")
    lists = {lst: file_list(repo, lst) for lst in LISTS}
    fetch(repo, work, lists)
    run(repo, work, binary, lists)
    numbers(repo, work, lists)
    bugs(repo, work)
    labels(repo, work)
    if zsh_eval_work:
        overlap(repo, zsh_eval_work, lists)
    if syntax:
        z = subprocess.run(["zsh", "--version"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        if z.returncode != 0:
            die("zsh --version failed; --syntax needs zsh on PATH")
        zsh_version = z.stdout.strip()
        print(f"\n{zsh_version}" + ("" if zsh_version.startswith("zsh 5.9 ") else
                                    " (their labels were made with zsh 5.9)"))
        snippets(repo, binary)
        ztst(work, binary)


if __name__ == "__main__":
    main()
