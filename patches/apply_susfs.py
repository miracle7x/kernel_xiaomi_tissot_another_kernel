#!/usr/bin/env python3
"""Sisipkan hunk SUSFS yang ditolak git apply --reject (dijalankan dari root kernel)."""
import os, re, sys


def blocks(path, hunks):
    """Ambil blok baris '+' dari file .rej yang berisi jumlah hunk yang diharapkan."""
    lines = open(path + ".rej").read().split("\n")
    if sum(l.startswith("@@") for l in lines) != hunks:
        sys.exit(f"ERROR: jumlah hunk di {path}.rej tidak seperti yang diharapkan")
    out, cur, inside = [], [], False
    for l in lines:
        if l.startswith("@@"):
            inside = True
        elif inside and l.startswith("+"):
            cur.append(l[1:] + "\n")
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return out


def insert(src, regex, block, after, path):
    m = re.search(regex, src, re.M | re.S)
    if not m:
        sys.exit(f"ERROR: patokan tidak ditemukan di {path}: {regex}")
    pos = m.end() if after else m.start()
    return src[:pos] + block + src[pos:]


def fix(path, marker, count, edits, hunks=1):
    if not os.path.exists(path + ".rej"):
        return
    b = blocks(path, hunks)
    if len(b) != count or marker not in "".join(b):
        sys.exit(f"ERROR: isi {path}.rej tidak seperti yang diharapkan")
    b = [x.replace("strcmp(sym_name, *p)", "strcmp(name, *p)") for x in b]
    src = open(path).read()
    for i, regex, after in edits:
        src = insert(src, regex, b[i], after, path)
    open(path, "w").write(src)
    os.remove(path + ".rej")
    print("OK:", path)


fix("fs/proc/cmdline.c", "susfs_spoof_cmdline_or_bootconfig", 2, [
    (0, r"^static int cmdline_proc_show\b", False),
    (1, r"^static int cmdline_proc_show\b.*?\{[ \t]*\n", True),
])
fix("fs/readdir.c", "ilookup(buf->sb, ino)", 1, [
    (0, r"^static int fillonedir\b.*?(?=^[ \t]*buf->result\+\+;)", True),
])
fix("scripts/kallsyms.c", "ksu_susfs_prefixes", 2, [
    (0, r"^static int symbol_valid\([^)]*\)\s*\{[ \t]*\n", True),
    (1, r"^static int symbol_valid\b.*?(?=^[ \t]*/\* if --all-symbols)", True),
], hunks=2)

left = [os.path.join(d, f) for d, _, fs in os.walk(".") for f in fs if f.endswith(".rej")]
if left:
    sys.exit(f"ERROR: masih ada hunk ditolak: {left}")
