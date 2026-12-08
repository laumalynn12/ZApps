#!/usr/bin/env python3
"""Accuracy gate: r2sr DWARF output vs llvm-dwarfdump oracle.

Runs the r2sr dwarf_check example on a .so, parses DW_TAG_subprogram
{name, low_pc/entry_pc} pairs out of `llvm-dwarfdump --debug-info`, and
fails when any oracle entry is missing from r2sr's set. With --source,
also verifies that r2sr line lookups at known function addresses return
the declaration line from the generated source file.
"""
import argparse
import os
import re
import subprocess
import sys


def run(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout + p.stderr


def parse_r2sr(text):
    funcs = set()
    rows = set()
    summary_has = None
    for line in text.splitlines():
        if line.startswith("SUMMARY\t"):
            m = re.search(r"has=(\d)", line)
            summary_has = int(m.group(1)) if m else None
        elif line.startswith("FUNC\t"):
            parts = line.split("\t")
            if len(parts) >= 4:
                try:
                    funcs.add((parts[3], int(parts[1], 16)))
                except ValueError:
                    pass
        elif line.startswith("ROW\t"):
            parts = line.split("\t")
            if len(parts) >= 4 and not parts[3].endswith("end=1"):
                try:
                    loc = parts[2].rsplit(":", 2)
                    rows.add((int(parts[1], 16), int(loc[1]), int(loc[2])))
                except (ValueError, IndexError):
                    pass
    return summary_has, funcs, rows


def parse_oracle_lines(text):
    rows = set()
    row_re = re.compile(r"^\s*(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+\d+\s+(.*)$")
    for line in text.splitlines():
        m = row_re.match(line)
        if not m:
            continue
        rest = m.group(4)
        if "end_sequence" in rest:
            continue
        rows.add((int(m.group(1), 16), int(m.group(2)), int(m.group(3))))
    return rows


def parse_dwarfdump(text):
    # Build the DIE graph (parent = nearest preceding DIE at shallower
    # indent), then resolve names through DW_AT_specification /
    # DW_AT_abstract_origin with qualified namespace/class prefixes.
    # Oracle entries are concrete subprograms only (have low_pc/entry_pc).
    dies = []
    by_offset = {}
    stack = []  # list of (depth, die)
    cur = None
    cu_start = 0
    die_re = re.compile(r"^(0x[0-9a-fA-F]+):(\s+)(DW_TAG_\w+)")
    name_re = re.compile(r'DW_AT_name\s+\("((?:[^"\\]|\\.)*)"\)')
    pc_re = re.compile(r"DW_AT_(?:low_pc|entry_pc)\s+\(?(0x[0-9a-fA-F]+)\)?")
    spec_re = re.compile(r"DW_AT_(specification|abstract_origin)\s+\(?(0x[0-9a-fA-F]+)\)?")
    for line in text.splitlines():
        m = die_re.match(line)
        if m:
            depth = m.start(3)
            while stack and stack[-1][0] >= depth:
                stack.pop()
            if m.group(3) in ("DW_TAG_compile_unit", "DW_TAG_partial_unit", "DW_TAG_type_unit"):
                cu_start = int(m.group(1), 16)
            cur = {
                "offset": int(m.group(1), 16),
                "tag": m.group(3),
                "depth": depth,
                "cu_start": cu_start,
                "name": None,
                "pc": None,
                "specification": None,
                "abstract_origin": None,
                "parent": stack[-1][1] if stack else None,
            }
            dies.append(cur)
            by_offset[cur["offset"]] = cur
            stack.append((depth, cur))
            continue
        if cur is None:
            continue
        m = name_re.search(line)
        if m:
            cur["name"] = m.group(1)
        m = pc_re.search(line)
        if m:
            cur["pc"] = int(m.group(1), 16)
        m = spec_re.search(line)
        if m:
            cur[m.group(1)] = int(m.group(2), 16)

    def resolve_name(die, seen):
        if die is None:
            return (None, None)
        if die.get("name"):
            return (die["name"], die)
        if die["offset"] in seen:
            return (None, None)
        seen.add(die["offset"])
        for key in ("specification", "abstract_origin"):
            raw = die.get(key)
            if raw is None:
                continue
            # dwarfdump may print DIE references CU-relative; try absolute too.
            for cand in (raw, die.get("cu_start", 0) + raw):
                tgt = by_offset.get(cand)
                if tgt is not None:
                    n, src = resolve_name(tgt, seen)
                    if n:
                        return (n, src)
                    break
        return (None, None)

    def qualified(die):
        n, src = resolve_name(die, set())
        if not n:
            return None
        parts = []
        cur = src["parent"] if src else None
        seen = set()
        while cur is not None and cur["offset"] not in seen:
            seen.add(cur["offset"])
            if cur["tag"] in (
                "DW_TAG_namespace",
                "DW_TAG_class_type",
                "DW_TAG_structure_type",
                "DW_TAG_union_type",
            ):
                an, _src = resolve_name(cur, set())
                if an:
                    parts.append(an)
            cur = cur["parent"]
        parts.reverse()
        parts.append(n)
        return "::".join(parts)

    oracle = {}
    for die in dies:
        if die["tag"] == "DW_TAG_subprogram" and die["pc"] is not None:
            q = qualified(die)
            if q:
                oracle.setdefault(q, set()).add(die["pc"])
    return oracle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", required=True)
    ap.add_argument("--dwarfdump", required=True)
    ap.add_argument("--r2sr-bin", required=True)
    ap.add_argument("--r2sr-out")
    ap.add_argument("--source")
    ap.add_argument("--funcs", default="entry_func,helper_calc")
    ap.add_argument("--check-lines", action="store_true")
    args = ap.parse_args()

    if args.r2sr_out:
        with open(args.r2sr_out) as f:
            r2sr_text = f.read()
    else:
        cmd = [args.r2sr_bin, args.so]
        if args.check_lines:
            cmd.append("--rows")
        _rc, r2sr_text = run(cmd)
    summary_has, r2sr_funcs, r2sr_rows = parse_r2sr(r2sr_text)

    _rc, dump_text = run([args.dwarfdump, "--debug-info", args.so])
    oracle = parse_dwarfdump(dump_text)
    oracle_pairs = {(n, va) for n, vas in oracle.items() for va in vas}

    print(f"so={args.so}")
    print(f"r2sr: has={summary_has} dwarf_functions={len(r2sr_funcs)}")
    print(f"llvm-dwarfdump oracle subprograms(name+pc)={len(oracle_pairs)}")

    failed = False
    if not oracle_pairs:
        if summary_has != 0:
            print("FAIL: oracle found no DWARF subprograms but r2sr does not report none")
            failed = True
        else:
            print("note: no DWARF subprograms in oracle (stripped?) - r2sr agrees")
    else:
        missing = sorted(oracle_pairs - r2sr_funcs)
        extra = sorted(r2sr_funcs - oracle_pairs)
        print(f"oracle subset of r2sr: missing={len(missing)} extra_in_r2sr={len(extra)}")
        for n, va in missing[:10]:
            print(f"  MISSING {n} @ {va:#x}")
        for n, va in extra[:10]:
            print(f"  extra   {n} @ {va:#x}")
        if extra:
            shown = 0
            for line in dump_text.splitlines():
                if ("specification" in line or "abstract_origin" in line) and shown < 8:
                    print(f"  oracle-ref: {line.strip()}")
                    shown += 1
        if missing:
            print("FAIL: r2sr is missing DWARF subprograms present in llvm-dwarfdump")
            failed = True

    if args.check_lines:
        _rc, line_text = run([args.dwarfdump, "--debug-line", args.so])
        oracle_rows = parse_oracle_lines(line_text)
        print(f"line rows: oracle={len(oracle_rows)} r2sr={len(r2sr_rows)}")
        missing_rows = sorted(oracle_rows - r2sr_rows)
        extra_rows = sorted(r2sr_rows - oracle_rows)
        print(f"oracle rows subset of r2sr: missing={len(missing_rows)} extra_in_r2sr={len(extra_rows)}")
        for va, ln, col in missing_rows[:10]:
            print(f"  MISSING row {va:#x} line={ln} col={col}")
        for va, ln, col in extra_rows[:10]:
            print(f"  extra   row {va:#x} line={ln} col={col}")
        if missing_rows:
            print("FAIL: r2sr is missing line rows present in llvm-dwarfdump")
            failed = True

    if args.source and oracle and not args.check_lines:
        with open(args.source) as f:
            src_lines = f.read().splitlines()
        src_base = os.path.basename(args.source)
        for fname in [s.strip() for s in args.funcs.split(",") if s.strip()]:
            decl_line = None
            pat = re.compile(r"\b" + re.escape(fname) + r"\s*\(")
            for i, l in enumerate(src_lines, 1):
                if pat.search(l):
                    decl_line = i
                    break
            if decl_line is None or fname not in oracle:
                print(f"FAIL: {fname} not found in source/oracle")
                failed = True
                continue
            va = sorted(oracle[fname])[0]
            _rc, out = run([args.r2sr_bin, args.so, "--lookup", hex(va)])
            got = None
            for line in out.splitlines():
                if line.startswith("LINE\t"):
                    got = line.split("\t", 2)[2] if line.count("\t") >= 2 else ""
            ok = False
            if got:
                loc_parts = got.rsplit(":", 2)
                ok = (
                    len(loc_parts) == 3
                    and os.path.basename(loc_parts[0]) == src_base
                    and loc_parts[1] == str(decl_line)
                )
            expect_file = src_base
            print(f"line-check {fname} @{va:#x}: expect {expect_file}:{decl_line} got {got} -> {'ok' if ok else 'FAIL'}")
            if not ok:
                failed = True

    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
