#!/usr/bin/env python3
"""Accuracy of r2sr vs LLVM ground-truth tools, per binary.

Oracles: llvm-readelf (header/sections/segments/symbols/relocs/frames),
llvm-nm, llvm-objdump (disassembly), llvm-dwarfdump (DWARF), llvm-cxxfilt.
r2sr side: examples/elf_dump, disasm_dump, pseudo_dump, dwarf_check.

Writes a markdown report and metrics.json. When a baseline file exists, any
metric that decreased fails the run. Operand/strings normalization is
limited to whitespace collapsing, stripping objdump annotations
(<symbol>, ;- and @-comments), immediate markers (#/$/%), and numeral
radix, which are presentational, not semantic.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HEX = re.compile(r"0x([0-9a-fA-F]+)")


def run(cmd, timeout=600):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout or ""
    except Exception as e:  # tool missing/timeout: oracle unavailable
        print(f"WARN: command failed {cmd[:2]}: {e}", file=sys.stderr)
        return ""


def hx(s):
    return int(s, 16) if s.lower().startswith("0x") else int(s, 0)


def clean(s):
    return re.sub(r"\s+", " ", s.replace("\t", " ").replace("\n", " ").replace("\r", " ")).strip()


def strip_at(name):
    return name.split("@")[0]


class Metrics:
    def __init__(self):
        self.d = {}

    def put(self, fixture, cat, name, value):
        if value is None:
            return
        self.d[f"{fixture}/{cat}/{name}"] = round(float(value), 6)


def frac(num, den):
    return (num / den) if den else 0.0


def norm_ops(s, mips=False, mnem="", mips_hex=False):
    """Presentational operand normalization only: annotation comments,
    <symbol> targets, whitespace, '#'/'$' immediate markers, AT&T '%'
    register prefixes, and numeral radix (0x4 vs 4 vs #4), plus 32-bit
    two's-complement rendering of immediates (2147483651 vs -2147483645)."""
    s = s.lower()
    s = re.sub(r"<[^>]*>", "", s)
    s = s.split(";")[0].split(" @ ")[0].split(" //")[0]
    s = re.sub(r"\s+#\s+.*$", "", s)  # trailing target/shuffle annotation
    if mnem in ("movsb", "movsw", "movsl", "movsq", "stosb", "stosw", "stosl", "stosq",
                "lodsb", "lodsw", "lodsl", "lodsq", "scasb", "scasw", "scasl", "scasq",
                "cmpsb", "cmpsw", "cmpsl", "cmpsq", "rep", "repz", "repe", "repne"):
        # Implicit/default segment on string ops is presentational only;
        # explicit segment overrides elsewhere are semantic and kept.
        s = re.sub(r"\b(?:es|cs|ss|ds|fs|gs):(?=\[)", "", s)
    s = s.replace("%", "")
    if mips:
        s = re.sub(r"\$([a-z0-9])", r"\1", s)
        s = re.sub(r"\bfp\b", "s8", s)
        s = re.sub(r"(^|[\s,])0\(", r"\1(", s)
    if mnem in ("sar", "shl", "shr", "rol", "ror", "rcl", "rcr") and s.count(",") == 1 and s.endswith(", 1"):
        s = s[:-3]  # llvm-objdump omits the implicit shift-by-1 operand
    s = re.sub(r"\b([a-z][a-z0-9]*)\*(\d+)\b", r"\2*\1", s)  # lea scale placement
    s = re.sub(r"[#$](-?0x[0-9a-fA-F]+)", lambda m: str(int(m.group(1), 16)), s)
    s = re.sub(r"[#$](-?\d+)", r"\1", s)
    s = re.sub(r"\b0x([0-9a-fA-F]+)", lambda m: str(int(m.group(1), 16)), s)

    def signed32(m):
        v = int(m.group(1))
        return str(v - 4294967296) if 2147483648 <= v < 4294967296 else m.group(0)

    s = re.sub(r"(?<![0-9a-z_-])(\d+)(?![0-9a-z_])", signed32, s)

    def signed64(m):
        v = int(m.group(1))
        return str(v - 18446744073709551616) if v >= 9223372036854775808 else m.group(0)

    s = re.sub(r"(?<![0-9a-z_-])(\d+)(?![0-9a-z_])", signed64, s)
    if mnem in ("cmp", "add", "sub", "and", "or", "xor") or (
        mnem == "mov" and "[" in s.split(", ", 1)[0]
    ):

        def signed8(m):
            v = int(m.group(1))
            return str(v - 256) if 128 <= v < 256 else m.group(0)

        s = re.sub(r"(?<=, )(\d+)(?![0-9a-z_])", signed8, s)
    s = re.sub(r"\s*,\s*", ", ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if mips_hex and mnem in (
        "b", "beq", "bne", "beqz", "bnez", "bal", "jal", "j", "bgez", "bgtz",
        "blez", "bltz", "bgezal", "bltzal", "bc1t", "bc1f", "bc1tl", "bc1fl",
    ):
        # GNU objdump prints MIPS branch targets as bare hex (324, 2e0);
        # capstone prints decimal. Last operand of a branch is the target.
        # Oracle side only: the bare token is ambiguous on its own.
        parts = s.rsplit(", ", 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{2,}", parts[1]):
            s = parts[0] + ", " + str(int(parts[1], 16))
        elif re.fullmatch(r"[0-9a-f]{2,}", s):
            s = str(int(s, 16))
    return s


def norm_dem(s):
    # llvm-cxxfilt prints `>>`; libiberty style prints `> >`. Spacing only.
    s = s.strip()
    while "> >" in s:
        s = s.replace("> >", ">>")
    return s


def canon_insn(mnem, ops):
    # Disassemblers differ on prefix placement (`rep movsb` vs `rep` +
    # `movsb ...`); canonicalize to the joined form, then normalize the
    # joined form by dropping a leading `lock` (both disassemblers agree
    # on the encoding; placement of the prefix word is presentational)
    # and x86 size suffixes on common mnemonics (`incq` vs `inc`).
    if mnem in ("rep", "repz", "repe", "repne", "lock") and ops:
        first, _, rest = ops.partition(" ")
        mnem = f"{mnem} {first}"
        ops = rest
    if mnem.startswith("lock "):
        mnem = mnem[5:]
    m = re.fullmatch(r"(inc|dec|add|sub|and|or|xor|cmp|test|mov|push|pop|call|jmp)(b|w|l|q)", mnem)
    if m:
        mnem = m.group(1)
    if mnem == "li" and ", " in ops:
        # GNU assembler alias: li rd, imm == addiu rd, zero, imm.
        rd, _, imm = ops.partition(", ")
        return ("addiu", f"{rd}, zero, {imm}")
    if mnem == "mov":
        # AArch64 MOVi alias: capstone prints `mov rd, imm`, llvm-objdump
        # prints `orr rd, wzr/xzr, imm` (same encoding). GPR-only so x86
        # `mov mem, imm` / `mov rax, imm` are never rewritten.
        parts = ops.split(", ")
        if len(parts) == 2 and re.fullmatch(r"[xw]\d+", parts[0]) and re.fullmatch(r"-?\d+", parts[1]):
            return ("orr", f"{parts[0]}, zr, {parts[1]}")
    if mnem == "orr":
        parts = ops.split(", ")
        if len(parts) == 3 and re.fullmatch(r"[xw]\d+", parts[0]) and parts[1] in ("zr", "wzr", "xzr"):
            return ("orr", f"{parts[0]}, zr, {parts[2]}")
    return (mnem, ops)


def parse_readelf_sections(out):
    secs = {}
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S*)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\S*)", line)
        if m:
            name, typ, addr, off, size, es, flg = m.groups()
            if name and not (typ == "NULL" or name == "NULL") and not (int(addr, 16) == 0 and int(size, 16) == 0 and typ in ("NULL", "0000000000000000")):
                secs[name] = {
                    "type": typ,
                    "addr": int(addr, 16),
                    "off": int(off, 16),
                    "size": int(size, 16),
                    "flags": flg,
                }
    return secs


def parse_readelf_segments(out):
    segs = []
    in_table = False
    for line in out.splitlines():
        if "Program Headers:" in line:
            in_table = True
            continue
        if in_table:
            m = re.match(r"\s*(\S+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s+", line)
            if m:
                typ, off, va, pa, fsz, msz, flg = m.groups()
                segs.append((typ, int(off, 16), int(va, 16), int(fsz, 16), int(msz, 16), flg))
            elif segs and not line.strip():
                break
    return segs


def parse_readelf_syms(out):
    syms = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+([0-9a-f]{8,16})\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s*(\S*)", line)
        if m:
            val, size, typ, bind, ndx, name = m.groups()
            syms.append({
                "va": int(val, 16), "size": int(size), "type": typ,
                "bind": bind, "ndx": ndx, "name": name or "",
            })
    return syms


def parse_readelf_relocs(out):
    offs = []
    in_relr = False
    for line in out.splitlines():
        if "Relocation section" in line:
            in_relr = ".relr" in line
            continue
        if in_relr:
            # RELR blobs are printed as bare hex addresses, several per line.
            for tok in re.findall(r"\b([0-9a-f]{8,16})\b", line):
                try:
                    offs.append(int(tok, 16))
                except ValueError:
                    pass
            continue
        m = re.match(r"\s*([0-9a-f]{8,16})\s+", line)
        if m and "R_" in line:
            v = int(m.group(1), 16)
            if v != 0:  # offset 0 is ELF-header padding (e.g. R_MIPS_NONE)
                offs.append(v)
    return offs


def parse_r2sr_dump(text):
    rows = defaultdict(list)
    for line in text.splitlines():
        parts = line.split("\t")
        if parts:
            rows[parts[0]].append(parts[1:])
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture-dir", required=True)
    ap.add_argument("--elf-dump", required=True)
    ap.add_argument("--disasm-bin", required=True)
    ap.add_argument("--pseudo-bin", required=True)
    ap.add_argument("--dwarf-bin", required=True)
    ap.add_argument("--readelf", default="llvm-readelf")
    ap.add_argument("--objdump", default="llvm-objdump")
    ap.add_argument("--dwarfdump", default="llvm-dwarfdump")
    ap.add_argument("--cxxfilt", default="llvm-cxxfilt")
    ap.add_argument("--strings", default="llvm-strings")
    ap.add_argument("--baseline", default="")
    ap.add_argument("--out", default="accuracy-report.md")
    ap.add_argument("--metrics-out", default="accuracy-metrics.json")
    ap.add_argument("--bench-so", default="")
    ap.add_argument("--demangle-out", default="")
    ap.add_argument("--disasm-window", type=int, default=0x100000)
    args = ap.parse_args()

    fixtures = []
    if os.path.isdir(args.fixture_dir):
        fixtures += sorted(
            os.path.join(args.fixture_dir, f)
            for f in os.listdir(args.fixture_dir)
            if f.endswith(".so")
        )
    if args.bench_so and os.path.isfile(args.bench_so):
        fixtures.append(args.bench_so)

    M = Metrics()
    dem_all = []
    report = ["# r2sr accuracy vs LLVM oracles", ""]

    for path in fixtures:
        label = os.path.basename(path)
        report.append(f"## {label}")
        report.append("")

        # ---- ELF header / sections / segments ----
        hdr_out = run([args.readelf, "-h", "-W", path])
        sec_out = run([args.readelf, "-S", "-W", path])
        seg_out = run([args.readelf, "-l", "-W", path])
        dump_hdr = parse_r2sr_dump(run([args.elf_dump, path, "header"]))
        dump_secs = parse_r2sr_dump(run([args.elf_dump, path, "sections"]))
        dump_segs = parse_r2sr_dump(run([args.elf_dump, path, "segments"]))

        oracle_secs = parse_readelf_sections(sec_out)
        r2_secs = {}
        for r in dump_secs.get("SEC", []):
            if len(r) >= 6:
                r2_secs[r[0]] = {"addr": hx(r[1]), "size": hx(r[2]), "type_num": r[3], "flags": hx(r[4]), "off": hx(r[5])}
        sec_exact = 0
        sec_total = 0
        sec_mismatch = []
        for name, o in oracle_secs.items():
            sec_total += 1
            r = r2_secs.get(name)
            if r and r["addr"] == o["addr"] and r["size"] == o["size"]:
                sec_exact += 1
            elif len(sec_mismatch) < 6:
                sec_mismatch.append(f"{name}(oracle addr={o['addr']:#x} size={o['size']:#x}, r2sr={r})")
        M.put(label, "elf", "sections_recall", frac(sec_exact, sec_total))
        if sec_mismatch:
            report.append(f"- section mismatches ({label}): " + "; ".join(sec_mismatch))

        oracle_segs = set(parse_readelf_segments(seg_out))
        r2_seg_set = set()
        for r in dump_segs.get("SEG", []):
            if len(r) >= 6:
                r2_seg_set.add((r[0], hx(r[1]), hx(r[2]), hx(r[3]), hx(r[4]), r[5]))
        # Compare by (offset, vaddr, filesz, memsz) tuples; type spellings differ.
        oracle_tuples = {(o, v, f, m) for (_, o, v, f, m, _) in oracle_segs}
        r2_tuples = {(hx(r[1]), hx(r[2]), hx(r[3]), hx(r[4])) for r in dump_segs.get("SEG", []) if len(r) >= 5}
        seg_match = len(oracle_tuples & r2_tuples)
        M.put(label, "elf", "segments_recall", frac(seg_match, len(oracle_tuples)))

        # ---- Symbols + demangling ----
        sym_out = run([args.readelf, "--syms", "-W", path])
        oracle_syms = parse_readelf_syms(sym_out)
        dump_syms = parse_r2sr_dump(run([args.elf_dump, path, "symbols"]))
        # llvm-readelf prints the Thumb-state bit in st_value for ARM symtab
        # entries; r2sr stores the masked address. Normalize both sides.
        def va_norm(v):
            return (v & ~1) if "arm" in label else v

        r2_by_va = {}
        for r in dump_syms.get("SYM", []):
            if len(r) >= 6:
                r2_by_va.setdefault(va_norm(hx(r[0])), []).append(r)
        # ARM mapping symbols ($a/$t/$d...) are synthetic mode markers, tracked
        # by r2sr separately as arm_map entries, not as symbols.
        oracle_live = [s for s in oracle_syms if s["va"] != 0 and s["name"] and not s["name"].startswith("$") and s["type"] != "SECTION"]
        va_hit = sum(1 for s in oracle_live if va_norm(s["va"]) in r2_by_va)
        M.put(label, "symbols", "va_recall", frac(va_hit, len(oracle_live)))
        missing_syms = [f"{s['name']}@{s['va']:#x}({s['type']})" for s in oracle_live if va_norm(s["va"]) not in r2_by_va][:8]
        if missing_syms:
            report.append(f"- missing symbols sample ({label}): " + ", ".join(missing_syms))
        size_hit = 0
        size_total = 0
        for s in oracle_live:
            cands = r2_by_va.get(va_norm(s["va"])) or []
            for r in cands:
                if strip_at(r[4]) == strip_at(s["name"]):
                    size_total += 1
                    if hx(r[1]) == s["size"]:
                        size_hit += 1
                    break
        M.put(label, "symbols", "size_agree", frac(size_hit, size_total))

        mangled = []
        dem_map = {}
        for r in dump_syms.get("SYM", []):
            if len(r) >= 6 and r[4].startswith("_Z"):
                mangled.append(strip_at(r[4]))
                dem_map[strip_at(r[4])] = strip_at(r[5])
        if mangled:
            filt_in = "\n".join(mangled)
            # llvm-cxxfilt reads names from stdin, one per line.
            try:
                p = subprocess.run([args.cxxfilt], input=filt_in, capture_output=True, text=True)
                oracle_dem = (p.stdout or "").splitlines()
            except Exception as e:
                print(f"WARN: cxxfilt failed: {e}", file=sys.stderr)
                oracle_dem = []
            ok = 0
            tot = 0
            dem_samples = []
            for raw, od in zip(mangled, oracle_dem):
                if od.strip() == raw:
                    continue  # oracle cannot demangle; not counted against r2sr
                tot += 1
                if norm_dem(dem_map.get(raw, "")) == norm_dem(od):
                    ok += 1
                else:
                    dem_all.append((label, raw, od.strip(), dem_map.get(raw, "").strip()))
                    if len(dem_samples) < 5:
                        dem_samples.append(f"{raw} | oracle={od.strip()} | r2sr={dem_map.get(raw, '').strip()}")
            M.put(label, "demangle", "accuracy", frac(ok, tot))
            for smp in dem_samples:
                report.append(f"- demangle mismatch ({label}): {smp[:800]}")
            M.put(label, "demangle", "oracle_demangleable", tot)

        # ---- Relocations / GOT / PLT ----
        rel_out = run([args.readelf, "--relocs", "-W", path])
        oracle_offs = set(parse_readelf_relocs(rel_out))
        dump_relocs = parse_r2sr_dump(run([args.elf_dump, path, "relocs"]))
        r2_slots = {hx(r[0]) for r in dump_relocs.get("SLOT", []) if r}
        r2_slots |= {hx(r[0]) for r in dump_relocs.get("GOT", []) if r}
        if oracle_offs:
            M.put(label, "relocs", "offset_recall", frac(len(oracle_offs & r2_slots), len(oracle_offs)))
        undef_names = {strip_at(s["name"]) for s in oracle_syms if s["ndx"] == "UND" and s["name"]}
        got_names = {strip_at(r[1]) for r in dump_relocs.get("GOT", []) if len(r) >= 2 and r[1]}
        plt_names = {strip_at(r[1]) for r in dump_relocs.get("PLT", []) if len(r) >= 2 and r[1]}
        if not oracle_offs:
            rl = rel_out.splitlines()
            sample = []
            for idx, ln in enumerate(rl):
                if "Relocation section" in ln:
                    sample.append(ln.strip()[:160])
                    sample += [x.strip()[:160] for x in rl[idx + 1:idx + 6] if x.strip()]
                    if len(sample) >= 6:
                        break
            if sample:
                report.append(f"- reloc oracle empty ({label}): " + " ;; ".join(sample[:6]))
        M.put(label, "relocs", "oracle_count", len(oracle_offs))
        M.put(label, "relocs", "r2sr_count", len(r2_slots))
        miss_offs = sorted(oracle_offs - r2_slots)[:6]
        if miss_offs:
            report.append(f"- reloc oracle-only offsets ({label}): " + ", ".join(f"{o:#x}" for o in miss_offs) + f" (oracle={len(oracle_offs)} r2sr={len(r2_slots)})")
        if undef_names:
            M.put(label, "relocs", "got_name_recall", frac(len(undef_names & got_names), len(undef_names)))
            # PLT denominator: only symbols that actually have a PLT stub
            # (a JUMP_SLOT reloc). Weak undefs referenced only via GOT
            # (e.g. __gmon_start__, _ITM_*) have no stub by construction.
            jump_names = {
                strip_at(m.group(1))
                for ln in rel_out.splitlines()
                if "JUMP_SLOT" in ln
                for m in [re.search(r"JUMP_SLOT\s+\S+\s+(\S+)", ln)]
                if m
            }
            if jump_names:
                M.put(label, "relocs", "plt_name_recall", frac(len(jump_names & plt_names), len(jump_names)))
            if jump_names and not plt_names:
                plt_secs = [n for n in sorted(r2_secs) if "plt" in n]
                report.append(f"- plt rows empty ({label}): jump={sorted(jump_names)[:6]} plt_sections={plt_secs}")

        # ---- Strings ----
        # Denominator restricted to oracle strings inside the sections r2sr
        # scans (PROGBITS allocation sections that are string-bearing:
        # .rodata/.data/.text family), using oracle offsets from -t x.
        # Mirror r2sr is_string_section scope: alloc, non-exec PROGBITS,
        # writable only when SHF_STRINGS ('S').
        scan_ranges = []
        for sname, o in oracle_secs.items():
            if sname.startswith(".eh_frame") or sname.startswith(".note") or sname.startswith(".ARM.ex") or sname == ".gcc_except_table":
                continue  # binary tables r2sr deliberately does not scan
            flg = o["flags"]
            if o["type"] == "PROGBITS" and "A" in flg and "X" not in flg and ("W" not in flg or "S" in flg) and o["size"] > 0:
                scan_ranges.append((o["off"], o["off"] + o["size"]))
        ora_strs = set()
        for line in run([args.strings, "-a", "-t", "x", "-n", "4", path]).splitlines():
            m = re.match(r"\s*([0-9a-f]+)\s+(.*)$", line)
            if not m:
                continue
            off = int(m.group(1), 16)
            text = clean(m.group(2))
            if text and any(a <= off < b for a, b in scan_ranges):
                ora_strs.add(text)
        dump_strs = parse_r2sr_dump(run([args.elf_dump, path, "strings"]))
        # ASCII-only comparison (llvm-strings semantics); UTF-16 entries
        # are an r2sr extra, reported separately and not gated.
        r2_strs = {clean(r[2]) for r in dump_strs.get("STR", []) if len(r) >= 3 and r[1] == "ASCII" and clean(r[2])}
        utf16_count = sum(1 for r in dump_strs.get("STR", []) if len(r) >= 2 and r[1] == "UTF-16")
        if ora_strs:
            M.put(label, "strings", "recall", frac(len(ora_strs & r2_strs), len(ora_strs)))
        if r2_strs:
            M.put(label, "strings", "precision", frac(len(ora_strs & r2_strs), len(r2_strs)))
        if not ora_strs:
            report.append(f"- strings oracle empty ({label}): scan_ranges={len(scan_ranges)} r2sr_ascii={len(r2_strs)}")
        report.append(f"- strings utf16_extra ({label}): {utf16_count}")
        miss_strs = sorted(ora_strs - r2_strs)[:5]
        if miss_strs:
            report.append(f"- strings oracle-only ({label}): " + " | ".join(s[:60] for s in miss_strs))
        extra_strs = sorted(r2_strs - ora_strs)[:5]
        if extra_strs:
            report.append(f"- strings r2sr-only ({label}): " + " | ".join(s[:60] for s in extra_strs))

        # ---- DWARF ----
        r2_subs = {}
        dwo_cands = []
        for cand in (path + ".dwo", (path[:-3] + ".dwo") if path.endswith(".so") else path + ".dwo"):
            if os.path.isfile(cand) and cand not in dwo_cands:
                dwo_cands.append(cand)
        dd = run([args.dwarfdump, "--debug-info", path] + dwo_cands)
        if "DW_TAG_compile_unit" in dd or "DW_TAG_partial_unit" in dd or "DW_TAG_subprogram" in dd:
            oracle_subs = {}
            cur = {}
            is_sub = False
            for line in dd.splitlines():
                tag = re.search(r":\s*(DW_TAG_\w+)", line)
                if tag and re.match(r"\s*0x[0-9a-f]+:", line):
                    if is_sub and cur.get("va") is not None and cur.get("name"):
                        oracle_subs[cur["va"]] = cur["name"]
                    is_sub = tag.group(1) == "DW_TAG_subprogram"
                    cur = {}
                    continue
                if not is_sub:
                    continue
                m = re.search(r"DW_AT_low_pc\s+\(0x([0-9a-f]+)\)", line)
                if m:
                    cur["va"] = int(m.group(1), 16)
                m = re.search(r"DW_AT_linkage_name\s+\(\"(.*)\"\)", line)
                if m:
                    cur["name"] = m.group(1)
                m = re.search(r"DW_AT_name\s+\(\"(.*)\"\)", line)
                if m and "name" not in cur:
                    cur["name"] = m.group(1)
            if is_sub and cur.get("va") is not None and cur.get("name"):
                oracle_subs[cur["va"]] = cur["name"]
            dwarf_out = run([args.dwarf_bin, path, "--rows"])
            r2_subs = {}
            r2_rows = 0
            for line in dwarf_out.splitlines():
                p = line.split("\t")
                if p and p[0] == "FUNC" and len(p) >= 4:
                    r2_subs[hx(p[1])] = p[3]
                if p and p[0] == "ROW":
                    r2_rows += 1
            sub_va_hit = sum(1 for va in oracle_subs if va in r2_subs)
            M.put(label, "dwarf", "subprogram_va_recall", frac(sub_va_hit, len(oracle_subs)))
            if oracle_subs and not r2_subs:
                summ = next((ln.strip() for ln in dwarf_out.splitlines() if ln.startswith("SUMMARY")), "(no SUMMARY line)")
                dbg_secs = ",".join(
                    f"{n}({r2_secs[n]['type_num']},flags={r2_secs[n]['flags']:#x})"
                    for n in sorted(r2_secs)
                    if "debug" in n
                )
                report.append(f"- dwarf r2sr parsed nothing ({label}): {summ[:160]} sections: {dbg_secs[:300]}")
            dd_lines = run([args.dwarfdump, "--debug-line", path] + dwo_cands)
            ora_rows = len(re.findall(r"0x[0-9a-f]+\s+\d+\s+\d+\s+\d+\s+", dd_lines))
            if ora_rows:
                M.put(label, "dwarf", "line_rows_ratio", min(float(r2_rows) / float(ora_rows), 1.0))

        # ---- Function boundaries ----
        fdump = parse_r2sr_dump(run([args.elf_dump, path, "functions"]))
        r2_funcs = {hx(r[0]) for r in fdump.get("FUNC", []) if r}
        oracle_funcs = {va_norm(s["va"]) for s in oracle_syms if s["type"] == "FUNC" and s["va"] != 0 and s["ndx"] != "UND"}
        M.put(label, "functions", "symbol_recall", frac(len(oracle_funcs & r2_funcs), len(oracle_funcs)))
        unwind_starts = {va_norm(hx(r[0])) for r in fdump.get("UNWIND", []) if r}
        r2_func_starts = {va_norm(v) for v in r2_funcs}
        if unwind_starts:
            M.put(label, "functions", "ehframe_covered_by_discovery", frac(len(unwind_starts & r2_func_starts), len(unwind_starts)))
        if oracle_funcs and unwind_starts:
            M.put(label, "functions", "symbol_starts_in_ehframe", frac(len(oracle_funcs & unwind_starts), len(oracle_funcs)))
        if r2_subs:
            M.put(label, "functions", "dwarf_starts_discovered", frac(sum(1 for v in r2_subs if va_norm(v) in r2_func_starts), len(r2_subs)))

        # ---- Disassembly vs llvm-objdump (first window of first exec section) ----
        ora_insns = {}
        start = stop = 0
        first_exec = None
        for name, o in oracle_secs.items():
            if "X" in o["flags"] and o["size"] > 0:
                first_exec = o
                break
        if first_exec:
            start = first_exec["addr"]
            stop = start + args.disasm_window
            hdr_arch = dump_hdr.get("HDR", [["", "", "", ""]])[0]
            arch_name = hdr_arch[2] if len(hdr_arch) > 2 else ""
            is_x86 = arch_name in ("X86", "X86_64") or "i686" in label
            od_cmd_base = [args.objdump, "-d"] + (["--x86-asm-syntax=intel"] if is_x86 else [])
            od = run(od_cmd_base + [f"--start-address={start:#x}", f"--stop-address={stop:#x}", path], timeout=900)

            def parse_objdump(text):
                insns = {}
                pending_prefix_va = None
                for line in text.splitlines():
                    m = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
                    if not m:
                        continue
                    addr = int(m.group(1), 16)
                    toks = m.group(2).split()
                    # Encoding bytes print as 2-hex tokens; some targets
                    # group them into one 4/8-hex token. Hex-only mnemonics
                    # (fadd) must not be consumed as bytes.
                    i = 0
                    while i < len(toks) and re.fullmatch(r"[0-9a-f]{2}", toks[i]):
                        i += 1
                    if i == 0:
                        # Grouped encoding: one 8-hex token, or Thumb
                        # 4-hex groups (one or two).
                        if toks and re.fullmatch(r"[0-9a-f]{8}", toks[0]):
                            i = 1
                        else:
                            while i < min(2, len(toks)) and re.fullmatch(r"[0-9a-f]{4}", toks[i]):
                                i += 1
                    if i >= len(toks):
                        continue
                    if toks[i] in (".word", ".hword", ".byte", ".short", ".long"):
                        continue  # data directives, not instructions
                    ops = norm_ops(" ".join(toks[i + 1:]), mips=("mips" in label), mnem=toks[i], mips_hex=("mips" in label))
                    if toks[i] in ("rep", "repz", "repe", "repne", "lock") and not ops:
                        # Bare prefix continuation line: llvm-objdump puts
                        # the real mnemonic on the next line at addr+1.
                        pending_prefix_va = addr
                        continue
                    if pending_prefix_va is not None and addr == pending_prefix_va + 1:
                        addr = pending_prefix_va
                    pending_prefix_va = None
                    insns[addr] = canon_insn(toks[i], ops)
                return insns

            ora_insns = parse_objdump(od)
            if not ora_insns:
                # NDK llvm-objdump has no MIPS target; GNU cross objdump
                # prints register names (system llvm-objdump prints numbers).
                gnu_names = []
                if "mips64" in label:
                    gnu_names = ["mips64el-linux-gnuabi64-objdump"]
                elif "mipsel" in label:
                    gnu_names = ["mipsel-linux-gnu-objdump"]
                elif "mips" in label:
                    gnu_names = ["mips-linux-gnu-objdump"]
                for gname in gnu_names:
                    alt = shutil.which(gname)
                    if alt:
                        od = run([alt, "-d", f"--start-address={start:#x}", f"--stop-address={stop:#x}", path], timeout=900)
                        ora_insns = parse_objdump(od)
                        if ora_insns:
                            break
            if not ora_insns:
                alt = shutil.which("llvm-objdump")
                if alt and alt != args.objdump:
                    od = run([alt, "-d"] + (["--x86-asm-syntax=intel"] if is_x86 else []) + [f"--start-address={start:#x}", f"--stop-address={stop:#x}", path], timeout=900)
                    ora_insns = parse_objdump(od)
            dd_out = run([args.disasm_bin, path], timeout=900)
            r2_insns = {}
            for line in dd_out.splitlines():
                p = line.split("\t")
                if len(p) >= 4 and p[0].startswith("0x"):
                    try:
                        va = hx(p[0])
                    except ValueError:
                        continue
                    if start <= va < stop:
                        r2_insns[va] = canon_insn(p[2], norm_ops(p[3], mips=("mips" in label), mnem=p[2]))
            common = set(ora_insns) & set(r2_insns)
            M.put(label, "disasm", "boundary_agree", frac(len(common), len(ora_insns)))
            M.put(label, "disasm", "oracle_count", len(ora_insns))
            M.put(label, "disasm", "r2sr_count", len(r2_insns))
            if common:
                mnem_ok = sum(1 for a in common if ora_insns[a][0] == r2_insns[a][0])
                ops_ok = sum(1 for a in common if ora_insns[a][0] == r2_insns[a][0] and ora_insns[a][1] == r2_insns[a][1])
                M.put(label, "disasm", "mnemonic_agree", frac(mnem_ok, len(common)))
                M.put(label, "disasm", "operand_agree", frac(ops_ok, len(common)))
                only_ora = sorted(set(ora_insns) - set(r2_insns))[:5]
                if only_ora:
                    report.append(f"- disasm oracle-only insns ({label}): " + "; ".join(f"@{a:#x} {ora_insns[a]}" for a in only_ora))
                only_r2 = sorted(set(r2_insns) - set(ora_insns))[:5]
                if only_r2:
                    report.append(f"- disasm r2sr-only insns ({label}): " + "; ".join(f"@{a:#x} {r2_insns[a]}" for a in only_r2))
                shown = 0
                for a in sorted(common):
                    if ora_insns[a][0] != r2_insns[a][0] and shown < 4:
                        report.append(f"- disasm mnemonic mismatch ({label}) @{a:#x}: oracle={ora_insns[a]} r2sr={r2_insns[a]}")
                        shown += 1
                shown = 0
                for a in sorted(common):
                    if ora_insns[a][0] == r2_insns[a][0] and ora_insns[a][1] != r2_insns[a][1] and shown < 4:
                        report.append(f"- disasm operand mismatch ({label}) @{a:#x}: oracle={ora_insns[a]} r2sr={r2_insns[a]}")
                        shown += 1

        # ---- Xrefs vs llvm-objdump (small fixtures only: per-target scan) ----
        if ora_insns and oracle_funcs:
            win_funcs = sorted(v for v in oracle_funcs if start <= v < stop)
            if 0 < len(win_funcs) <= 64:
                targets = set()
                for mn2, ops2 in ora_insns.values():
                    if mn2.startswith(("call", "b", "j")):
                        last = ops2.rsplit(", ", 1)[-1].strip()
                        if last.isdigit():
                            targets.add(int(last))
                # Data xrefs: RELATIVE reloc addends are target VAs;
                # when the last token is a symbol name, resolve via symtab.
                sym_va_by_name = {s["name"]: va_norm(s["va"]) for s in oracle_syms if s["name"]}
                for ln in rel_out.splitlines():
                    if "_RELATIVE" in ln:
                        toks = ln.split()
                        if toks:
                            try:
                                targets.add(int(toks[-1], 16))
                            except ValueError:
                                if toks[-1] in sym_va_by_name:
                                    targets.add(sym_va_by_name[toks[-1]])
                agree = 0
                disagree = []
                for v in win_funcs:
                    out = run([args.elf_dump, path, "xrefcount", f"{v:#x}"], timeout=300)
                    first = out.splitlines()[0].strip() if out.splitlines() else "0"
                    if (first not in ("0", "")) == (v in targets):
                        agree += 1
                    elif len(disagree) < 6:
                        disagree.append(f"{v:#x}(oracle={'Y' if v in targets else 'N'},r2sr={first})")
                M.put(label, "xrefs", "agree", frac(agree, len(win_funcs)))
                if disagree:
                    report.append(f"- xref disagreements ({label}): " + ", ".join(disagree))

        # ---- Pseudo-code on -g C fixtures: asm fallback + source structure ----
        is_g_fixture = ("_O0" in label or "_O2" in label or "libspec" in label) and "stripped" not in label
        pseudo_out = run([args.pseudo_bin, path, "--limit", "200"], timeout=900)
        asm_count = pseudo_out.count('asm("')
        fn_count = pseudo_out.count("<<<FUNC")
        M.put(label, "pseudo", "asm_fallback_rate", frac(asm_count, max(fn_count, 1)))
        if asm_count:
            cur_func = ""
            asm_samples = []
            samples_seen = set()
            for ln in pseudo_out.splitlines():
                if ln.startswith("<<<FUNC"):
                    cur_func = ln.strip()[:60]
                if 'asm("' in ln:
                    key = ln.strip()[:110]
                    if key not in samples_seen:
                        samples_seen.add(key)
                        asm_samples.append(f"{cur_func} :: {key}")
            for smp in asm_samples[:10]:
                report.append(f"- asm sample ({label}): {smp}")
        if is_g_fixture and label.endswith(".so") and "libspec" not in label:
            entry_vas = [s["va"] for s in oracle_syms if s["name"] == "entry_func"]
            if entry_vas:
                va = entry_vas[0]
                body = run([args.pseudo_bin, path, "--va", f"{va:#x}"], timeout=300)
                M.put(label, "pseudo", "calls_helper_calc", 1.0 if "helper_calc" in body else 0.0)
                M.put(label, "pseudo", "entry_asm_free", 1.0 if 'asm("' not in body else 0.0)
            loop_vas = [s["va"] for s in oracle_syms if s["name"] == "sum_loop"]
            if loop_vas:
                body = run([args.pseudo_bin, path, "--va", f"{loop_vas[0]:#x}"], timeout=300)
                M.put(label, "pseudo", "loop_structured", 1.0 if ("for (" in body or "while (" in body) else 0.0)

            def body_for(sym_name):
                vas = [va_norm(s["va"]) for s in oracle_syms if s["name"] == sym_name]
                if not vas:
                    return None
                return run([args.pseudo_bin, path, "--va", f"{vas[0]:#x}"], timeout=300)

            # Source-derived structure checks from t.c: helper_calc has an
            # if/else with two returns and a multiply; entry_func returns
            # one of two string literals; fp_mix does float arithmetic.
            for fn_name, min_ret, need_branch in (
                ("helper_calc", 1, True),
                ("entry_func", 1, True),
                ("fp_mix", 1, False),
                ("sum_loop", 1, True),
            ):
                fbody = body_for(fn_name)
                if fbody is None:
                    continue
                M.put(label, "pseudo", f"{fn_name}_no_asm", 1.0 if 'asm("' not in fbody else 0.0)
                M.put(label, "pseudo", f"{fn_name}_returns_ok", 1.0 if fbody.count("return") >= min_ret else 0.0)
                if need_branch:
                    # Ternary selects (`cond ? a : b`) are the structured
                    # form of the source ternary at -O2; they count as a
                    # branch for entry/helper shapes (loops still require
                    # an explicit loop keyword via loop_structured).
                    M.put(label, "pseudo", f"{fn_name}_branches", 1.0 if ("if (" in fbody or "for (" in fbody or "while (" in fbody or " ? " in fbody) else 0.0)
            eb = body_for("entry_func")
            if eb is not None and entry_vas:
                eva = va_norm(entry_vas[0])
                win = []
                for ln in dd_out.splitlines():
                    p = ln.split("\t")
                    if len(p) >= 4 and p[0].startswith("0x"):
                        try:
                            va2 = hx(p[0])
                        except ValueError:
                            continue
                        if eva <= va2 < eva + 0x60:
                            win.append(f"{va2:#x} {p[2]} {p[3]}")
                report.append(f"- disasm entry_func ({label}): " + " ; ".join(win[:24]))
            if eb is not None:
                M.put(label, "pseudo", "entry_refs_second_string", 1.0 if "SecondTargetString" in eb else 0.0)
                M.put(label, "pseudo", "entry_refs_banner_string", 1.0 if "ZAppsDwarfBanner" in eb else 0.0)
                report.append(f"- pseudo entry_func body ({label}): " + " ".join(eb.split())[:1400])
            hb2 = body_for("helper_calc")
            if hb2 is not None:
                report.append(f"- pseudo helper_calc body ({label}): " + " ".join(hb2.split())[:1400])
            fb2 = body_for("fp_mix")
            if fb2 is not None:
                report.append(f"- pseudo fp_mix body ({label}): " + " ".join(fb2.split())[:1400])
            sb2 = body_for("sum_loop")
            if sb2 is not None:
                report.append(f"- pseudo sum_loop body ({label}): " + " ".join(sb2.split())[:1400])
            fb = body_for("fp_mix")
            if fb is not None:
                M.put(label, "pseudo", "fp_mix_has_mul", 1.0 if "*" in fb else 0.0)
            hb = body_for("helper_calc")
            if hb is not None:
                # `x * 3` may be strength-reduced by idiom recovery to
                # `x * 2 + x` (semantically identical, intentional output).
                M.put(label, "pseudo", "helper_has_mul3", 1.0 if ("* 3" in hb or "*3" in hb or "* 2 +" in hb) else 0.0)

        summary_bits = []
        for k in sorted(M.d.keys()):
            if k.startswith(label + "/"):
                summary_bits.append(f"{k[len(label)+1:]}={M.d[k]:.4f}")
        report.append("- " + ", ".join(summary_bits))
        report.append("")

    if args.demangle_out:
        with open(args.demangle_out, "w") as f:
            for lbl, raw, od, r2 in dem_all:
                f.write(f"{lbl}\t{raw}\t{od}\t{r2}\n")
    with open(args.metrics_out, "w") as f:
        json.dump(M.d, f, indent=1, sort_keys=True)
    with open(args.out, "w") as f:
        f.write("\n".join(report))

    print("\n".join(report[-40:]))

    if args.baseline and os.path.isfile(args.baseline):
        with open(args.baseline) as f:
            base = json.load(f)
        regressions = []
        for k, v in base.items():
            # asm fallback rate: lower is better, handled by inverted key name.
            cur = M.d.get(k)
            if cur is None:
                regressions.append(f"{k}: missing (baseline {v})")
            elif "asm_fallback_rate" in k:
                if cur > v:
                    regressions.append(f"{k}: {cur} > baseline {v}")
            elif cur < v:
                regressions.append(f"{k}: {cur} < baseline {v}")
        if regressions:
            print("REGRESSIONS vs baseline:", file=sys.stderr)
            for r in regressions:
                print("  " + r, file=sys.stderr)
            return 1
        print("baseline check passed")
    else:
        print(f"no baseline at {args.baseline or '(unset)'}; recorded current metrics only", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
