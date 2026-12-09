#!/usr/bin/env python3
"""End-to-end accuracy comparison: r2sr vs radare2 (r2).

Disassembly: for a sample of functions (first N by VA from r2sr), compare
per-instruction streams — instruction-boundary agreement, mnemonic
agreement, and normalized operand agreement — and print classified
mismatches. Pseudo-code: compare r2sr decompiler output vs radare2 `pdc`
coverage and r2sr asm(...) fallback rate. Report-only: exits nonzero only
when a tool fails to produce usable output.
"""
import argparse
import bisect
import json
import re
import subprocess
import sys


def run(cmd, timeout=1200):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    return p.returncode, p.stdout


def norm_ops(s):
    s = s.lower()
    s = s.replace(" ptr", "")
    s = s.replace("#", "")
    s = re.sub(r"0x0+([0-9a-f])", r"0x\1", s)
    s = re.sub(r"\s+", "", s)
    return s


def parse_disasm_dump(text):
    insns = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            va = int(parts[0], 16)
            ln = int(parts[1])
        except ValueError:
            continue
        insns[va] = (ln, parts[2].strip().lower(), parts[3].strip())
    return insns


def parse_pseudo_dump(text):
    funcs = []
    cur = None
    for line in text.splitlines():
        if line.startswith("<<<FUNC "):
            m = re.match(r"<<<FUNC (0x[0-9a-fA-F]+) (0x[0-9a-fA-F]+) (.*)", line)
            if m:
                cur = {
                    "va": int(m.group(1), 16),
                    "end": int(m.group(2), 16),
                    "name": m.group(3).strip(),
                    "text": [],
                }
                funcs.append(cur)
            continue
        if line.startswith("<<<END"):
            cur = None
            continue
        if cur is not None:
            cur["text"].append(line)
    for f in funcs:
        f["text"] = "\n".join(f["text"])
    return funcs


def parse_pdfj_stream(text):
    """Parse concatenated JSON objects from repeated pdfj invocations."""
    decoder = json.JSONDecoder()
    out = []
    idx = 0
    n = len(text)
    while idx < n:
        while idx < n and text[idx] not in '{[':
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            idx += 1
            continue
        idx = end
        if isinstance(obj, dict) and isinstance(obj.get("ops"), list):
            out.append(obj)
    return out


def r2_function_disasm(r2_bin, so, vas):
    parts = ["e asm.syntax=intel"]
    for va in vas:
        parts.append(f"af @ {va:#x}")
        parts.append(f"pdfj @ {va:#x}")
    script = "; ".join(parts)
    _rc, out = run([r2_bin, "-q", "-c", script, "--", so])
    per_func = {}
    for obj in parse_pdfj_stream(out):
        base = obj.get("addr")
        if base is None:
            continue
        ops = {}
        for op in obj.get("ops", []):
            va = op.get("addr", op.get("offset"))
            dis = op.get("disasm", "")
            if va is None or not dis:
                continue
            # Strip trailing comment annotations r2 may append.
            dis = dis.split(" ;")[0].strip()
            sp = dis.find(" ")
            if sp < 0:
                mn, operands = dis.lower(), ""
            else:
                mn, operands = dis[:sp].lower(), dis[sp + 1:].strip()
            ops[int(va)] = (int(op.get("size", 0)), mn, operands)
        per_func[int(base)] = ops
    return per_func


def r2_pseudo(r2_bin, so, vas):
    parts = []
    for va in vas:
        parts.append(f"af @ {va:#x}")
        parts.append(f"pdc @ {va:#x}")
        parts.append("echo __FUNC_END__")
    script = "; ".join(parts)
    _rc, out = run([r2_bin, "-q", "-c", script, "--", so])
    chunks = out.split("__FUNC_END__")
    result = {}
    for va, chunk in zip(vas, chunks):
        result[va] = chunk.strip("\n")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--r2-bin", required=True)
    ap.add_argument("--disasm-bin", required=True)
    ap.add_argument("--pseudo-bin", required=True)
    ap.add_argument("--max-functions", type=int, default=150)
    ap.add_argument("--out")
    args = ap.parse_args()

    label = args.label or args.so
    lines = [f"## {label}", ""]

    _rc, dis_text = run([args.disasm_bin, args.so])
    r2sr_insns = parse_disasm_dump(dis_text)
    _rc, pseudo_text = run([args.pseudo_bin, args.so, "--sample", str(args.max_functions)])
    funcs = parse_pseudo_dump(pseudo_text)
    sampled = funcs[: args.max_functions]
    if not sampled:
        print(f"FATAL: no functions from pseudo_dump for {args.so}")
        sys.exit(1)
    vas = [f["va"] for f in sampled]

    r2_per_func = r2_function_disasm(args.r2_bin, args.so, vas)
    r2_insns = {}
    for ops in r2_per_func.values():
        r2_insns.update(ops)

    # Restrict r2sr linear stream to sampled ranges for boundary scoring.
    def in_sampled(va):
        return any(f["va"] <= va < f["end"] for f in sampled)

    r2sr_sampled = {va: v for va, v in r2sr_insns.items() if in_sampled(va)}
    both = set(r2sr_sampled) & set(r2_insns)
    union = set(r2sr_sampled) | set(r2_insns)
    boundary = (len(both) / len(union) * 100.0) if union else 100.0
    def mn_equal(va):
        a = r2sr_sampled[va][1]
        b = r2_insns[va][1]
        if a == b:
            return True
        # Capstone alias mov reg,#imm vs r2 raw orr reg,wzr,#imm: same encoding.
        if a == "mov" and b == "orr" and ("wzr" in r2_insns[va][2] or "xzr" in r2_insns[va][2]):
            return True
        # ARM condition-suffix presentation: bxeq vs bx, popeq vs pop.
        conds = ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
        return any(b == a + c or a == b + c for c in conds)

    mn_ok = sum(1 for va in both if mn_equal(va))
    mn_alias = sum(1 for va in both if r2sr_sampled[va][1] != r2_insns[va][1] and mn_equal(va))
    mn_pct = (mn_ok / len(both) * 100.0) if both else 100.0
    def ops_equal(va):
        a = r2sr_sampled[va]
        b = r2_insns[va]
        if norm_ops(a[2]) == norm_ops(b[2]):
            return True
        # r2 resolves RIP-relative operands to absolute addresses.
        ma = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-f]+)\]", a[2].lower())
        mb = re.search(r"\[(0x[0-9a-f]+)\]", b[2].lower())
        if ma and mb:
            disp = int(ma.group(2), 16) * (1 if ma.group(1) == "+" else -1)
            return va + a[0] + disp == int(mb.group(1), 16)
        # ARM/Thumb PC-relative literal loads resolve to absolute too.
        mp = re.search(r"\[pc,\s*#(-?(?:0x[0-9a-f]+|\d+))\]", a[2].lower())
        if mp and mb:
            tok = mp.group(1)
            disp = int(tok, 16) if "0x" in tok else int(tok, 10)
            target = int(mb.group(1), 16)
            # Thumb: Align(PC, 4) with PC = va + 4. ARM: PC = va + 8.
            return target in (((va + 4) & ~3) + disp, va + 8 + disp)
        return False

    op_ok = sum(
        1
        for va in both
        if r2sr_sampled[va][1] == r2_insns[va][1] and ops_equal(va)
    )
    op_pct = (op_ok / len(both) * 100.0) if both else 100.0

    lines.append(f"- sampled functions: {len(sampled)}")
    lines.append(f"- instructions: r2sr={len(r2sr_sampled)} radare2={len(r2_insns)} common={len(both)}")
    lines.append(f"- boundary agreement: {boundary:.2f}%")
    lines.append(f"- mnemonic agreement (common addrs): {mn_pct:.2f}% (incl. {mn_alias} alias-only)")
    lines.append(f"- operand agreement (normalized, common addrs): {op_pct:.2f}%")
    only_r2sr_all = set(r2sr_sampled) - set(r2_insns)
    only_r2_all = set(r2_insns) - set(r2sr_sampled)
    nop_pad = sum(1 for va in only_r2sr_all if r2sr_sampled[va][1] == "nop")
    r2_in_linear = sum(1 for va in only_r2_all if va in r2sr_insns)
    lines.append(
        f"- boundary breakdown: only-r2sr padding NOPs={nop_pad}, "
        f"only-r2 present in r2sr linear dump (extent diff)={r2_in_linear}, "
        f"only-r2 not decoded by r2sr anywhere={len(only_r2_all) - r2_in_linear}"
    )

    # Function-extent diagnostic: does r2's af extent exceed r2sr's known
    # function end? Gap-fill means r2sr size is too small; crossing the next
    # known function start means r2 merged adjacent functions.
    _rc, list_text = run([args.pseudo_bin, args.so, "--list"])
    bounds = sorted((f["va"], f["end"]) for f in parse_pseudo_dump(list_text))
    bound_vas = [b[0] for b in bounds]
    ext_gap = ext_cross = ext_insns = 0
    ext_samples = []
    for f in sampled:
        ops = r2_per_func.get(f["va"])
        if not ops:
            continue
        r2_end = max(v + ln for v, (ln, _m, _o) in ops.items())
        if r2_end <= f["end"]:
            continue
        extra = sum(1 for v in ops if v >= f["end"])
        idx = bisect.bisect_right(bound_vas, f["va"])
        nxt = bounds[idx][0] if idx < len(bounds) else None
        if nxt is not None and r2_end > nxt:
            ext_cross += 1
        else:
            ext_gap += 1
            ext_insns += extra
        if len(ext_samples) < 8:
            in_fn = sorted(v for v in r2sr_sampled if f["va"] <= v < f["end"])
            last = ""
            if in_fn:
                lv = in_fn[-1]
                last = f" last={r2sr_sampled[lv][1]} {r2sr_sampled[lv][2]}"
            ext_samples.append(
                f"{f['va']:#x} r2sr_end={f['end']:#x} r2_end={r2_end:#x} next={nxt if nxt is None else hex(nxt)} extra_insns={extra}{last}"
            )
    lines.append(
        f"- extent: r2 extends beyond r2sr end in {ext_gap + ext_cross} functions "
        f"(gap-fill={ext_gap} insns={ext_insns}, cross-next={ext_cross})"
    )
    for s in ext_samples:
        lines.append(f"  - {s}")
    lines.append("")

    only_r2sr = sorted(set(r2sr_sampled) - set(r2_insns))[:10]
    only_r2 = sorted(set(r2_insns) - set(r2sr_sampled))[:10]
    lines.append("### Boundary mismatches (sample)")
    for va in only_r2sr:
        ln, mn, ops = r2sr_sampled[va]
        lines.append(f"- only-r2sr {va:#x} len={ln} {mn} {ops}")
    for va in only_r2:
        ln, mn, ops = r2_insns[va]
        lines.append(f"- only-r2   {va:#x} len={ln} {mn} {ops}")
    if not only_r2sr and not only_r2:
        lines.append("- none")

    mn_bad = [va for va in sorted(both) if not mn_equal(va)][:10]
    lines.append("### Mnemonic mismatches (sample)")
    for va in mn_bad:
        lines.append(
            f"- {va:#x}: r2sr={r2sr_sampled[va][1]} {r2sr_sampled[va][2]} | r2={r2_insns[va][1]} {r2_insns[va][2]}"
        )
    if not mn_bad:
        lines.append("- none")

    def is_annotation(mn, r2_ops):
        if re.search(r"\b(sym|obj|str|fcn|loc|reloc|method|case|class)\.", r2_ops):
            return True
        if "[var_" in r2_ops:
            return True
        # Bare identifier branch/call targets are r2 symbol annotations.
        if (mn in ("b", "bl", "blr", "br", "call", "jmp", "cbz", "cbnz") or mn.startswith("b.")) and re.fullmatch(
            r"[a-z_][a-z0-9_.]*", r2_ops.strip()
        ):
            return True
        # adrp/adr with a bare symbol name instead of a numeric target.
        if mn in ("adr", "adrp") and re.fullmatch(r"[wx]\d+,\s*[a-z_][a-z0-9_.$]*", r2_ops.strip()):
            return True
        return False

    op_annotation = 0
    op_real_all = []
    for va in sorted(both):
        if not mn_equal(va):
            continue
        if r2sr_sampled[va][1] != r2_insns[va][1]:
            continue  # alias pair, already counted in the mnemonic line
        if ops_equal(va):
            continue
        if is_annotation(r2sr_sampled[va][1], r2_insns[va][2]):
            op_annotation += 1
        else:
            op_real_all.append(va)
    op_bad = op_real_all[:15]
    lines.append(f"- operand mismatches: annotation-only={op_annotation} real={len(op_real_all)}")
    lines.append("### Operand mismatches — real only (sample)")
    for va in op_bad:
        lines.append(
            f"- {va:#x} {r2sr_sampled[va][1]}: r2sr={r2sr_sampled[va][2]} | r2={r2_insns[va][2]}"
        )
    if not op_bad:
        lines.append("- none")
    lines.append("")

    # Pseudo-code metrics.
    r2sr_asm = sum(1 for f in sampled if 'asm("' in f["text"])
    r2sr_nonempty = sum(1 for f in sampled if f["text"].strip())
    r2_pseudo_map = r2_pseudo(args.r2_bin, args.so, vas)
    r2_nonempty = sum(1 for t in r2_pseudo_map.values() if t.strip())
    lines.append("### Pseudo-code")
    lines.append(f"- r2sr decompiled: {r2sr_nonempty}/{len(sampled)} functions")
    lines.append(f"- r2sr asm(...) fallback: {r2sr_asm}/{len(sampled)} ({(r2sr_asm / max(1, len(sampled)) * 100):.1f}%)")
    asm_mn = {}
    for f in sampled:
        for m in re.finditer(r'asm\("([a-z0-9_.]+)', f["text"]):
            asm_mn[m.group(1)] = asm_mn.get(m.group(1), 0) + 1
    if asm_mn:
        top = sorted(asm_mn.items(), key=lambda kv: -kv[1])[:12]
        lines.append(f"- r2sr asm fallback by mnemonic: {dict(top)}")
        texts = sorted({m.group(0) for f in sampled for m in re.finditer(r'asm\("[^"]*"\)', f["text"])})
        for t in texts[:8]:
            lines.append(f"- asm sample: {t}")
    def _demangled_params(name):
        depth = 0
        open_idx = None
        for i, c in enumerate(name):
            if c == "<":
                depth += 1
            elif c == ">":
                depth -= 1
            elif c == "(" and depth == 0:
                open_idx = i
                break
        if open_idx is None:
            return None
        depth = 0
        close_idx = None
        for i in range(open_idx, len(name)):
            c = name[i]
            if c in "(<":
                depth += 1
            elif c in ")>":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx is None:
            return None
        inner = name[open_idx + 1:close_idx].strip()
        count = 0
        if inner and inner != "void":
            count = 1
            d = 0
            for c in inner:
                if c in "<(":
                    d += 1
                elif c in ">)":
                    d -= 1
                elif c == "," and d == 0:
                    count += 1
        if "::" in name[:open_idx]:
            count += 1
        return count

    def _pseudo_params(text):
        m = re.search(r"^[^\n/][^\n]*\(([^)]*)\)\s*\{", text, re.M)
        if not m:
            return None
        inner = m.group(1).strip()
        if not inner or inner == "void":
            return 0
        return len([p for p in inner.split(",") if p.strip()])

    raw_occ = sum(f["text"].count("/* raw:") for f in sampled)
    raw_fns = sum(1 for f in sampled if "/* raw:" in f["text"])
    cond_occ = sum(
        len(re.findall(r"cond_[a-z]+", re.sub(r"/\*.*?\*/", "", f["text"], flags=re.S)))
        for f in sampled
    )
    goto_star = sum(f["text"].count("goto *(") for f in sampled)
    vcall_unres = sum(f["text"].count("vcall(") for f in sampled)
    fp_raw = sum(len(re.findall(r"[,(]\s*[qsd]\d{1,2}\s*[,)]", f["text"])) for f in sampled)
    def _is_void_header(text):
        for line in text.splitlines():
            if "{" in line and "(" in line:
                return line.strip().startswith("void ")
        return False

    junk_ret = sum(
        len(re.findall(r"return v\d+;", f["text"])) if _is_void_header(f["text"]) else 0
        for f in sampled
    )
    param_mm = 0
    param_checked = 0
    for f in sampled:
        exp = _demangled_params(f["name"])
        got = _pseudo_params(f["text"])
        if exp is not None and got is not None:
            param_checked += 1
            if abs(exp - got) >= 2:
                param_mm += 1
    lines.append(
        f"- pseudo defects: raw={raw_occ} occ/{raw_fns} fns, cond={cond_occ}, "
        f"goto*={goto_star}, vcall={vcall_unres}, fpRawArgs={fp_raw}, "
        f"junkReturns={junk_ret}, paramMismatch={param_mm}/{param_checked}"
    )
    lines.append(f"- radare2 pdc output: {r2_nonempty}/{len(sampled)} functions")
    for f in sampled[:2]:
        lines.append(f"#### {f['name']} @ {f['va']:#x} — r2sr")
        lines.append("```c")
        lines.append("\n".join(f["text"].splitlines()[:30]))
        lines.append("```")
        lines.append(f"#### {f['name']} @ {f['va']:#x} — radare2 pdc")
        lines.append("```c")
        lines.append("\n".join(r2_pseudo_map.get(f["va"], "").splitlines()[:30]))
        lines.append("```")
    lines.append("")

    report = "\n".join(lines)
    print(report)
    if args.out:
        with open(args.out, "a") as fh:
            fh.write(report + "\n")


if __name__ == "__main__":
    main()
