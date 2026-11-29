"""Generate the LaTeX appendix table (decrypted delivery for every variant and cell) from a raw.csv that holds only
1 h-session, uniform-traffic rows. Usage: python experiments/paper_appendix.py <raw.csv> experiments"""
import csv
import math
import statistics as st
import sys
from collections import defaultdict

sys.path.insert(0, sys.argv[2])
from analyze import T95, variant  # noqa: E402

V = [("BcbPsk", "PSK"), ("BcbPq", "BcbPq"), ("BcbPqSession/r1", "r1"), ("BcbPqSession/r3", "r3"),
     ("BcbPqSession/r1k4", "k4"), ("BcbPqSession/r1k8", "k8"), ("BcbPqSession/r1t300", "t300"),
     ("BcbPqSession/r1t600", "t600"), ("BcbPqSession/r1t900", "t900"), ("BcbPqSession/r1t1800", "t1800"),
     ("BcbPqSession/r1u", "r1u"), ("BcbPqSession/r1a", "r1a")]
CELLS = [(i, l, r) for i in ("false", "true") for l in ("20", "120") for r in ("Cgr", "Epidemic", "FirstContact")]
g = defaultdict(list)
for row in csv.DictReader(open(sys.argv[1], newline="")):
    g[(row["isl"], row["load_per_gs_hour"], row["routing"], variant(row))].append(float(row["decrypted_ratio"]))
hw = []
lines = [r"\begin{table*}[t]", r"\centering",
         r"\caption{Decrypted delivery ratio for every variant (1\,h sessions, uniform traffic; mean of 10 seeds). "
         r"Columns: ISL off/on, load 20/120 bundles per station per hour, routing (C = CGR, E = epidemic, "
         r"F = first contact). The largest 95\,\% CI half-width in the table is HW.}",
         r"\label{tab:full}", r"\scriptsize", r"\setlength{\tabcolsep}{3pt}",
         r"\begin{tabular}{l" + "c" * len(CELLS) + "}", r"\toprule",
         " & " + " & ".join(f"{'on' if i == 'true' else 'off'}/{l}/{r[0]}" for i, l, r in CELLS) + r" \\", r"\midrule"]
for v, name in V:
    vals = []
    for c in CELLS:
        xs = g[c + (v,)]
        vals.append(f"{st.fmean(xs):.3f}")
        hw.append(T95.get(len(xs) - 1, 1.96) * st.stdev(xs) / math.sqrt(len(xs)))
    lines.append(name + " & " + " & ".join(vals) + r" \\")
lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
hw_max = math.ceil(max(hw) * 1000) / 1000  # rounded up, so the caption never understates it
open("appendix.tex", "w").write("\n".join(lines).replace("HW", f"{hw_max:.3f}") + "\n")
print("max CI half-width", round(max(hw), 4), "rows", len(V))
