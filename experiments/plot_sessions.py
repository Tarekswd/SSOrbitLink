"""Bytes per bundle (security + key-ack) against session length, for one routing cell.
Usage: python experiments/plot_sessions.py <raw.csv> <out.png> [isl load routing]   (needs matplotlib)"""
import csv
import statistics as st
import sys
from collections import defaultdict

from analyze import variant


def main(raw, out, isl="true", load="20", routing="Cgr"):
    g = defaultdict(list)
    for r in csv.DictReader(open(raw, newline="")):
        if (r["isl"], r["load_per_gs_hour"], r["routing"]) == (isl, load, routing):
            g[variant(r)].append(float(r["security_overhead_bytes"]) + float(r.get("ack_bytes_per_bundle") or 0))
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    hours = (1, 4, 12)
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    for ax, (tail, title) in zip(axes, (("", "uniform destinations"), ("/fp", "fixed peer"))):
        for i, (v, label) in enumerate((("BcbPqSession/r1", "r1 (no refresh)"), ("BcbPqSession/r1t900", "t = 900 s"),
                                         ("BcbPqSession/r1u", "uplink change"), ("BcbPqSession/r1a", "key acks"))):
            ys = [st.fmean(g[v + (f"/e{h}h" if h != 1 else "") + tail]) for h in hours]
            ax.plot(hours, ys, marker="o", label=label, color=plt.cm.tab10(i))
        ax.axhline(st.fmean(g["BcbPq" + tail]), color="k", ls="--", lw=1, label="per-bundle ML-KEM")
        ax.set_xscale("log")
        ax.set_xticks(hours, [f"{h} h" for h in hours])
        ax.set_xlabel("session length")
        ax.set_title(title)
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("security + ack bytes per bundle (simulated)")
    axes[1].legend(fontsize=8)
    fig.suptitle(f"OrbitLink: ISL {'on' if isl == 'true' else 'off'}, {load} bundles/GS/h, {routing}")
    fig.tight_layout()
    fig.savefig(out, dpi=130)
    print(f"wrote {out}")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 6):
        sys.exit(__doc__)
    main(*sys.argv[1:])
