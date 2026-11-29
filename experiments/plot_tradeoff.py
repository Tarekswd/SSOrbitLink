"""Security + ack bytes per bundle vs decrypted delivery, one panel per routing regime (high load, ISLs off).
Usage: python experiments/plot_tradeoff.py <raw.csv> <out.png>   (needs matplotlib)"""
import csv
import statistics as st
import sys
from collections import defaultdict

from analyze import variant

LABELS = {"BcbPq": "per-bundle", "BcbPqSession/r1": "r1", "BcbPqSession/r3": "r3", "BcbPqSession/r1k4": "k4",
          "BcbPqSession/r1k8": "k8", "BcbPqSession/r1t300": "t300", "BcbPqSession/r1t600": "t600",
          "BcbPqSession/r1t900": "t900", "BcbPqSession/r1t1800": "t1800", "BcbPqSession/r1u": "uplink",
          "BcbPqSession/r1a": "acks", "BcbPqSession/r1a/e12h": "acks 12 h"}


def main(raw, out, isl="false", load="120"):
    g = defaultdict(list)
    for r in csv.DictReader(open(raw, newline="")):
        if (r["isl"], r["load_per_gs_hour"]) == (isl, load):
            g[(r["routing"], variant(r))].append(r)
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8))
    for ax, routing in zip(axes, ("Cgr", "Epidemic", "FirstContact")):
        for i, (v, label) in enumerate(LABELS.items()):
            rows = g.get((routing, v))
            if not rows:
                continue
            x = st.fmean(float(r["security_overhead_bytes"]) + float(r.get("ack_bytes_per_bundle") or 0) for r in rows)
            y = st.fmean(float(r["decrypted_ratio"]) for r in rows)
            ax.scatter(x, y, s=18, color="k" if v == "BcbPq" else "tab:blue")
            ax.annotate(label, (x, y), fontsize=7, xytext=(3, -9 + 8 * (i % 3)), textcoords="offset points")  # stagger
        ax.set_title(routing)
        ax.set_xlabel("security + ack bytes per bundle")
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("decrypted delivery ratio")
    fig.suptitle(f"OrbitLink: bytes vs decryptability (simulated; ISL {'on' if isl == 'true' else 'off'}, {load}/GS/h, mean of seeds)")
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
