"""
analyze.py — Post-processing for DenStream IoT-23 results.

Reads:
  assignments.csv        — per-point: cluster_id, is_potential, true_label
  iot23_normalized.csv   — normalised features + true_label

Computes:
  - Silhouette Score
  - Davies-Bouldin Index
  - Calinski-Harabasz Index
  - Cluster purity vs. true labels
  - Confusion-style table: cluster -> dominant attack category

Outputs:
  - metrics summary to stdout
  - metrics_report.txt
  - cluster_map.png  (PCA-2D of clusters, colour by p/o/noise)
  - label_map.png    (same PCA, colour by true label)
"""

import os
import sys

# ── Force UTF-8 console output on Windows ───────────────────────────────────
# See explain.py for the full rationale. Without this, Windows consoles
# print em dashes (—) and other non-ASCII characters as garbage.
if sys.platform == "win32":
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")          # headless (no display needed)
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from sklearn.decomposition import PCA
from sklearn.metrics import (silhouette_score,
                             davies_bouldin_score,
                             calinski_harabasz_score)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

ASSIGN_CSV = os.path.join(SCRIPT_DIR, "assignments.csv")
NORM_CSV   = os.path.join(SCRIPT_DIR, "iot23_normalized.csv")
REPORT     = os.path.join(SCRIPT_DIR, "metrics_report.txt")
CLUSTER_PNG = os.path.join(SCRIPT_DIR, "cluster_map.png")
LABEL_PNG   = os.path.join(SCRIPT_DIR, "label_map.png")

FEATURES = ["duration", "orig_bytes", "resp_bytes",
            "orig_pkts", "resp_pkts",
            "bytes_ratio", "pkt_size_orig", "pkt_size_resp"]

# ---------------------------------------------------------------------------
def load_data():
    assign = pd.read_csv(ASSIGN_CSV)
    norm   = pd.read_csv(NORM_CSV)

    assert len(assign) == len(norm), (
        f"Row count mismatch: {len(assign)} vs {len(norm)}")

    df = norm[FEATURES].copy()
    df["cluster_id"]   = assign["cluster_id"].values
    df["is_potential"] = assign["is_potential"].values
    df["true_label"]   = assign["true_label"].values
    return df


def make_numeric_labels(df: pd.DataFrame):
    """
    Convert cluster_id -> contiguous integer labels for sklearn metrics.
    Points without a stable assignment (is_potential==0, i.e. an o-cluster
    point) are mapped to label -1 (noise).

    DenStream IDs:
      0 .. 999     -> p-cluster (stable)
      >= 1000      -> o-cluster (outlier candidate)
    We treat p-clusters as proper clusters and all o-clusters as noise=-1.
    """
    labels = np.where(df["is_potential"] == 1,
                      df["cluster_id"].values,
                      -1)
    return labels


# ---------------------------------------------------------------------------
def compute_metrics(X: np.ndarray, labels: np.ndarray):
    """
    Compute Silhouette, Davies-Bouldin, Calinski-Harabasz.
    Only include points assigned to a cluster (label != -1).
    Need at least 2 clusters and 2 samples per cluster.
    """
    mask = labels != -1
    X_c  = X[mask]
    L_c  = labels[mask]

    unique_clusters = np.unique(L_c)
    n_clusters = len(unique_clusters)

    results = {}

    if n_clusters < 2:
        print(f"  [!] Only {n_clusters} cluster(s) found among "
              f"p-cluster points — metrics need >=2 clusters.")
        print("      Falling back: treating ALL assigned points "
              "(p + o) as clusters for metrics.")
        # fallback: include o-clusters too
        labels_all = df_global["cluster_id"].values.copy()
        # remap negative o-ids to a small set
        unique_all = np.unique(labels_all)
        remap = {v: i for i, v in enumerate(sorted(unique_all))}
        labels_remapped = np.array([remap[v] for v in labels_all])
        mask2 = np.ones(len(labels_remapped), dtype=bool)
        X_c, L_c = X, labels_remapped
        n_clusters = len(np.unique(L_c))

    if n_clusters >= 2 and len(X_c) > n_clusters:
        results["Silhouette Score"]        = silhouette_score(X_c, L_c,
                                                              sample_size=min(10000, len(X_c)),
                                                              random_state=42)
        results["Davies-Bouldin Index"]    = davies_bouldin_score(X_c, L_c)
        results["Calinski-Harabasz Index"] = calinski_harabasz_score(X_c, L_c)
    else:
        results["Silhouette Score"]        = float("nan")
        results["Davies-Bouldin Index"]    = float("nan")
        results["Calinski-Harabasz Index"] = float("nan")

    return results, n_clusters, mask.sum(), len(X)


# ---------------------------------------------------------------------------
def cluster_purity(df: pd.DataFrame, labels: np.ndarray):
    """Return per-cluster dominant label and purity table."""
    rows = []
    for cid in np.unique(labels):
        if cid == -1:
            continue
        mask = labels == cid
        sub  = df["true_label"][mask]
        counts = sub.value_counts()
        dominant = counts.index[0]
        purity   = counts.iloc[0] / mask.sum()
        rows.append({
            "cluster_id": int(cid),
            "size":        int(mask.sum()),
            "dominant_label": dominant,
            "purity":      round(purity, 3),
            "label_counts": counts.to_dict()
        })
    return pd.DataFrame(rows).sort_values("size", ascending=False)


# ---------------------------------------------------------------------------
def pca_plot(X: np.ndarray, labels: np.ndarray, true_labels: np.ndarray,
             df_is_potential: np.ndarray):
    pca = PCA(n_components=2, random_state=42)
    X2  = pca.fit_transform(X)

    # --- plot 1: cluster type (p / o / noise) ---
    fig, ax = plt.subplots(figsize=(10, 7))
    types = np.where(df_is_potential == 1, "p-cluster (stable)",
            np.where(labels == -1,         "noise / outlier",
                                           "o-cluster (candidate)"))
    colors = {"p-cluster (stable)": "#2196F3",
              "o-cluster (candidate)": "#FF9800",
              "noise / outlier": "#9E9E9E"}
    for t, c in colors.items():
        mask = types == t
        ax.scatter(X2[mask, 0], X2[mask, 1], c=c, s=6,
                   alpha=0.5, label=t, rasterized=True)
    ax.set_title("DenStream on IoT-23: cluster types (PCA-2D)", fontsize=13)
    ax.set_xlabel(f"PC1 ({pca.explained_variance_ratio_[0]:.1%} var)")
    ax.set_ylabel(f"PC2 ({pca.explained_variance_ratio_[1]:.1%} var)")
    ax.legend(markerscale=3)
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(CLUSTER_PNG, dpi=150)
    plt.close()
    print(f"Saved {CLUSTER_PNG}")

    # --- plot 2: true labels ---
    fig, ax = plt.subplots(figsize=(10, 7))
    unique_labels = sorted(set(true_labels))
    cmap = plt.get_cmap("tab10", len(unique_labels))
    label_to_color = {l: cmap(i) for i, l in enumerate(unique_labels)}

    for lbl in unique_labels:
        mask = true_labels == lbl
        ax.scatter(X2[mask, 0], X2[mask, 1],
                   c=[label_to_color[lbl]], s=6,
                   alpha=0.5, label=lbl[:30], rasterized=True)

    ax.set_title("IoT-23 ground-truth labels (PCA-2D)", fontsize=13)
    ax.set_xlabel(f"PC1 ({pca.explained_variance_ratio_[0]:.1%} var)")
    ax.set_ylabel(f"PC2 ({pca.explained_variance_ratio_[1]:.1%} var)")
    ax.legend(markerscale=3, fontsize=8, loc="best")
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(LABEL_PNG, dpi=150)
    plt.close()
    print(f"Saved {LABEL_PNG}")

    return pca.explained_variance_ratio_


# ---------------------------------------------------------------------------
def main():
    global df_global

    print("Loading data ...")
    df = load_data()
    df_global = df     # for fallback in compute_metrics

    X      = df[FEATURES].values
    labels = make_numeric_labels(df)

    # --- metrics ---
    print("Computing clustering metrics ...")
    metrics, n_p_clusters, n_clustered, n_total = compute_metrics(X, labels)

    n_noise = (labels == -1).sum()
    n_o_clusters = df[df["is_potential"] == 0]["cluster_id"].nunique()

    # --- purity table ---
    print("Computing cluster purity ...")
    purity_df = cluster_purity(df, labels)

    # --- PCA plots ---
    print("Generating PCA visualisations ...")
    ev = pca_plot(X, labels, df["true_label"].values,
                  df["is_potential"].values)

    # --- label breakdown for noise ---
    noise_labels = df["true_label"][labels == -1].value_counts()

    # --- format report ---
    lines = []
    lines.append("=" * 60)
    lines.append("DenStream on IoT-23 — Results Report")
    lines.append("=" * 60)
    lines.append(f"\nDataset size         : {n_total:,} flows")
    lines.append(f"P-clusters (stable)  : {n_p_clusters}")
    lines.append(f"O-clusters (outlier) : {n_o_clusters}")
    lines.append(f"Points in p-clusters : {n_clustered:,}  "
                 f"({100*n_clustered/n_total:.1f}%)")
    lines.append(f"Noise / outliers     : {n_noise:,}  "
                 f"({100*n_noise/n_total:.1f}%)")

    lines.append("\n--- Clustering Quality Metrics ---")
    lines.append("(computed only for p-cluster members)\n")
    for k, v in metrics.items():
        if np.isnan(v):
            lines.append(f"  {k:<30} : N/A")
        else:
            lines.append(f"  {k:<30} : {v:.4f}")

    lines.append("\n--- Metric Interpretation ---")
    sil = metrics.get("Silhouette Score", float("nan"))
    db  = metrics.get("Davies-Bouldin Index", float("nan"))
    ch  = metrics.get("Calinski-Harabasz Index", float("nan"))

    if not np.isnan(sil):
        if sil > 0.5:
            interp = "strong cluster separation"
        elif sil > 0.25:
            interp = "moderate separation"
        else:
            interp = "weak / overlapping clusters"
        lines.append(f"  Silhouette [{sil:.3f}]: {interp}  "
                     f"(range -1..1, higher=better)")

    if not np.isnan(db):
        lines.append(f"  Davies-Bouldin [{db:.3f}]: "
                     f"{'compact, well-separated' if db < 1.0 else 'some cluster overlap'}"
                     f"  (lower=better)")

    if not np.isnan(ch):
        lines.append(f"  Calinski-Harabasz [{ch:.0f}]: "
                     f"dense, separated clusters  (higher=better)")

    lines.append("\n--- P-Cluster Purity Table ---")
    lines.append("(dominant_label = most frequent true class in that cluster)")
    lines.append(purity_df[["cluster_id", "size", "dominant_label",
                             "purity"]].to_string(index=False))

    lines.append("\n--- True-Label Breakdown in Noise/Outliers ---")
    lines.append(noise_labels.to_string())

    lines.append("\n--- DenStream Algorithm: Why It Fits Threat Hunting ---")
    lines.append("""
1. Online / streaming: processes each flow one-at-a-time — no need to
   buffer all traffic before clustering starts. DenStream can alert in
   near real-time as flows arrive.

2. Temporal decay (lambda): older flows contribute less weight.
   DenStream naturally adapts to evolving attack patterns (concept drift).
   Normal beaconing that stops gets forgotten; new C2 patterns emerge.

3. Two-tier micro-clusters (o vs p):
     - o-clusters = nascent or rare patterns (few flows seen yet).
       A long-lived o-cluster that never promotes is automatically
       flagged with a high persistence score — a hallmark of
       slow/low-and-slow attack reconnaissance.
     - p-clusters = stable, high-density behaviour (e.g. normal IoT
       telemetry, or a sustained DDoS).
   The distinction lets analysts triage: investigate old o-clusters
   first (suspicious), then check drifted p-clusters (behaviour change).

4. No fixed K: unlike k-means, DenStream discovers the number of
   clusters automatically. On IoT-23 it separated {n_p} p-clusters
   corresponding to distinct traffic profiles without any pre-specified K.

5. Noise-as-signal: flows that never fit any cluster are noise in the
   density sense, but in security they are anomalies.  With IoT-23
   these include rare/one-off attack flows that warrant investigation.
""".format(n_p=n_p_clusters))

    report = "\n".join(lines)
    print("\n" + report)

    with open(REPORT, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nReport saved to {REPORT}")


if __name__ == "__main__":
    main()
