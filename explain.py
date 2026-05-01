"""
explain.py — Cluster interpretation and explanation module for DenStream IoT-23.

Reads (same files as analyze.py):
  assignments.csv         — per-event: cluster_id, is_potential, true_label
  iot23_normalized.csv    — normalised features + true_label
  p-clusters.csv          — stable cluster centroids
  o-clusters.csv          — outlier cluster centroids + persistence

For every cluster the module:
  1. Identifies the most distinctive features vs the global distribution
     (z-score of centroid relative to global mean / std).
  2. Generates natural-language traffic-pattern hints.
  3. Produces a contrastive per-event explanation for a small sample:
     shows which features most strongly pulled each event toward *this*
     cluster instead of the nearest competing one.
  4. Emits tailored recommendations (triage priority, response actions).

Output:
  - formatted report to stdout
  - explanation_report.txt
"""

import os
import sys
import textwrap
import numpy as np
import pandas as pd

# ── Force UTF-8 console output on Windows ───────────────────────────────────
# Without this, the Windows console (cmd.exe / older PowerShell / Windows
# Terminal with a legacy codepage) prints box-drawing chars (─), arrows
# (▲▼), bullets (•), and em dashes (—) as garbage. Two steps are needed:
#
#   1. Set the console output codepage to 65001 (UTF-8) via SetConsoleOutputCP.
#      Python's sys.stdout.reconfigure() alone is NOT enough — it only
#      changes how Python encodes its bytes; the console still decodes them
#      with whatever codepage Windows started with (typically cp866/cp1252).
#   2. Reconfigure Python's stdout/stderr to actually emit UTF-8 bytes.
#
# On non-Windows systems the ctypes call is a harmless no-op (skipped).
if sys.platform == "win32":
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass  # not fatal — file output is still UTF-8

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))

ASSIGN_CSV  = os.path.join(SCRIPT_DIR, "assignments.csv")
NORM_CSV    = os.path.join(SCRIPT_DIR, "iot23_normalized.csv")
PCLUST_CSV  = os.path.join(SCRIPT_DIR, "p-clusters.csv")
OCLUST_CSV  = os.path.join(SCRIPT_DIR, "o-clusters.csv")
REPORT_PATH = os.path.join(SCRIPT_DIR, "explanation_report.txt")

FEATURES = [
    "duration", "orig_bytes", "resp_bytes",
    "orig_pkts", "resp_pkts",
    "bytes_ratio", "pkt_size_orig", "pkt_size_resp",
]

# Mapping from p/o-clusters CSV columns to FEATURES names
_COL_MAP = {
    "dur":    "duration",
    "obytes": "orig_bytes",
    "rbytes": "resp_bytes",
    "opkts":  "orig_pkts",
    "rpkts":  "resp_pkts",
    "bratio": "bytes_ratio",
    "psz_o":  "pkt_size_orig",
    "psz_r":  "pkt_size_resp",
}

FEATURE_LABELS = {
    "duration":      "Connection duration",
    "orig_bytes":    "Bytes sent by initiator",
    "resp_bytes":    "Bytes sent by responder",
    "orig_pkts":     "Packets sent by initiator",
    "resp_pkts":     "Packets sent by responder",
    "bytes_ratio":   "Upload/download byte ratio",
    "pkt_size_orig": "Avg packet size (initiator)",
    "pkt_size_resp": "Avg packet size (responder)",
}

# Threat-hunting interpretation hints: (feature, direction) -> description
FEATURE_HINTS = {
    ("duration",      "high"): "long-lived connection — possible C2 beaconing or persistent session",
    ("duration",      "low"):  "very short connection — typical of port probes or SYN scans",
    ("orig_bytes",    "high"): "large upload volume — possible data exfiltration",
    ("orig_bytes",    "low"):  "little or no data sent — typical scan or probe",
    ("resp_bytes",    "high"): "large download volume — possible malware download or C2 payload delivery",
    ("resp_bytes",    "low"):  "minimal server response — possible closed port or rejected probe",
    ("orig_pkts",     "high"): "many outbound packets — possible flooding or DDoS traffic",
    ("resp_pkts",     "high"): "many inbound packets — possible amplification or reflection attack",
    ("bytes_ratio",   "high"): "strongly upload-heavy (upload >> download) — exfiltration pattern",
    ("bytes_ratio",   "low"):  "strongly download-heavy (download >> upload) — drive-by download or C2 pull",
    ("pkt_size_orig", "high"): "large outbound payloads — bulk data transfer or file upload",
    ("pkt_size_orig", "low"):  "tiny outbound packets — scan headers only, no payload",
    ("pkt_size_resp", "high"): "large inbound payloads — bulk data delivery to client",
    ("pkt_size_resp", "low"):  "tiny inbound packets — rejection ACK or minimal response",
}

_WRAP = 72   # text wrap width for recommendations


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_event_data() -> pd.DataFrame:
    assign = pd.read_csv(ASSIGN_CSV)
    norm   = pd.read_csv(NORM_CSV)
    assert len(assign) == len(norm), (
        f"Row-count mismatch: assignments={len(assign)}, normalized={len(norm)}")
    df = norm[FEATURES].copy()
    df["cluster_id"]   = assign["cluster_id"].values
    df["is_potential"] = assign["is_potential"].values
    df["true_label"]   = assign["true_label"].values
    return df


def load_centroids(path: str) -> pd.DataFrame:
    df = pd.read_csv(path).rename(columns=_COL_MAP)
    keep = ["id"] + [c for c in FEATURES if c in df.columns]
    for extra in ("persistence", "weight"):
        if extra in df.columns:
            keep.append(extra)
    return df[keep].copy()


# ---------------------------------------------------------------------------
# Feature analysis helpers
# ---------------------------------------------------------------------------

def z_scores(centroid: np.ndarray,
             global_mean: np.ndarray,
             global_std: np.ndarray) -> np.ndarray:
    std = np.where(global_std == 0, 1.0, global_std)
    return (centroid - global_mean) / std


def top_features(z: np.ndarray, k: int = 4) -> list[tuple[int, float]]:
    ranked = np.argsort(np.abs(z))[::-1]
    return [(int(i), float(z[i])) for i in ranked[:k]]


def value_magnitude(val: float) -> str:
    if val > 0.7:  return "very high"
    if val > 0.5:  return "high"
    if val > 0.3:  return "moderate"
    if val > 0.1:  return "low"
    return "near-zero"


def collect_hints(centroid: np.ndarray) -> list[str]:
    hints = []
    for i, feat in enumerate(FEATURES):
        direction = "high" if centroid[i] > 0.5 else "low"
        h = FEATURE_HINTS.get((feat, direction))
        if h and h not in hints:
            hints.append(h)
    return hints


# ---------------------------------------------------------------------------
# Contrastive explanation
# ---------------------------------------------------------------------------

def contrastive_explain(event: np.ndarray,
                         assigned_centroid: np.ndarray,
                         other_centroids: list[np.ndarray],
                         top_k: int = 3) -> list[tuple[str, float, float]]:
    """
    For event e assigned to cluster c, find nearest competing cluster c' and
    compute per-feature advantage:  advantage_f = dist(e_f, c'_f) - dist(e_f, c_f)
    Positive advantage means the feature drew the event TOWARD cluster c.
    Returns top_k features sorted by advantage (descending).
    """
    if not other_centroids:
        return []
    sq_dists = [np.sum((event - oc) ** 2) for oc in other_centroids]
    nearest  = other_centroids[int(np.argmin(sq_dists))]

    advantages = [
        (FEATURES[i],
         float((event[i] - nearest[i]) ** 2 - (event[i] - assigned_centroid[i]) ** 2),
         float(event[i]))
        for i in range(len(FEATURES))
    ]
    advantages.sort(key=lambda x: x[1], reverse=True)
    return advantages[:top_k]


# ---------------------------------------------------------------------------
# Recommendation generation
# ---------------------------------------------------------------------------

def make_recommendations(cluster_id: int,
                          is_p: bool,
                          dominant_label: str,
                          purity: float,
                          hints: list[str],
                          persistence: float | None) -> list[str]:
    recs  = []
    hints_str  = " ".join(hints).lower()
    is_mal = "malicious" in dominant_label.lower()
    is_ben = "benign"    in dominant_label.lower()

    # --- o-cluster persistence ---
    if not is_p:
        if persistence is not None and persistence > 10_000:
            if is_ben:
                # High persistence on benign-dominant traffic is structural
                # (a long-lived legitimate flow that never gathered enough
                # weight to promote), not "low-and-slow reconnaissance".
                recs.append(
                    "Long-lived benign outlier pattern that never stabilised "
                    "into a p-cluster. No threat indication — likely a rare "
                    "but legitimate flow. Consider whether DenStream beta/mu "
                    "should be lowered so similar benign patterns can promote."
                )
            else:
                recs.append(
                    "!! IMMEDIATE ACTION — Very high persistence o-cluster. "
                    "Long-lived outlier pattern that never stabilised into a "
                    "p-cluster is the classic signature of low-and-slow "
                    "reconnaissance. Investigate source IPs without delay."
                )
        elif persistence is not None and persistence > 1_000:
            if is_ben:
                recs.append(
                    "Moderate persistence o-cluster, benign-dominant. "
                    "No specific threat action; monitor whether the pattern "
                    "promotes to a p-cluster in the next observation window."
                )
            else:
                recs.append(
                    "ELEVATED WATCH — Moderate persistence o-cluster. "
                    "Monitor over the next observation window; escalate if "
                    "persistence continues to grow or the cluster is promoted."
                )
        else:
            recs.append(
                "LOW PRIORITY — Nascent o-cluster with low persistence. "
                "Log and continue monitoring; re-evaluate after next batch."
            )

    # --- traffic-pattern driven recommendations ---
    # Only emit threat-style recommendations when the cluster is malicious-
    # dominant (or has no clear label). Benign-dominant clusters describe
    # legitimate traffic — flagging them as "possible exfiltration / C2 /
    # malware" based purely on traffic shape is misleading and adds noise
    # to triage. The traffic-pattern hints in section [2] are still shown,
    # but we no longer turn them into action items for benign clusters.
    threat_recs_allowed = not is_ben
    if threat_recs_allowed:
        if "exfiltration" in hints_str:
            recs.append(
                "Potential data exfiltration pattern. "
                "Capture and deep-inspect payload; correlate source host with "
                "DLP and CASB alerts; consider immediate egress throttling."
            )
        if "scan" in hints_str or "probe" in hints_str:
            recs.append(
                "Network scanning / probing activity. "
                "If source is not an authorised scanner, block at perimeter "
                "or redirect to a honeypot to gather attacker intelligence."
            )
        if "ddos" in hints_str or "flood" in hints_str or "amplification" in hints_str:
            recs.append(
                "Possible DDoS / flooding / amplification traffic. "
                "Apply rate-limiting on source; verify whether destination is "
                "a critical asset and activate scrubbing if available."
            )
        if "c2" in hints_str or "beaconing" in hints_str:
            recs.append(
                "C2 beaconing pattern detected. "
                "Extract JA3, SNI, and DNS queries from matching flows; "
                "cross-reference with threat-intelligence feeds; isolate "
                "affected endpoints."
            )
        if "download" in hints_str or "malware" in hints_str:
            recs.append(
                "Possible malware / payload download. "
                "Submit destination host and any extracted file hashes to a "
                "sandbox; quarantine the affected endpoint."
            )

    # --- purity-based recommendations ---
    if is_mal and purity >= 0.9:
        recs.append(
            f"High-purity malicious cluster ({purity:.0%} malicious). "
            "Treat all events in this cluster as confirmed threats. "
            "Generate IDS/firewall signatures from the feature profile."
        )
    elif is_mal and purity >= 0.6:
        recs.append(
            f"Mixed cluster with malicious majority ({purity:.0%}). "
            "Triage individual flows; consider lowering DenStream epsilon "
            "to separate benign and malicious sub-patterns."
        )
    elif is_ben and purity >= 0.95:
        recs.append(
            "High-purity benign cluster — likely baseline IoT telemetry. "
            "Whitelist this profile; set centroid-drift alerts so that any "
            "deviation from this baseline triggers re-investigation."
        )
    elif is_ben and purity < 0.8:
        recs.append(
            "Benign-dominant but impure cluster — some malicious flows are "
            "mixed in. Lower epsilon or increase minPts to force finer "
            "cluster granularity and separate the mixed signals."
        )

    if not recs:
        recs.append("No specific action required — continue baseline monitoring.")

    return recs


# ---------------------------------------------------------------------------
# Per-cluster explanation block
# ---------------------------------------------------------------------------

def explain_cluster(cluster_id: int,
                    is_p: bool,
                    cluster_events: pd.DataFrame,
                    centroid: np.ndarray,
                    all_centroids: dict[int, np.ndarray],
                    global_mean: np.ndarray,
                    global_std: np.ndarray,
                    persistence: float | None,
                    lines: list[str]) -> None:

    n = len(cluster_events)
    label_counts   = cluster_events["true_label"].value_counts()
    dominant_label = label_counts.index[0] if len(label_counts) > 0 else "Unknown"
    purity         = float(label_counts.iloc[0]) / n if n > 0 else 0.0

    ctype = "P-cluster (stable)" if is_p else "O-cluster (outlier candidate)"
    lines.append(f"\n{'='*65}")
    lines.append(f"  CLUSTER {cluster_id}   [{ctype}]")
    lines.append(f"{'='*65}")
    lines.append(f"  Events assigned : {n:,}")
    lines.append(f"  Dominant label  : {dominant_label}  (purity {purity:.1%})")
    if not is_p and persistence is not None:
        level = ("!! HIGH" if persistence > 10_000
                 else "MODERATE" if persistence > 1_000
                 else "low")
        lines.append(f"  Persistence     : {persistence:,.1f}  [{level}]")

    # ── 1. Distinctive features ─────────────────────────────────────────────
    z     = z_scores(centroid, global_mean, global_std)
    top_f = top_features(z, k=4)

    lines.append("\n  [1] Key features that define this cluster")
    lines.append("      (ranked by deviation from the global mean — "
                 "these are what make this cluster unique)")
    lines.append(f"  {'Feature':<30} {'Cluster':>8} {'Global':>8}  Magnitude")
    lines.append("  " + "─" * 54)

    hints = []
    for feat_idx, z_val in top_f:
        feat  = FEATURES[feat_idx]
        c_val = centroid[feat_idx]
        g_val = global_mean[feat_idx]
        arrow = "▲" if z_val > 0 else "▼"
        mag   = value_magnitude(c_val)
        hint  = FEATURE_HINTS.get((feat, "high" if c_val > 0.5 else "low"))
        if hint and hint not in hints:
            hints.append(hint)
        lines.append(
            f"  {arrow} {FEATURE_LABELS[feat]:<28} "
            f"{c_val:8.4f} {g_val:8.4f}  {mag}"
        )

    # ── 2. Traffic-pattern interpretation ───────────────────────────────────
    if hints:
        lines.append("\n  [2] Traffic pattern interpretation")
        for h in hints:
            wrapped = textwrap.fill(h, width=_WRAP,
                                    initial_indent="      • ",
                                    subsequent_indent="        ")
            lines.append(wrapped)

    # ── 3. Contrastive per-event explanation ─────────────────────────────────
    other_vecs = [v for k, v in all_centroids.items() if k != cluster_id]
    if n > 0 and other_vecs:
        sample_n  = min(3, n)
        sample_df = cluster_events.sample(sample_n, random_state=42)
        lines.append(f"\n  [3] Contrastive explanation — sample of {sample_n} event(s)")
        lines.append("      (per-feature advantage over the nearest competing cluster;")
        lines.append("       positive = this feature drew the event HERE vs elsewhere)")

        for row_idx, row in sample_df.iterrows():
            event_vec = row[FEATURES].values.astype(float)
            true_lbl  = row["true_label"]
            adv_list  = contrastive_explain(event_vec, centroid, other_vecs, top_k=3)
            lines.append(f"\n      Event #{row_idx}  [true_label={true_lbl}]")
            lines.append(f"      {'Feature':<30} {'Event val':>10} "
                         f"{'Advantage':>12}  Verdict")
            lines.append("      " + "─" * 58)
            for feat, adv, e_val in adv_list:
                verdict = "strongly toward this cluster" if adv > 0.05 else (
                          "weakly toward this cluster"   if adv > 0     else
                          "pulls toward another cluster")
                lines.append(
                    f"      {FEATURE_LABELS[feat]:<30} {e_val:10.4f} "
                    f"{adv:+12.4f}  {verdict}"
                )

    # ── 4. Recommendations ───────────────────────────────────────────────────
    recs = make_recommendations(cluster_id, is_p, dominant_label,
                                purity, hints, persistence)
    lines.append("\n  [4] Recommendations")
    for rec in recs:
        wrapped = textwrap.fill(rec, width=_WRAP,
                                initial_indent="      >> ",
                                subsequent_indent="         ")
        lines.append(wrapped)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    print("Loading data ...")
    df           = load_event_data()
    p_cent_df    = load_centroids(PCLUST_CSV)
    o_cent_df    = load_centroids(OCLUST_CSV)

    X            = df[FEATURES].values
    global_mean  = X.mean(axis=0)
    global_std   = X.std(axis=0)

    # Build centroid lookup: cluster_id -> feature vector
    all_centroids: dict[int, np.ndarray] = {}
    for _, row in p_cent_df.iterrows():
        all_centroids[int(row["id"])] = row[FEATURES].values.astype(float)
    for _, row in o_cent_df.iterrows():
        all_centroids[int(row["id"])] = row[FEATURES].values.astype(float)

    lines: list[str] = []

    # ── Header ───────────────────────────────────────────────────────────────
    lines.append("=" * 65)
    lines.append("  DenStream IoT-23 — CLUSTER EXPLANATION REPORT")
    lines.append("=" * 65)
    lines.append(f"  Total events  : {len(df):,}")
    lines.append(f"  P-clusters    : {len(p_cent_df)}")
    lines.append(f"  O-clusters    : {len(o_cent_df)}")
    lines.append("\n  Global feature averages (normalised 0-1):")
    for feat, val in zip(FEATURES, global_mean):
        lines.append(f"    {FEATURE_LABELS[feat]:<30} : {val:.4f}")

    # ── Section 1: stable p-clusters ─────────────────────────────────────────
    lines.append("\n\n" + "─" * 65)
    lines.append("  SECTION 1 — STABLE P-CLUSTERS")
    lines.append("─" * 65)

    for _, row in p_cent_df.iterrows():
        cid      = int(row["id"])
        centroid = row[FEATURES].values.astype(float)
        events   = df[df["cluster_id"] == cid].copy()
        explain_cluster(
            cluster_id=cid, is_p=True,
            cluster_events=events,
            centroid=centroid,
            all_centroids=all_centroids,
            global_mean=global_mean,
            global_std=global_std,
            persistence=None,
            lines=lines,
        )

    # ── Section 2: top o-clusters by persistence ─────────────────────────────
    lines.append("\n\n" + "─" * 65)
    lines.append("  SECTION 2 — TOP O-CLUSTERS BY PERSISTENCE SCORE")
    lines.append("  (high persistence = outlier pattern that has never")
    lines.append("   stabilised — the most suspicious o-clusters)")
    lines.append("─" * 65)

    top_o = (o_cent_df.sort_values("persistence", ascending=False).head(5)
             if "persistence" in o_cent_df.columns
             else o_cent_df.head(5))

    for _, row in top_o.iterrows():
        cid         = int(row["id"])
        centroid    = row[FEATURES].values.astype(float)
        persistence = float(row["persistence"]) if "persistence" in row.index else None
        events      = df[df["cluster_id"] == cid].copy()
        explain_cluster(
            cluster_id=cid, is_p=False,
            cluster_events=events,
            centroid=centroid,
            all_centroids=all_centroids,
            global_mean=global_mean,
            global_std=global_std,
            persistence=persistence,
            lines=lines,
        )

    # ── Section 3: overall summary ───────────────────────────────────────────
    lines.append("\n\n" + "─" * 65)
    lines.append("  SECTION 3 — OVERALL TRIAGE SUMMARY AND ACTION MATRIX")
    lines.append("─" * 65)

    p_events = df[df["is_potential"] == 1]
    o_events = df[df["is_potential"] == 0]
    mal_p = p_events["true_label"].str.lower().str.contains("malicious").sum()
    mal_o = o_events["true_label"].str.lower().str.contains("malicious").sum()

    lines.append(f"\n  Malicious events in p-clusters : {mal_p:,}"
                 f"  ({100*mal_p/max(len(p_events),1):.1f}%)")
    lines.append(f"  Malicious events in o-clusters : {mal_o:,}"
                 f"  ({100*mal_o/max(len(o_events),1):.1f}%)")

    # Find high-persistence o-clusters
    if "persistence" in o_cent_df.columns:
        hi_pers = o_cent_df[o_cent_df["persistence"] > 10_000]
        lines.append(f"\n  O-clusters with persistence > 10,000 : {len(hi_pers)}"
                     f"  (!! immediate investigation required)")

    lines.append("""
  ACTION MATRIX
  ─────────────────────────────────────────────────────────────────
  Priority 1 — IMMEDIATE
    All o-clusters with persistence > 10,000.
    These are slow/stealthy patterns. Pull PCAP, identify source IPs.

  Priority 2 — HIGH
    P-clusters with malicious dominant label and purity >= 90%.
    Create IDS / firewall rules based on their centroid feature profile.

  Priority 3 — MEDIUM
    Mixed p-clusters (benign dominant, < 80 % purity).
    Re-run DenStream with a smaller epsilon to split mixed signals.

  Priority 4 — BASELINE
    High-purity benign p-clusters (purity >= 95 %).
    Add centroid to whitelist; configure drift-alert thresholds.

  Priority 5 — WATCH LIST
    All remaining o-clusters.
    Log; re-evaluate after the next streaming window.
  ─────────────────────────────────────────────────────────────────
""")

    report = "\n".join(lines)
    print("\n" + report)

    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nExplanation report saved -> {REPORT_PATH}")


if __name__ == "__main__":
    main()
