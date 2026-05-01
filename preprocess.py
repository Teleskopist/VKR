"""
preprocess.py — Download IoT-23 (small), parse Zeek conn.log files,
select threat-hunting features, apply log1p + MinMax normalisation,
save ready-to-use CSV for the DenStream C++ binary.

Feature rationale (threat hunting perspective)
----------------------------------------------
duration        — port-scans / beaconing have distinct durations
orig_bytes      — volume of data sent by the initiator
resp_bytes      — volume of data returned (C2 ack, exfil response)
orig_pkts       — packet count of attacker side
resp_pkts       — packet count of victim side
bytes_ratio     — orig/(resp+1): asymmetry flag (scan vs data-theft)
pkt_size_orig   — avg payload per packet (small -> scan; large -> exfil)
pkt_size_resp   — same for responder

Heavy-tailed network traffic -> log1p before MinMax so that
a few giant flows don't collapse the scale for everything else.
"""

import os, re, gzip, tarfile, urllib.request, ssl, io
import sys

# ── Force UTF-8 console output on Windows ───────────────────────────────────
# See explain.py for the full rationale.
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

# SSL context for Windows Python 3.14
_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

# --- paths ------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TAR_PATH   = os.path.join(SCRIPT_DIR, "data", "iot_23_small.tar.gz")
OUT_NORM   = os.path.join(SCRIPT_DIR, "iot23_normalized.csv")
OUT_LABELS = os.path.join(SCRIPT_DIR, "iot23_labels.csv")
OUT_RAW    = os.path.join(SCRIPT_DIR, "iot23_raw_features.csv")

URL = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz"

FEATURES = ["duration", "orig_bytes", "resp_bytes",
            "orig_pkts", "resp_pkts",
            "bytes_ratio", "pkt_size_orig", "pkt_size_resp"]

MAX_ROWS = 50_000   # cap so C++ finishes in reasonable time

# --- download ----------------------------------------------------------------
def download():
    os.makedirs(os.path.dirname(TAR_PATH), exist_ok=True)
    if os.path.exists(TAR_PATH):
        print("Archive already present, skipping download.")
        return
    print("Downloading IoT-23 small dataset ...")
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_SSL_CTX))
    with opener.open(URL) as resp, open(TAR_PATH, "wb") as out:
        mb = 0
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            mb += 1
            if mb % 50 == 0:
                print(f"  {mb} MB ...")
    print("Download complete.")

# --- Zeek log parser ---------------------------------------------------------
def _split_zeek_line(line: str, n_fields: int) -> list[str]:
    """
    Split a tab-separated Zeek data line.
    IoT-23 .labeled files have tunnel_parents, label, detailed-label as the
    last 3 columns, sometimes separated by multiple spaces instead of tabs.
    We split on tab first; if we get fewer fields than expected, try a mixed
    whitespace split for the last token.
    """
    parts = line.split("\t")
    if len(parts) >= n_fields:
        return parts[:n_fields]
    # Some files use spaces for the last few columns
    if parts:
        last = parts[-1]
        extra = re.split(r"  +", last.strip())
        parts = parts[:-1] + extra
    return parts


def parse_conn_log_from_fileobj(fobj, scenario_name: str,
                                max_rows: int = 5000) -> pd.DataFrame:
    """
    Parse a Zeek conn.log / conn.log.labeled from a file-like object.
    Reads at most max_rows data rows (for speed).
    """
    header_fields: list[str] = []
    rows: list[list[str]] = []

    for raw_line in fobj:
        line = (raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes) else raw_line)
        line = line.rstrip("\n\r")

        if line.startswith("#fields"):
            raw = line[len("#fields"):].lstrip("\t ")
            parts = re.split(r"[\t ]{2,}|\t", raw)
            header_fields = [f.strip() for f in parts if f.strip()]
            continue

        if line.startswith("#") or not line:
            continue

        if not header_fields:
            continue

        parts = _split_zeek_line(line, len(header_fields))
        while len(parts) < len(header_fields):
            parts.append("-")
        rows.append(parts[:len(header_fields)])

        if len(rows) >= max_rows:
            break

    if not rows or not header_fields:
        return pd.DataFrame()

    df = pd.DataFrame(rows, columns=header_fields)
    df["_scenario"] = scenario_name
    return df


# --- feature engineering -----------------------------------------------------
def _num(series: pd.Series) -> pd.Series:
    return pd.to_numeric(
        series.replace({"-": np.nan, "(empty)": np.nan}),
        errors="coerce").fillna(0.0)


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    for col in ["duration", "orig_bytes", "resp_bytes",
                "orig_pkts", "resp_pkts"]:
        df[col] = _num(df.get(col, pd.Series(0.0, index=df.index)))

    df["bytes_ratio"]   = df["orig_bytes"] / (df["resp_bytes"] + 1.0)
    df["pkt_size_orig"] = df["orig_bytes"] / (df["orig_pkts"]  + 1.0)
    df["pkt_size_resp"] = df["resp_bytes"] / (df["resp_pkts"]  + 1.0)

    # ground-truth label
    label_col = None
    for c in ["label", "Label", "detailed-label"]:
        if c in df.columns:
            label_col = c
            break

    if label_col:
        df["true_label"] = df[label_col].str.strip()
    else:
        df["true_label"] = "Unknown"

    return df[FEATURES + ["true_label", "_scenario"]]


# --- MinMax ------------------------------------------------------------------
def minmax(arr: np.ndarray) -> np.ndarray:
    mn, mx = arr.min(axis=0), arr.max(axis=0)
    rng = mx - mn
    rng[rng == 0] = 1.0
    return (arr - mn) / rng


# --- main --------------------------------------------------------------------
def main():
    download()

    frames: list[pd.DataFrame] = []
    print("Reading conn.log files from archive ...")

    with tarfile.open(TAR_PATH, "r:gz") as tar:
        members = [m for m in tar.getmembers()
                   if re.search(r"conn\.log(\.labeled)?$", m.name)]
        print(f"Found {len(members)} conn.log file(s).")

        for member in members:
            # derive a human-readable scenario name from the path
            parts = member.name.replace("\\", "/").split("/")
            scenario = next((p for p in parts
                             if p.startswith("CTU") or p.startswith("IoT")),
                            parts[0] if parts else "unknown")

            fobj = tar.extractfile(member)
            if fobj is None:
                continue
            print(f"  Parsing {scenario} / {os.path.basename(member.name)} ...")

            # Read at most ROWS_PER_FILE rows per file for speed;
            # with 23 files and 3000 rows each we get ~69K before capping.
            ROWS_PER_FILE = 3000
            df = parse_conn_log_from_fileobj(fobj, scenario, ROWS_PER_FILE)
            if df.empty:
                print("    (empty, skipping)")
                continue

            df = build_features(df)
            frames.append(df)

    if not frames:
        raise RuntimeError("Could not parse any data.")

    all_data = pd.concat(frames, ignore_index=True)
    print(f"\nTotal records: {len(all_data):,}")

    # stratified sample by true_label to preserve class balance
    if len(all_data) > MAX_ROWS:
        n_total = len(all_data)
        parts = []
        for lbl, g in all_data.groupby("true_label"):
            n = max(1, int(MAX_ROWS * len(g) / n_total))
            parts.append(g.sample(min(len(g), n), random_state=42))
        all_data = (pd.concat(parts, ignore_index=True)
                    .sample(frac=1, random_state=42)
                    .head(MAX_ROWS)
                    .reset_index(drop=True))

    print(f"Records after stratified capping: {len(all_data):,}")
    print("\nLabel distribution:")
    print(all_data["true_label"].value_counts().to_string())
    print("\nScenario distribution:")
    print(all_data["_scenario"].value_counts().to_string())

    # save raw features (for reference)
    all_data.to_csv(OUT_RAW, index=False)
    print(f"\nRaw features  -> {OUT_RAW}")

    # save labels
    all_data[["true_label"]].to_csv(OUT_LABELS, index=False)
    print(f"Labels        -> {OUT_LABELS}")

    # log1p + MinMax normalisation
    X = np.clip(all_data[FEATURES].values.astype(np.float64), 0, 1e9)
    X_log  = np.log1p(X)
    X_norm = minmax(X_log)

    norm_df = pd.DataFrame(X_norm, columns=FEATURES)
    norm_df["true_label"] = all_data["true_label"].values
    norm_df.to_csv(OUT_NORM, index=False)
    print(f"Normalised    -> {OUT_NORM}")

    print("\nNormalised feature stats:")
    print(norm_df[FEATURES].describe().round(4).to_string())
    print("\nPreprocessing complete.")


if __name__ == "__main__":
    main()
