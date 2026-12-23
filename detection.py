import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def find_port_scanners(
    df: pd.DataFrame, threshold: int = 20
) -> pd.Series:
    port_counts = (
        df.dropna(subset=["Destination Port"])
          .groupby("Source IP")["Destination Port"]
          .nunique()
    )
    return port_counts[port_counts > threshold]


def find_port_scanning_events(
    df: pd.DataFrame,
    threshold: int = 20,
    time_window_seconds: int | None = None,
) -> pd.DataFrame:
    traffic = df.dropna(
        subset=["Source IP", "Destination IP", "Destination Port"]
    ).copy()
    if traffic.empty:
        return pd.DataFrame(
            columns=[
                "Source IP",
                "Destination IP",
                "Time window",
                "Unique destination ports",
            ]
        )

    traffic["Destination Port"] = pd.to_numeric(
        traffic["Destination Port"],
        errors="coerce",
    )
    traffic = traffic.dropna(subset=["Destination Port"])
    if time_window_seconds is not None and "Timestamp" in traffic.columns:
        traffic["Timestamp"] = pd.to_numeric(
            traffic["Timestamp"],
            errors="coerce",
        )
        traffic = traffic.dropna(subset=["Timestamp"]).copy()
        window = max(1, int(time_window_seconds))
        traffic["Time window"] = (
            traffic["Timestamp"].astype("int64") // window
        ).astype(str)
    else:
        traffic["Time window"] = "Entire capture"

    events = (
        traffic.groupby(
            ["Source IP", "Destination IP", "Time window"],
            dropna=False,
        )["Destination Port"]
        .nunique()
        .rename("Unique destination ports")
        .reset_index()
    )
    return events[
        events["Unique destination ports"] > threshold
    ].sort_values(
        ["Unique destination ports", "Source IP", "Destination IP"],
        ascending=[False, True, True],
    ).reset_index(drop=True)


def find_top_communicating_ips(
    df: pd.DataFrame, limit: int = 10
) -> pd.DataFrame:
    endpoint_counts = pd.concat(
        [df["Source IP"], df["Destination IP"]],
        ignore_index=True,
    ).value_counts().head(limit)
    return endpoint_counts.rename_axis("IP Address").reset_index(name="Packets")


def detect_network_anomalies(
    df: pd.DataFrame, contamination: float = 0.05
) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(
            columns=[
                "Source IP",
                "Packets",
                "Unique destination IPs",
                "Unique destination ports",
                "Protocol count",
                "Anomaly score",
                "Status",
            ]
        )

    source_stats = (
        df.groupby("Source IP")
        .agg(
            Packets=("Source IP", "size"),
            **{"Unique destination IPs": ("Destination IP", "nunique")},
        )
        .reset_index()
    )
    source_stats["Unique destination ports"] = (
        df.dropna(subset=["Destination Port"])
        .groupby("Source IP")["Destination Port"]
        .nunique()
        .reindex(source_stats["Source IP"])
        .fillna(0)
        .to_numpy()
    )
    source_stats["Protocol count"] = (
        df.groupby("Source IP")["Protocol"]
        .nunique()
        .reindex(source_stats["Source IP"])
        .fillna(0)
        .to_numpy()
    )

    feature_columns = [
        "Packets",
        "Unique destination IPs",
        "Unique destination ports",
        "Protocol count",
    ]
    if len(source_stats) < 2:
        source_stats["Anomaly score"] = 0.0
        source_stats["Status"] = "Normal"
        return source_stats

    model = make_pipeline(
        StandardScaler(),
        IsolationForest(
            contamination=min(max(contamination, 0.01), 0.5),
            random_state=42,
        ),
    )
    labels = model.fit_predict(source_stats[feature_columns])
    forest = model.named_steps["isolationforest"]
    scores = -forest.score_samples(
        model.named_steps["standardscaler"].transform(
            source_stats[feature_columns]
        )
    )
    source_stats["Anomaly score"] = scores
    source_stats["Status"] = [
        "Anomalous" if label == -1 else "Normal" for label in labels
    ]
    return source_stats.sort_values(
        ["Status", "Anomaly score"],
        ascending=[True, False],
    )


def main() -> None:
    df = pd.read_csv("reports/network_report.csv")
    scanning_events = find_port_scanning_events(
        df,
        threshold=20,
        time_window_seconds=60,
    )
    top_ips = find_top_communicating_ips(df)
    anomalies = detect_network_anomalies(df)

    print("\nPotential port scanning activity (source + destination + 60-second window):")
    if scanning_events.empty:
        print("No traffic exceeded the configured threshold.")
    else:
        print(scanning_events.to_string(index=False))

    print("\nTop communicating IP addresses:")
    print(top_ips.to_string(index=False))

    if not anomalies.empty:
        print("\nMachine-learning anomaly results:")
        print(anomalies.to_string(index=False))


if __name__ == "__main__":
    main()