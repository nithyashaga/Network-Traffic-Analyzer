from io import BytesIO
from pathlib import Path

import pandas as pd
import streamlit as st
from scapy.error import Scapy_Exception

from detection import (
    detect_network_anomalies,
    find_port_scanners,
    find_port_scanning_events,
    find_top_communicating_ips,
)
from main import analyze_capture


ROOT = Path(__file__).resolve().parent
SAMPLE_CAPTURE = ROOT / "captures" / "sample.pcapng"
MAX_UPLOAD_MB = 100


st.set_page_config(
    page_title="Network traffic analyzer",
    page_icon=":material/network_check:",
    layout="wide",
)


@st.cache_data(show_spinner=False, max_entries=3)
def analyze_capture_bytes(
    capture_bytes: bytes,
    max_packets: int,
) -> pd.DataFrame:
    return analyze_capture(
        BytesIO(capture_bytes),
        max_packets=max_packets,
    )


st.title("Network traffic analyzer", icon=":material/network_check:")
st.caption("Inspect PCAP/PCAPNG traffic and review potential port-scanning activity.")

with st.sidebar:
    st.header("Analyze a capture")
    source_type = st.segmented_control(
        "Capture source",
        options=["Sample capture", "Upload a capture"],
        default="Sample capture",
    )

    uploaded_file = None
    if source_type == "Upload a capture":
        uploaded_file = st.file_uploader(
            "Choose a PCAP or PCAPNG file",
            type=["pcap", "pcapng", "cap"],
        )
    else:
        st.caption("Use the sample capture included with this project.")

    analyze_clicked = st.button(
        "Analyze capture",
        type="primary",
        width="stretch",
    )

    st.divider()
    st.subheader("Detection settings")
    scanner_threshold = st.number_input(
        "Unique ports for scanner alert",
        min_value=1,
        max_value=1000,
        value=20,
        step=1,
    )
    ml_contamination = st.slider(
        "ML anomaly sensitivity",
        min_value=0.01,
        max_value=0.50,
        value=0.05,
        step=0.01,
        help="Estimated proportion of source-IP behavior considered anomalous.",
    )
    time_interval = st.selectbox(
        "Time chart interval",
        options=["1 second", "1 minute", "5 minutes"],
        index=1,
    )
    packet_limit = st.selectbox(
        "Maximum packets to process",
        options=[100_000, 250_000, 500_000, 1_000_000],
        index=1,
        format_func=lambda value: f"{value:,}",
    )
    port_scan_window = st.selectbox(
        "Port-scan time window",
        options=["Entire capture", "60 seconds", "300 seconds"],
        index=1,
    )

    if analyze_clicked:
        st.session_state.pop("analysis_df", None)
        st.session_state.pop("capture_name", None)
        if source_type == "Upload a capture" and uploaded_file is None:
            st.warning("Choose a capture file before starting the analysis.")
        else:
            try:
                if source_type == "Upload a capture":
                    capture_bytes = uploaded_file.getvalue()
                    capture_name = uploaded_file.name
                    if len(capture_bytes) > MAX_UPLOAD_MB * 1024 * 1024:
                        st.error(
                            f"Capture exceeds the {MAX_UPLOAD_MB} MB upload limit."
                        )
                        st.stop()
                else:
                    capture_bytes = SAMPLE_CAPTURE.read_bytes()
                    capture_name = SAMPLE_CAPTURE.name

                with st.spinner("Reading packets..."):
                    analysis_df = analyze_capture_bytes(
                        capture_bytes,
                        int(packet_limit),
                    )
                st.session_state["analysis_df"] = analysis_df
                st.session_state["capture_name"] = capture_name
            except (OSError, EOFError, ValueError, Scapy_Exception) as exc:
                st.error(f"Could not read this capture: {exc}")


if "analysis_df" not in st.session_state:
    st.info("Choose a capture source and select **Analyze capture** to get started.")
else:
    df = st.session_state["analysis_df"]
    st.subheader(st.session_state["capture_name"])

    if df.empty:
        st.warning("No IPv4 packets were found in this capture.")

    window_seconds = None
    if port_scan_window == "60 seconds":
        window_seconds = 60
    elif port_scan_window == "300 seconds":
        window_seconds = 300
    scanning_events = find_port_scanning_events(
        df,
        threshold=int(scanner_threshold),
        time_window_seconds=window_seconds,
    )
    top_ips = find_top_communicating_ips(df)
    anomalies = detect_network_anomalies(
        df,
        contamination=float(ml_contamination),
    )
    endpoint_count = pd.concat(
        [df["Source IP"], df["Destination IP"]], ignore_index=True
    ).nunique()

    with st.container(horizontal=True):
        st.metric("IPv4 packets", f"{len(df):,}", border=True)
        st.metric("Unique endpoints", f"{endpoint_count:,}", border=True)
        st.metric("Protocols", f"{df['Protocol'].nunique():,}", border=True)
        st.metric(
            "Potential scanner groups",
            f"{len(scanning_events):,}",
            border=True,
        )

    st.subheader("Traffic overview", icon=":material/bar_chart:")
    protocol_counts = (
        df["Protocol"]
        .value_counts()
        .rename_axis("Protocol")
        .reset_index(name="Packets")
    )
    destination_ports = (
        df["Destination Port"]
        .dropna()
        .value_counts()
        .head(10)
        .rename_axis("Destination port")
        .reset_index(name="Packets")
    )
    if not destination_ports.empty:
        destination_ports["Destination port"] = (
            destination_ports["Destination port"].astype(int).astype(str)
        )

    chart_columns = st.columns(2)
    with chart_columns[0]:
        with st.container(border=True):
            st.markdown("**Packets by protocol**")
            if protocol_counts.empty:
                st.caption("No protocol data to display.")
            else:
                st.bar_chart(protocol_counts, x="Protocol", y="Packets")

    with chart_columns[1]:
        with st.container(border=True):
            st.markdown("**Top destination ports**")
            if destination_ports.empty:
                st.caption("No TCP or UDP destination ports found.")
            else:
                st.bar_chart(destination_ports, x="Destination port", y="Packets")

    with st.container(border=True):
        st.markdown("**Top 10 communicating IP addresses**")
        if top_ips.empty:
            st.caption("No IP address data to display.")
        else:
            st.bar_chart(top_ips, x="IP Address", y="Packets", horizontal=True)

    if "Timestamp" in df.columns:
        time_df = df.copy()
        time_df["Timestamp"] = pd.to_datetime(
            time_df["Timestamp"],
            unit="s",
            utc=True,
            errors="coerce",
        )
        time_df = time_df.dropna(subset=["Timestamp"])
        interval_map = {
            "1 second": "1s",
            "1 minute": "1min",
            "5 minutes": "5min",
        }
        if not time_df.empty:
            traffic_over_time = (
                time_df.set_index("Timestamp")
                .resample(interval_map[time_interval])
                .size()
                .rename("Packets")
                .reset_index()
            )
            with st.container(border=True):
                st.markdown("**Traffic over time**")
                st.line_chart(
                    traffic_over_time,
                    x="Timestamp",
                    y="Packets",
                    x_label="Capture time",
                    y_label="Packets",
                )

    st.subheader("Detection results", icon=":material/security:")
    if scanning_events.empty:
        st.success("No source exceeded the port-scanning threshold.")
    else:
        st.warning(
            f"{len(scanning_events)} source/destination group(s) exceeded "
            f"{int(scanner_threshold)} unique destination ports."
        )
        st.dataframe(scanning_events, hide_index=True)
        st.caption(
            "A finding is based on source IP, destination IP, and the selected "
            "time window. It is a rule-based indicator, not confirmed malicious activity."
        )

    st.subheader("Machine-learning intrusion detection", icon=":material/psychology:")
    if anomalies.empty:
        st.info("Not enough packet data to build an anomaly model.")
    elif len(anomalies) < 2:
        st.info("At least two source IP addresses are required for anomaly detection.")
    else:
        anomalous_ips = anomalies[anomalies["Status"] == "Anomalous"]
        if anomalous_ips.empty:
            st.success("No source-IP behavior was classified as anomalous.")
        else:
            st.error(
                f"{len(anomalous_ips)} source IP address(es) classified as anomalous."
            )
        st.caption(
            "Higher anomaly scores indicate stronger statistical outlier behavior. "
            "The score is not a probability of malicious activity."
        )
        st.dataframe(
            anomalies,
            hide_index=True,
            column_config={
                "Anomaly score": st.column_config.NumberColumn(
                    "Anomaly score",
                    format="%.4f",
                ),
            },
        )

    st.subheader("Packet details", icon=":material/table_view:")
    filter_columns = st.columns([1, 2])
    with filter_columns[0]:
        selected_protocols = st.multiselect(
            "Filter by protocol",
            options=sorted(df["Protocol"].unique()),
            default=sorted(df["Protocol"].unique()),
        )
    with filter_columns[1]:
        ip_search = st.text_input("Search source or destination IP")

    filtered_df = df[df["Protocol"].isin(selected_protocols)]
    if ip_search:
        ip_matches = (
            filtered_df["Source IP"].str.contains(ip_search, case=False, regex=False)
            | filtered_df["Destination IP"].str.contains(
                ip_search, case=False, regex=False
            )
        )
        filtered_df = filtered_df[ip_matches]

    st.caption(f"Showing {len(filtered_df):,} of {len(df):,} packets.")
    st.dataframe(filtered_df, hide_index=True)
    st.download_button(
        "Download filtered report",
        data=filtered_df.to_csv(index=False),
        file_name="network_report.csv",
        mime="text/csv",
        icon=":material/download:",
    )
