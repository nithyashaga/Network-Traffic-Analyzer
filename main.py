from pathlib import Path
from typing import BinaryIO, Union

import pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP

CaptureSource = Union[str, Path, BinaryIO]


def analyze_capture(
    capture_source: CaptureSource,
    max_packets: int | None = None,
) -> pd.DataFrame:
    results = []
    reader_source = (
        str(capture_source)
        if isinstance(capture_source, (str, Path))
        else capture_source
    )

    with PcapReader(reader_source) as packets:
        for packet_index, packet in enumerate(packets, start=1):
            if max_packets is not None and packet_index > max_packets:
                break
            if IP not in packet:
                continue

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
            try:
                timestamp = float(packet.time)
                if timestamp < 0:
                    timestamp = float("nan")
            except (TypeError, ValueError, OverflowError):
                timestamp = float("nan")
            packet_length = int(len(packet))
            source_port = None

            protocol = "OTHER"
            destination_port = None

            if TCP in packet:
                protocol = "TCP"
                source_port = packet[TCP].sport
                destination_port = packet[TCP].dport

            elif UDP in packet:
                protocol = "UDP"
                source_port = packet[UDP].sport
                destination_port = packet[UDP].dport

            results.append({
                "Timestamp": timestamp,
                "Source IP": source_ip,
                "Destination IP": destination_ip,
                "Protocol": protocol,
                "Source Port": source_port,
                "Destination Port": destination_port,
                "Packet Length": packet_length,
            })

    packet_df = pd.DataFrame(
        results,
        columns=[
            "Timestamp",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Packet Length"
        ]
    )
    return packet_df.sort_values(
        "Timestamp",
        na_position="last",
        kind="stable",
    ).reset_index(drop=True)


def main() -> None:
    capture_file = Path("captures/sample.pcapng")
    report_file = Path("reports/network_report.csv")
    df = analyze_capture(capture_file)

    report_file.parent.mkdir(exist_ok=True)
    df.to_csv(report_file, index=False)

    print("Network analysis completed!")
    print(f"Total IPv4 packets: {len(df)}")
    print("\nProtocol summary:")
    print(df["Protocol"].value_counts())
    print(f"\nReport saved to {report_file}")


if __name__ == "__main__":
    main()