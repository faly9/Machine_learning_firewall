from collections import defaultdict, deque
import logging
import math
from time import monotonic
from statistics import mean, pstdev

from scapy.all import IP, TCP, UDP, ICMP

from config import (
    PORTSCAN_WINDOW_SECONDS,
    PORTSCAN_THRESHOLD,
    PORTSCAN_ALERT_COOLDOWN,
)


# ============================================================
# 23 CARACTERISTIQUES DU RANDOM FOREST
# ============================================================

FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "FIN Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Packet Length Mean",
    "Fwd Packet Length Max",
    "Bwd Packet Length Max",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward"
]

logger = logging.getLogger(__name__)


class WindowAggregator:

    # --------------------------------------------------------
    # CORRECTIF FAUX POSITIFS : ports UDP du trafic normal
    # (DNS, NTP, QUIC/HTTP3, mDNS) exclus du comptage flood.
    # --------------------------------------------------------

    IGNORED_UDP_PORTS = {53, 123, 443, 5353}

    def __init__(self, window_seconds=10, min_packets=3):

        self.window_seconds = window_seconds
        self.min_packets = min_packets

        self.flows = {}
        self.started = monotonic()

        # ----------------------------------------------------
        # PORT SCAN
        # ----------------------------------------------------

        self.portscan_windows = defaultdict(deque)
        self.portscan_last_alert = {}
        self.portscan_alerts = []

        # ----------------------------------------------------
        # DETECTION COMPORTEMENTALE
        # ----------------------------------------------------

        self.behavior_window_seconds = 10

        self.ssh_threshold = 15
        self.ftp_threshold = 15
        self.http_threshold = 30

        self.syn_flood_threshold = 50
        self.dos_threshold = 100

        self.ddos_threshold = 100
        self.ddos_min_sources = 5

        self.behavior_windows = defaultdict(deque)
        self.service_windows = defaultdict(deque)

        self.behavior_last_alert = {}
        self.behavior_alerts = []

        self.behavior_alert_cooldown = 5

        # ----------------------------------------------------
        # NETTOYAGE MEMOIRE (evite la croissance infinie
        # des dictionnaires de fenetres sur un lab longue duree)
        # ----------------------------------------------------

        self._last_gc = monotonic()
        self._gc_interval = 30  # secondes

    # ========================================================
    # GESTION DES ENDPOINTS
    # ========================================================

    @staticmethod
    def _endpoint(ip, port):
        return (ip, int(port))

    @staticmethod
    def _new_flow(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol
    ):

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,

            "src_port": src_port,
            "dst_port": dst_port,

            "protocol": protocol,

            "fwd_packets": 0,
            "bwd_packets": 0,

            "fwd_bytes": 0,
            "bwd_bytes": 0,

            "fwd_lengths": [],
            "bwd_lengths": [],

            "timestamps": [],

            "syn": 0,
            "ack": 0,
            "rst": 0,
            "fin": 0,

            "init_win_fwd": -1,
            "init_win_bwd": -1,

            "act_data_pkt_fwd": 0,
            "min_seg_size_forward": None
        }

    # ========================================================
    # EMISSION DES ALERTES
    # ========================================================

    def _emit_behavior(
        self,
        detection,
        src_ip,
        dst_ip,
        detail,
        timestamp,
        decision="SUSPECT",
        **extra
    ):

        key = (detection, src_ip, dst_ip)

        last_alert = self.behavior_last_alert.get(key)

        if (
            last_alert is not None
            and timestamp - last_alert
            < self.behavior_alert_cooldown
        ):
            return

        self.behavior_last_alert[key] = timestamp

        alert = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "detection": detection,
            "decision": decision,
            "detail": detail,
            **extra
        }

        self.behavior_alerts.append(alert)

    def _attach_flow_features(self, alert):
        """Attach features from the exact flow or its observed attack window."""
        src_ip = alert.get("src_ip")
        dst_ip = alert.get("dst_ip")
        src_port = alert.get("source_port")
        dst_port = alert.get("destination_port")
        protocol = alert.get("protocol")
        if (
            not src_ip or src_ip == "MULTIPLE" or dst_ip is None
            or src_port is None or dst_port is None or protocol is None
        ):
            return alert

        matches = []
        for flow in self.flows.values():
            if (
                flow["src_ip"] == src_ip
                and flow["dst_ip"] == dst_ip
                and flow["src_port"] == int(src_port)
                and flow["dst_port"] == int(dst_port)
                and flow["protocol"] == int(protocol)
                and flow["fwd_packets"] + flow["bwd_packets"] >= self.min_packets
            ):
                matches.append(flow)
        if len(matches) == 1:
            features = self._build_features(matches[0])
        else:
            features = self._build_behavior_window_features(alert)
            if features is None:
                return alert
        if len(features) != len(FEATURES) or set(features) != set(FEATURES):
            return alert
        alert["features"] = features
        logger.info(
            "[AUTO-LEARNING] Caractéristiques rattachées à l'alerte %s : %d/%d (src=%s dst=%s:%s)",
            alert.get("detection"), len(features), len(FEATURES),
            src_ip, dst_ip, dst_port,
        )
        return alert

    def _build_behavior_window_features(self, alert):
        """Summarize measured packets when an attack spans several 5-tuples."""
        src_ip, dst_ip = alert.get("src_ip"), alert.get("dst_ip")
        protocol = alert.get("protocol")
        if not src_ip or not dst_ip or protocol is None:
            return None
        matching = [
            flow for flow in self.flows.values()
            if flow["src_ip"] == src_ip
            and flow["dst_ip"] == dst_ip
            and flow["protocol"] == int(protocol)
        ]
        fwd_packets = sum(flow["fwd_packets"] for flow in matching)
        bwd_packets = sum(flow["bwd_packets"] for flow in matching)
        packet_count = fwd_packets + bwd_packets
        if packet_count < self.min_packets:
            return None

        timestamps = sorted(t for flow in matching for t in flow["timestamps"])
        if not timestamps:
            return None
        duration = max(0.0, timestamps[-1] - timestamps[0])
        fwd_bytes = sum(flow["fwd_bytes"] for flow in matching)
        bwd_bytes = sum(flow["bwd_bytes"] for flow in matching)
        total_bytes = fwd_bytes + bwd_bytes
        fwd_lengths = [n for flow in matching for n in flow["fwd_lengths"]]
        bwd_lengths = [n for flow in matching for n in flow["bwd_lengths"]]
        packet_lengths = fwd_lengths + bwd_lengths
        iats = [(timestamps[i] - timestamps[i - 1]) * 1_000_000 for i in range(1, len(timestamps))]
        init_flows = sorted(
            (flow for flow in matching if flow["timestamps"]),
            key=lambda flow: min(flow["timestamps"]),
        )
        init_fwd = next((flow["init_win_fwd"] for flow in init_flows if flow["init_win_fwd"] != -1), -1)
        init_bwd = next((flow["init_win_bwd"] for flow in init_flows if flow["init_win_bwd"] != -1), -1)
        segment_sizes = [flow["min_seg_size_forward"] for flow in matching if flow["min_seg_size_forward"] is not None]
        destination_port = alert.get("destination_port")
        if destination_port is None:
            busiest = max(matching, key=lambda flow: flow["fwd_packets"] + flow["bwd_packets"])
            destination_port = busiest["dst_port"]

        features = {
            "Destination Port": float(destination_port),
            "Flow Duration": float(duration * 1_000_000),
            "Total Fwd Packets": float(fwd_packets),
            "Total Backward Packets": float(bwd_packets),
            "Total Length of Fwd Packets": float(fwd_bytes),
            "Total Length of Bwd Packets": float(bwd_bytes),
            "Flow Bytes/s": float(total_bytes / duration if duration else 0.0),
            "Flow Packets/s": float(packet_count / duration if duration else 0.0),
            "SYN Flag Count": float(sum(flow["syn"] for flow in matching)),
            "ACK Flag Count": float(sum(flow["ack"] for flow in matching)),
            "RST Flag Count": float(sum(flow["rst"] for flow in matching)),
            "FIN Flag Count": float(sum(flow["fin"] for flow in matching)),
            "Down/Up Ratio": float(bwd_packets / fwd_packets if fwd_packets else 0.0),
            "Average Packet Size": float(total_bytes / packet_count if packet_count else 0.0),
            "Packet Length Mean": float(mean(packet_lengths) if packet_lengths else 0.0),
            "Fwd Packet Length Max": float(max(fwd_lengths) if fwd_lengths else 0.0),
            "Bwd Packet Length Max": float(max(bwd_lengths) if bwd_lengths else 0.0),
            "Flow IAT Mean": float(mean(iats) if iats else 0.0),
            "Flow IAT Std": float(pstdev(iats) if len(iats) > 1 else 0.0),
            "Init_Win_bytes_forward": float(init_fwd),
            "Init_Win_bytes_backward": float(init_bwd),
            "act_data_pkt_fwd": float(sum(flow["act_data_pkt_fwd"] for flow in matching)),
            "min_seg_size_forward": float(min(segment_sizes) if segment_sizes else 0),
        }
        if not all(math.isfinite(value) for value in features.values()):
            return None
        return features

    # ========================================================
    # DETECTION PORT SCAN
    # ========================================================

    def _observe_portscan(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        timestamp
    ):

        key = (src_ip, dst_ip)

        events = self.portscan_windows[key]

        events.append((timestamp, dst_port))

        while (
            events
            and timestamp - events[0][0]
            > PORTSCAN_WINDOW_SECONDS
        ):
            events.popleft()

        unique_ports = {
            port for _, port in events
        }

        if len(unique_ports) < PORTSCAN_THRESHOLD:
            return

        last_alert = self.portscan_last_alert.get(key)

        if (
            last_alert is not None
            and timestamp - last_alert
            < PORTSCAN_ALERT_COOLDOWN
        ):
            return

        self.portscan_last_alert[key] = timestamp

        alert = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "unique_ports": len(unique_ports),
            "ports": sorted(unique_ports),
            "window_seconds": PORTSCAN_WINDOW_SECONDS,
            "detection": "PORTSCAN_BEHAVIOR",
            "decision": "MALICIOUS",
            "source_port": int(src_port),
            "destination_port": int(dst_port),
            "protocol": int(protocol),
        }

        self.portscan_alerts.append(alert)

    def flush_portscan_alerts(self):

        alerts = [self._attach_flow_features(alert) for alert in self.portscan_alerts]
        self.portscan_alerts.clear()

        return alerts

    # ========================================================
    # DETECTION SSH / FTP / HTTP
    # ========================================================

    def _observe_service(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        timestamp
    ):

        service = None
        threshold = None

        if dst_port == 22:
            service = "SSH_CONNECTION_BURST_BEHAVIOR"
            threshold = self.ssh_threshold

        elif dst_port == 21:
            service = "FTP_CONNECTION_BURST_BEHAVIOR"
            threshold = self.ftp_threshold

        elif dst_port in {80, 443, 8080, 8443}:
            service = "HTTP_CONNECTION_BURST_BEHAVIOR"
            threshold = self.http_threshold

        if service is None:
            return

        key = (src_ip, dst_ip, dst_port)

        events = self.service_windows[key]

        events.append(timestamp)

        while (
            events
            and timestamp - events[0]
            > self.behavior_window_seconds
        ):
            events.popleft()

        if len(events) < threshold:
            return

        # Rafale de connexions au-dela du seuil : classee
        # directement MALICIOUS (detection deterministe par seuil,
        # pas une heuristique floue).
        self._emit_behavior(
            service,
            src_ip,
            dst_ip,
            (
                f"{len(events)} connexions TCP initiales "
                f"vers le port {dst_port} en "
                f"{self.behavior_window_seconds} secondes"
            ),
            timestamp,
            decision="SUSPECT",
            attempts=len(events),
            destination_port=dst_port,
            source_port=src_port,
            protocol=6,
        )

    # ========================================================
    # FILTRE ANTI FAUX POSITIFS (DOS / SYN FLOOD / DDOS)
    # ========================================================
    # Seuls les paquets qui OUVRENT une communication sont comptes :
    #   - TCP  : SYN pur (pas SYN-ACK, pas ACK, pas donnees, pas FIN)
    #   - UDP  : hors DNS / NTP / QUIC / mDNS
    #   - ICMP : tout paquet
    # Une page web normale genere beaucoup d'ACK et de donnees
    # mais tres peu de nouveaux SYN.

    def _counts_for_flood(
        self,
        protocol,
        is_syn,
        src_port,
        dst_port
    ):

        if protocol == 6:
            return is_syn

        if protocol == 17:
            return (
                src_port not in self.IGNORED_UDP_PORTS
                and dst_port not in self.IGNORED_UDP_PORTS
            )

        if protocol == 1:
            return True

        return False

    # ========================================================
    # DETECTION DOS / DDOS / SYN FLOOD
    # ========================================================

    def _observe_traffic(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        is_syn,
        timestamp
    ):

        # CORRECTIF : ignorer les paquets de sessions deja etablies
        if not self._counts_for_flood(
            protocol,
            is_syn,
            src_port,
            dst_port
        ):
            return

        window = self.behavior_window_seconds

        events = self.behavior_windows[dst_ip]

        events.append((
            timestamp,
            src_ip,
            dst_port,
            protocol,
            is_syn
        ))

        # Nettoyage de la fenêtre
        while (
            events
            and timestamp - events[0][0] > window
        ):
            events.popleft()

        # ----------------------------------------------------
        # DOS : volume élevé d'une seule source
        # ----------------------------------------------------

        source_events = [
            event for event in events
            if event[1] == src_ip
        ]

        if len(source_events) >= self.dos_threshold:

            # Un depassement net de seuil volumetrique
            # est une preuve suffisante -> MALICIOUS.
            self._emit_behavior(
                "DOS_BEHAVIOR",
                src_ip,
                dst_ip,
                (
                    f"{len(source_events)} paquets d'ouverture "
                    f"de connexion en {window} secondes"
                ),
                timestamp,
                decision="MALICIOUS",
                packet_count=len(source_events),
                source_port=src_port,
                destination_port=dst_port,
                protocol=protocol,
            )

        # ----------------------------------------------------
        # SYN FLOOD
        # ----------------------------------------------------

        source_syn_events = [
            event for event in events
            if event[1] == src_ip and event[4]
        ]

        if len(source_syn_events) >= self.syn_flood_threshold:

            self._emit_behavior(
                "SYN_FLOOD_BEHAVIOR",
                src_ip,
                dst_ip,
                (
                    f"{len(source_syn_events)} paquets SYN "
                    f"en {window} secondes"
                ),
                timestamp,
                decision="MALICIOUS",
                packet_count=len(source_syn_events),
                source_port=src_port,
                destination_port=dst_port,
                protocol=protocol,
            )

        # ----------------------------------------------------
        # DDOS : plusieurs sources vers une destination
        # ----------------------------------------------------

        unique_sources = {
            event[1] for event in events
        }

        if (
            len(events) >= self.ddos_threshold
            and len(unique_sources) >= self.ddos_min_sources
        ):

            # "MALICIOUS" mais non bloquable individuellement
            # (blockable=False) car la source est "MULTIPLE".
            self._emit_behavior(
                "DDOS_BEHAVIOR",
                "MULTIPLE",
                dst_ip,
                (
                    f"{len(events)} paquets d'ouverture de connexion "
                    f"provenant de {len(unique_sources)} sources "
                    f"en {window} secondes"
                ),
                timestamp,
                decision="MALICIOUS",
                packet_count=len(events),
                sources=sorted(unique_sources),
                blockable=False
            )

    # ========================================================
    # OBSERVATION GENERALE DU TRAFIC
    # ========================================================

    def _observe_behavior(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        is_syn,
        timestamp
    ):

        self._observe_traffic(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            is_syn,
            timestamp
        )

        if protocol == 6 and is_syn:

            self._observe_service(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                timestamp
            )

        self._maybe_garbage_collect(timestamp)

    def flush_behavior_alerts(self):

        alerts = [self._attach_flow_features(alert) for alert in self.behavior_alerts]
        self.behavior_alerts.clear()

        return alerts

    # ========================================================
    # NETTOYAGE PERIODIQUE DES FENETRES
    # ========================================================
    # Sans ca, portscan_windows / behavior_windows / service_windows
    # et les dicts de cooldown associes grossissent indefiniment
    # (une entree par IP/port/paire jamais revue), ce qui finit
    # par degrader les performances sur un lab qui tourne longtemps.

    def _maybe_garbage_collect(self, timestamp):

        now = monotonic()

        if now - self._last_gc < self._gc_interval:
            return

        self._last_gc = now

        cutoff_portscan = timestamp - PORTSCAN_WINDOW_SECONDS
        cutoff_behavior = timestamp - self.behavior_window_seconds

        for key in list(self.portscan_windows.keys()):

            events = self.portscan_windows[key]

            if not events or events[-1][0] < cutoff_portscan:
                del self.portscan_windows[key]

        for key in list(self.behavior_windows.keys()):

            events = self.behavior_windows[key]

            if not events or events[-1][0] < cutoff_behavior:
                del self.behavior_windows[key]

        for key in list(self.service_windows.keys()):

            events = self.service_windows[key]

            if not events or events[-1] < cutoff_behavior:
                del self.service_windows[key]

        stale_cutoff = timestamp - max(
            PORTSCAN_ALERT_COOLDOWN,
            self.behavior_alert_cooldown
        ) * 10

        for key in list(self.portscan_last_alert.keys()):
            if self.portscan_last_alert[key] < stale_cutoff:
                del self.portscan_last_alert[key]

        for key in list(self.behavior_last_alert.keys()):
            if self.behavior_last_alert[key] < stale_cutoff:
                del self.behavior_last_alert[key]

    # ========================================================
    # CAPTURE DES PAQUETS
    # ========================================================

    def add_packet(self, pkt):

        if IP not in pkt:
            return

        ip = pkt[IP]

        try:
            timestamp = float(pkt.time)
        except (AttributeError, TypeError, ValueError):
            return
        if not math.isfinite(timestamp):
            return

        # ----------------------------------------------------
        # TCP
        # ----------------------------------------------------

        if TCP in pkt:

            protocol = 6

            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)

            tcp = pkt[TCP]

            flags = int(tcp.flags)

            is_syn = bool(
                flags & 0x02
                and not (flags & 0x10)
            )

            if is_syn:

                self._observe_portscan(
                    ip.src,
                    ip.dst,
                    src_port,
                    dst_port,
                    protocol,
                    timestamp
                )

            self._observe_behavior(
                ip.src,
                ip.dst,
                src_port,
                dst_port,
                protocol,
                is_syn,
                timestamp
            )

        # ----------------------------------------------------
        # UDP
        # ----------------------------------------------------

        elif UDP in pkt:

            protocol = 17

            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

            self._observe_behavior(
                ip.src,
                ip.dst,
                src_port,
                dst_port,
                protocol,
                False,
                timestamp
            )

        # ----------------------------------------------------
        # ICMP
        # ----------------------------------------------------

        elif ICMP in pkt:

            protocol = 1

            src_port = 0
            dst_port = 0

            self._observe_behavior(
                ip.src,
                ip.dst,
                src_port,
                dst_port,
                protocol,
                False,
                timestamp
            )

        else:
            return

        # ----------------------------------------------------
        # CREATION DE LA CLE DU FLUX
        # ----------------------------------------------------

        src_endpoint = self._endpoint(
            ip.src,
            src_port
        )

        dst_endpoint = self._endpoint(
            ip.dst,
            dst_port
        )

        endpoints = sorted([
            src_endpoint,
            dst_endpoint
        ])

        flow_key = (
            endpoints[0],
            endpoints[1],
            protocol
        )

        # ----------------------------------------------------
        # INITIALISATION DU FLUX
        # ----------------------------------------------------

        if flow_key not in self.flows:

            self.flows[flow_key] = self._new_flow(
                ip.src,
                ip.dst,
                src_port,
                dst_port,
                protocol
            )

        flow = self.flows[flow_key]

        # ----------------------------------------------------
        # DETERMINATION DU SENS
        # ----------------------------------------------------

        forward = (
            src_endpoint == self._endpoint(
                flow["src_ip"],
                flow["src_port"]
            )
        )

        packet_length = float(len(ip))

        flow["timestamps"].append(timestamp)

        # ----------------------------------------------------
        # DRAPEAUX TCP
        # ----------------------------------------------------

        if TCP in pkt:

            flags = int(pkt[TCP].flags)

            if flags & 0x02:
                flow["syn"] += 1

            if flags & 0x10:
                flow["ack"] += 1

            if flags & 0x04:
                flow["rst"] += 1

            if flags & 0x01:
                flow["fin"] += 1

        # ----------------------------------------------------
        # FORWARD
        # ----------------------------------------------------

        if forward:

            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += packet_length

            flow["fwd_lengths"].append(
                packet_length
            )

            if TCP in pkt:

                tcp = pkt[TCP]

                if flow["init_win_fwd"] == -1:

                    flow["init_win_fwd"] = int(
                        tcp.window
                    )

                payload_length = len(
                    bytes(tcp.payload)
                )

                if payload_length > 0:
                    flow["act_data_pkt_fwd"] += 1

                segment_size = int(
                    tcp.dataofs or 5
                ) * 4

                current = flow[
                    "min_seg_size_forward"
                ]

                if current is None or segment_size < current:

                    flow["min_seg_size_forward"] = segment_size

        # ----------------------------------------------------
        # BACKWARD
        # ----------------------------------------------------

        else:

            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += packet_length

            flow["bwd_lengths"].append(
                packet_length
            )

            if TCP in pkt:

                tcp = pkt[TCP]

                if flow["init_win_bwd"] == -1:

                    flow["init_win_bwd"] = int(
                        tcp.window
                    )

    # ========================================================
    # CONSTRUCTION DES 23 CARACTERISTIQUES
    # ========================================================

    def _build_features(self, flow):

        fwd_packets = flow["fwd_packets"]
        bwd_packets = flow["bwd_packets"]

        total_packets = fwd_packets + bwd_packets

        total_bytes = (
            flow["fwd_bytes"] + flow["bwd_bytes"]
        )

        timestamps = sorted(
            flow["timestamps"]
        )

        duration_seconds = max(
            0.0,
            timestamps[-1] - timestamps[0]
        )

        duration_us = duration_seconds * 1_000_000

        if duration_seconds > 0:

            flow_bytes_s = total_bytes / duration_seconds
            flow_packets_s = total_packets / duration_seconds

        else:

            flow_bytes_s = 0.0
            flow_packets_s = 0.0

        iats = [
            (
                timestamps[i] - timestamps[i - 1]
            ) * 1_000_000

            for i in range(1, len(timestamps))
        ]

        iat_mean = mean(iats) if iats else 0.0

        iat_std = (
            pstdev(iats)
            if len(iats) > 1 else 0.0
        )

        all_lengths = (
            flow["fwd_lengths"] + flow["bwd_lengths"]
        )

        packet_length_mean = (
            mean(all_lengths) if all_lengths else 0.0
        )

        average_packet_size = (
            total_bytes / total_packets
            if total_packets else 0.0
        )

        fwd_max = (
            max(flow["fwd_lengths"])
            if flow["fwd_lengths"] else 0.0
        )

        bwd_max = (
            max(flow["bwd_lengths"])
            if flow["bwd_lengths"] else 0.0
        )

        down_up_ratio = (
            bwd_packets / fwd_packets
            if fwd_packets else 0.0
        )

        min_seg_size = (
            flow["min_seg_size_forward"]
            if flow["min_seg_size_forward"] is not None
            else 0
        )

        features = {

            "Destination Port": float(flow["dst_port"]),
            "Flow Duration": float(duration_us),

            "Total Fwd Packets": float(fwd_packets),
            "Total Backward Packets": float(bwd_packets),

            "Total Length of Fwd Packets": float(flow["fwd_bytes"]),
            "Total Length of Bwd Packets": float(flow["bwd_bytes"]),

            "Flow Bytes/s": float(flow_bytes_s),
            "Flow Packets/s": float(flow_packets_s),

            "SYN Flag Count": float(flow["syn"]),
            "ACK Flag Count": float(flow["ack"]),
            "RST Flag Count": float(flow["rst"]),
            "FIN Flag Count": float(flow["fin"]),

            "Down/Up Ratio": float(down_up_ratio),

            "Average Packet Size": float(average_packet_size),
            "Packet Length Mean": float(packet_length_mean),

            "Fwd Packet Length Max": float(fwd_max),
            "Bwd Packet Length Max": float(bwd_max),

            "Flow IAT Mean": float(iat_mean),
            "Flow IAT Std": float(iat_std),

            "Init_Win_bytes_forward": float(flow["init_win_fwd"]),
            "Init_Win_bytes_backward": float(flow["init_win_bwd"]),

            "act_data_pkt_fwd": float(flow["act_data_pkt_fwd"]),
            "min_seg_size_forward": float(min_seg_size)
        }

        if not all(math.isfinite(value) for value in features.values()):
            raise ValueError("Flow produced non-finite model features")
        return features

    # ========================================================
    # ENVOI DES FLUX AU RANDOM FOREST
    # ========================================================

    def flush_if_due(self):

        now = monotonic()

        if now - self.started < self.window_seconds:
            return []

        output = []

        for flow in self.flows.values():

            total_packets = (
                flow["fwd_packets"] + flow["bwd_packets"]
            )

            if total_packets < self.min_packets:
                continue

            features = self._build_features(flow)

            output.append((
                flow["src_ip"],
                features
            ))

        self.flows.clear()

        self.started = now

        return output
