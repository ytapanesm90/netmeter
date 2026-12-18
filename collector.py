#!/usr/bin/python3
"""Privileged Netmeter collector and read-only local socket API."""

from __future__ import annotations

import grp
import ctypes
import ipaddress
import json
import os
import re
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


SOCKET_PATH = "/run/netmeter.sock"
GROUP_NAME = "netmeter"
SCRIPT_PATH = "/usr/local/lib/netmeter/monitor.bt"
MAX_PROCESSES = 1000
HISTORY_DB_PATH = "/var/lib/netmeter/history.sqlite3"
HISTORY_RETENTION_SECONDS = 7 * 24 * 60 * 60
HISTORY_RANGES = {3600: 60, 86400: 300, 604800: 900}
ROW_RE = re.compile(r"^@(sent|received)\[(\d+)\]:\s*(\d+)\s*$")
DEST_ROW_RE = re.compile(r"^@(sent_dest|received_dest)\[(\d+),\s*(\d+)\]:\s*(\d+)\s*$")
DEST6_ROW_RE = re.compile(
    r"^@(sent_dest6|received_dest6)\[(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\]:\s*(\d+)\s*$"
)
DOMAIN_FALLBACK = "Destino sin identificar"


def normalize_excluded_processes(values: Any) -> list[str]:
    """Return unique, case-insensitive process names from a client request."""
    if not isinstance(values, (list, tuple)):
        return []
    names = []
    seen = set()
    for value in values:
        if not isinstance(value, str):
            continue
        name = value.strip().casefold()
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def sql_excluded_names(values: Any) -> tuple[str, tuple[str, ...]]:
    names = normalize_excluded_processes(values)
    if not names:
        return "", ()
    placeholders = ", ".join("?" for _ in names)
    return f" AND name COLLATE NOCASE NOT IN ({placeholders})", tuple(names)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name, following compression pointers safely."""
    labels: list[str] = []
    cursor = offset
    resume_offset: int | None = None
    visited: set[int] = set()
    while cursor < len(packet):
        length = packet[cursor]
        if length == 0:
            cursor += 1
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("puntero DNS truncado")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer in visited:
                raise ValueError("puntero DNS circular")
            visited.add(pointer)
            if resume_offset is None:
                resume_offset = cursor + 2
            cursor = pointer
            continue
        if length & 0xC0 or cursor + 1 + length > len(packet):
            raise ValueError("etiqueta DNS inválida")
        labels.append(packet[cursor + 1 : cursor + 1 + length].decode("ascii", "ignore"))
        cursor += length + 1
    name = ".".join(label for label in labels if label).rstrip(".").lower()
    return name, resume_offset if resume_offset is not None else cursor


def dns_answers(packet: bytes) -> list[tuple[str, int, int]]:
    """Return (IP, queried domain, TTL) records from a DNS response."""
    if len(packet) < 12:
        return []
    _ident, flags, question_count, answer_count, _authority_count, _additional_count = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    if not (flags & 0x8000) or not answer_count or not question_count:
        return []
    offset = 12
    domain = ""
    try:
        for index in range(question_count):
            name, offset = decode_dns_name(packet, offset)
            if index == 0:
                domain = name
            offset += 4
        if not domain:
            return []
        found: list[tuple[str, int, int]] = []
        for _ in range(answer_count):
            _owner, offset = decode_dns_name(packet, offset)
            if offset + 10 > len(packet):
                return found
            record_type, record_class, ttl, data_length = struct.unpack(
                "!HHIH", packet[offset : offset + 10]
            )
            offset += 10
            data = packet[offset : offset + data_length]
            if len(data) != data_length:
                return found
            if record_class == 1 and record_type == 1 and data_length == 4:
                found.append((socket.inet_ntop(socket.AF_INET, data), domain, ttl))
            elif record_class == 1 and record_type == 28 and data_length == 16:
                address = ipaddress.IPv6Address(data)
                found.append((str(address.ipv4_mapped or address), domain, ttl))
            offset += data_length
        return found
    except (ValueError, IndexError, struct.error):
        return []


def dns_payload_from_frame(frame: bytes) -> bytes | None:
    """Extract UDP/53 payloads from Ethernet IPv4 or IPv6 frames."""
    if len(frame) < 14:
        return None
    protocol = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    while protocol in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return None
        protocol = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        offset += 4

    if protocol == 0x0800:
        if len(frame) < offset + 20:
            return None
        header_length = (frame[offset] & 0x0F) * 4
        if frame[offset + 9] != 17 or header_length < 20:
            return None
        offset += header_length
    elif protocol == 0x86DD:
        if len(frame) < offset + 40:
            return None
        next_header = frame[offset + 6]
        offset += 40
        while next_header in (0, 43, 44, 51, 60):
            if len(frame) < offset + 2:
                return None
            following = frame[offset]
            extension_length = 8 if next_header == 44 else (
                (frame[offset + 1] + 2) * 4 if next_header == 51
                else (frame[offset + 1] + 1) * 8
            )
            if len(frame) < offset + extension_length:
                return None
            offset += extension_length
            next_header = following
        if next_header != 17:
            return None
    else:
        return None

    if len(frame) < offset + 8:
        return None
    source_port, destination_port, udp_length = struct.unpack("!HHH", frame[offset : offset + 6])
    if source_port != 53 and destination_port != 53:
        return None
    end = min(len(frame), offset + udp_length)
    return frame[offset + 8 : end] if end >= offset + 8 else None


@dataclass
class ProcessStats:
    pid: int
    start_ticks: int
    name: str
    sent_bytes: int = 0
    received_bytes: int = 0
    sent_bps: float = 0.0
    received_bps: float = 0.0
    last_seen: float = 0.0


def proc_identity(pid: int, fallback: str = "") -> tuple[int, str] | None:
    """Return (starttime ticks, comm), handling ')' inside /proc stat names."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        close = raw.rfind(")")
        if close < 0:
            return None
        fields = raw[close + 2 :].split()  # starts at field 3 (state)
        start_ticks = int(fields[19])  # field 22, starttime
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            comm = fallback or f"pid {pid}"
        return start_ticks, comm
    except (OSError, ValueError, IndexError):
        return None


def has_bpf_capabilities(effective_hex: str) -> bool:
    effective = int(effective_hex, 16)
    cap_bpf = 39
    cap_perfmon = 38
    cap_sys_admin = 21
    return bool((effective & (1 << cap_bpf) and effective & (1 << cap_perfmon)) or effective & (1 << cap_sys_admin))


def default_route_interfaces() -> list[str]:
    """Return interfaces with the best default route for IPv4 and IPv6."""
    routes: list[list[tuple[int, str]]] = [[], []]
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) < 8 or fields[1] != "00000000":
                continue
            try:
                flags = int(fields[3], 16)
                metric = int(fields[6])
            except ValueError:
                continue
            if flags & 1:
                routes[0].append((metric, fields[0]))
    except OSError:
        pass

    try:
        for line in Path("/proc/net/ipv6_route").read_text().splitlines():
            fields = line.split()
            if len(fields) < 10 or fields[0] != "0" * 32 or fields[1] != "00":
                continue
            try:
                metric = int(fields[5], 16)
                flags = int(fields[8], 16)
            except ValueError:
                continue
            if flags & 1:
                routes[1].append((metric, fields[9]))
    except OSError:
        pass

    interfaces: list[str] = []
    for family_routes in routes:
        if not family_routes:
            continue
        best_metric = min(metric for metric, _interface in family_routes)
        for metric, interface in family_routes:
            if metric == best_metric and interface not in interfaces:
                interfaces.append(interface)
    return interfaces


def interface_byte_counters(interface: str) -> tuple[int, int] | None:
    """Return (received, sent) byte counters for a network interface."""
    try:
        stats = Path("/sys/class/net", interface, "statistics")
        return (
            int((stats / "rx_bytes").read_text()),
            int((stats / "tx_bytes").read_text()),
        )
    except (OSError, ValueError):
        return None


class Collector:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.processes: dict[tuple[int, int], ProcessStats] = {}
        self.pending_sent: dict[int, int] = {}
        self.pending_received: dict[int, int] = {}
        self.pending_dest_sent: dict[str, int] = {}
        self.pending_dest_received: dict[str, int] = {}
        self.ip_domains: dict[str, tuple[str, float]] = {}
        self.last_dns_cleanup = 0.0
        self.dns_capture_status = "starting"
        self.dns_capture_message = "Iniciando captura DNS local."
        self.status = "starting"
        self.message = "Iniciando recolector eBPF…"
        self.started_at = time.time()
        self.last_tick = time.monotonic()
        self.system_received_bytes = 0
        self.system_sent_bytes = 0
        self.system_interface_names: list[str] = []
        self.system_interface_status = "unavailable"
        self.interface_last_counters: dict[str, tuple[int, int]] = {}
        self.active_default_interfaces: set[str] = set()
        self._update_system_interface_counters()
        self.stop_event = threading.Event()
        self.child: subprocess.Popen[str] | None = None
        self.child_diagnostics: list[str] = []
        self.history_db: sqlite3.Connection | None = None
        self.last_history_cleanup = 0.0

    def add_event(self, direction: str, pid: int, byte_count: int) -> None:
        if byte_count <= 0:
            return
        target = self.pending_sent if direction == "sent" else self.pending_received
        target[pid] = target.get(pid, 0) + byte_count

    def process_line(self, line: str) -> None:
        line = line.strip()
        destination6_match = DEST6_ROW_RE.match(line)
        if destination6_match:
            direction, _pid, *parts = destination6_match.groups()
            words = [int(value) for value in parts[:4]]
            byte_count = int(parts[4])
            raw_ip = struct.pack("=IIII", *words)
            if raw_ip != bytes(16):
                address = ipaddress.IPv6Address(raw_ip)
                ip = str(address.ipv4_mapped or address)
                target = (
                    self.pending_dest_sent
                    if direction == "sent_dest6"
                    else self.pending_dest_received
                )
                target[ip] = target.get(ip, 0) + byte_count
            return
        destination_match = DEST_ROW_RE.match(line)
        if destination_match:
            direction, pid_s, address_s, bytes_s = destination_match.groups()
            address, byte_count = int(address_s), int(bytes_s)
            if address:
                # skc_daddr is a network byte order u32, printed as a host u32.
                ip = socket.inet_ntop(socket.AF_INET, struct.pack("=I", address))
                target = self.pending_dest_sent if direction == "sent_dest" else self.pending_dest_received
                target[ip] = target.get(ip, 0) + byte_count
            return
        match = ROW_RE.match(line)
        if match:
            direction, pid_s, bytes_s = match.groups()
            self.add_event(direction, int(pid_s), int(bytes_s))
        elif line == "TICK":
            self.flush_tick()

    def flush_tick(self) -> None:
        now = time.monotonic()
        elapsed = max(now - self.last_tick, 0.001)
        self.last_tick = now
        with self.lock:
            self._update_system_interface_counters()
            for stats in self.processes.values():
                stats.sent_bps = 0.0
                stats.received_bps = 0.0

            pids = self.pending_sent.keys() | self.pending_received.keys()
            history_rows = []
            for pid in pids:
                identity = proc_identity(pid)
                # A process can exit between the BPF event and this snapshot. Keep
                # the data under a synthetic identity rather than dropping bytes.
                start_ticks, name = identity if identity else (0, f"pid {pid} (terminado)")
                key = (pid, start_ticks)
                stats = self.processes.get(key)
                if stats is None:
                    stats = ProcessStats(pid=pid, start_ticks=start_ticks, name=name)
                    self.processes[key] = stats
                elif identity:
                    stats.name = name

                sent = self.pending_sent.get(pid, 0)
                received = self.pending_received.get(pid, 0)
                stats.sent_bytes += sent
                stats.received_bytes += received
                stats.sent_bps = sent / elapsed
                stats.received_bps = received / elapsed
                stats.last_seen = time.time()
                if sent or received:
                    history_rows.append(
                        (int(stats.last_seen // 60 * 60), pid, start_ticks, name, received, sent)
                    )

            if self.history_db and history_rows:
                self.history_db.executemany(
                    """
                    INSERT INTO traffic_history(bucket, pid, start_ticks, name, received_bytes, sent_bytes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bucket, pid, start_ticks) DO UPDATE SET
                        name=excluded.name,
                        received_bytes=traffic_history.received_bytes + excluded.received_bytes,
                        sent_bytes=traffic_history.sent_bytes + excluded.sent_bytes
                    """,
                    history_rows,
                )
                self.history_db.commit()
                now = time.time()
                if now - self.last_history_cleanup >= 3600:
                    cutoff = int(now - HISTORY_RETENTION_SECONDS)
                    self.history_db.execute("DELETE FROM traffic_history WHERE bucket < ?", (cutoff,))
                    self.history_db.execute("DELETE FROM domain_history WHERE bucket < ?", (cutoff,))
                    self.history_db.commit()
                    self.last_history_cleanup = now

            if self.history_db:
                now_wall = time.time()
                domain_rows: dict[str, list[int]] = {}
                for direction, pending in (
                    ("received", self.pending_dest_received),
                    ("sent", self.pending_dest_sent),
                ):
                    for ip, byte_count in pending.items():
                        cached = self.ip_domains.get(ip)
                        domain = cached[0] if cached and cached[1] > now_wall else ip
                        counters = domain_rows.setdefault(domain, [0, 0])
                        counters[0 if direction == "received" else 1] += byte_count
                if domain_rows:
                    bucket = int(now_wall // 60 * 60)
                    self.history_db.executemany(
                        """
                        INSERT INTO domain_history(bucket, destination, received_bytes, sent_bytes)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(bucket, destination) DO UPDATE SET
                            received_bytes=domain_history.received_bytes + excluded.received_bytes,
                            sent_bytes=domain_history.sent_bytes + excluded.sent_bytes
                        """,
                        [
                            (bucket, destination, counts[0], counts[1])
                            for destination, counts in domain_rows.items()
                        ],
                    )
                    self.history_db.commit()

            self.pending_sent.clear()
            self.pending_received.clear()
            self.pending_dest_sent.clear()
            self.pending_dest_received.clear()
            self.status = "ok"
            self.message = "Midiendo tráfico TCP y UDP"
            self._prune()

    def _update_system_interface_counters(self) -> None:
        names = default_route_interfaces()
        current: dict[str, tuple[int, int]] = {}
        for name in names:
            counters = interface_byte_counters(name)
            if counters is not None:
                current[name] = counters

        active = set(current)
        for name, counters in current.items():
            previous = self.interface_last_counters.get(name)
            if name in self.active_default_interfaces and previous is not None:
                received = counters[0] - previous[0] if counters[0] >= previous[0] else counters[0]
                sent = counters[1] - previous[1] if counters[1] >= previous[1] else counters[1]
                self.system_received_bytes += received
                self.system_sent_bytes += sent

        self.interface_last_counters = current
        self.active_default_interfaces = active
        self.system_interface_names = list(current)
        self.system_interface_status = "ok" if current else "unavailable"

    def _prune(self) -> None:
        if len(self.processes) <= MAX_PROCESSES:
            return
        keep = sorted(
            self.processes.items(),
            key=lambda item: item[1].sent_bytes + item[1].received_bytes,
            reverse=True,
        )[:MAX_PROCESSES]
        self.processes = dict(keep)

    def set_error(self, message: str) -> None:
        with self.lock:
            self.status = "error"
            self.message = message
            for stats in self.processes.values():
                stats.sent_bps = 0.0
                stats.received_bps = 0.0

    def snapshot(self, excluded_processes: Any = None) -> dict[str, Any]:
        with self.lock:
            excluded = set(normalize_excluded_processes(excluded_processes))
            rows = [
                {
                    "pid": p.pid,
                    "start_ticks": p.start_ticks,
                    "name": p.name,
                    "sent_bytes": p.sent_bytes,
                    "received_bytes": p.received_bytes,
                    "sent_bps": round(p.sent_bps, 1),
                    "received_bps": round(p.received_bps, 1),
                }
                for p in self.processes.values()
                if p.name.casefold() not in excluded
            ]
            rows.sort(key=lambda r: r["sent_bytes"] + r["received_bytes"], reverse=True)
            top_process = max(
                rows,
                key=lambda row: row["sent_bps"] + row["received_bps"],
                default=None,
            )
            if top_process and not (top_process["sent_bps"] + top_process["received_bps"]):
                top_process = None
            sent_bytes = sum(row["sent_bytes"] for row in rows)
            received_bytes = sum(row["received_bytes"] for row in rows)
            return {
                "status": self.status,
                "message": self.message,
                "started_at": self.started_at,
                "sent_bytes": sent_bytes,
                "received_bytes": received_bytes,
                "sent_bps": round(sum(row["sent_bps"] for row in rows), 1),
                "received_bps": round(sum(row["received_bps"] for row in rows), 1),
                "interface_comparison": {
                    "status": self.system_interface_status,
                    "interfaces": self.system_interface_names,
                    "received_bytes": self.system_received_bytes,
                    "sent_bytes": self.system_sent_bytes,
                    "received_difference_bytes": self.system_received_bytes - received_bytes,
                    "sent_difference_bytes": self.system_sent_bytes - sent_bytes,
                },
                "top_process": top_process,
                "processes": rows[:100],
            }

    def history_snapshot(
        self,
        range_seconds: int,
        process: tuple[int, int] | None = None,
        excluded_processes: Any = None,
    ) -> dict[str, Any]:
        if range_seconds not in HISTORY_RANGES:
            range_seconds = 3600
        interval = HISTORY_RANGES[range_seconds]
        end = int(time.time() // interval * interval)
        start = end - range_seconds
        excluded_clause, excluded_params = sql_excluded_names(excluded_processes)
        with self.lock:
            if not self.history_db:
                return {"status": "unavailable", "samples": []}
            processes = self.history_db.execute(
                f"""
                SELECT pid, start_ticks, name, SUM(received_bytes + sent_bytes) AS total
                FROM traffic_history WHERE bucket >= ? AND bucket <= ?{excluded_clause}
                GROUP BY pid, start_ticks ORDER BY total DESC LIMIT 100
                """,
                (start, end, *excluded_params),
            ).fetchall()
            if process is None:
                rows = self.history_db.execute(
                    f"""
                    SELECT bucket - (bucket % ?) AS point,
                           SUM(received_bytes), SUM(sent_bytes)
                    FROM traffic_history
                    WHERE bucket >= ? AND bucket <= ?{excluded_clause}
                    GROUP BY point ORDER BY point
                    """,
                    (interval, start, end, *excluded_params),
                ).fetchall()
            else:
                rows = self.history_db.execute(
                    f"""
                    SELECT bucket - (bucket % ?) AS point,
                           SUM(received_bytes), SUM(sent_bytes)
                    FROM traffic_history
                    WHERE bucket >= ? AND bucket <= ? AND pid = ? AND start_ticks = ?{excluded_clause}
                    GROUP BY point ORDER BY point
                    """,
                    (interval, start, end, process[0], process[1], *excluded_params),
                ).fetchall()
        values = {
            int(point): (int(received or 0), int(sent or 0))
            for point, received, sent in rows
        }
        samples = []
        for point in range(start, end + 1, interval):
            received, sent = values.get(point, (0, 0))
            samples.append(
                {"timestamp": point, "received_bytes": received, "sent_bytes": sent}
            )
        return {
            "status": "ok",
            "range_seconds": range_seconds,
            "interval_seconds": interval,
            "processes": [
                {"pid": pid, "start_ticks": start_ticks, "name": name}
                for pid, start_ticks, name, _total in processes
            ],
            "samples": samples,
        }

    def today_snapshot(self, excluded_processes: Any = None) -> dict[str, Any]:
        now = time.time()
        local_midnight = datetime.now().astimezone().replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        start = int(local_midnight.timestamp())
        end = int(now // 60 * 60)
        excluded_clause, excluded_params = sql_excluded_names(excluded_processes)
        with self.lock:
            if not self.history_db:
                return {"status": "unavailable", "processes": []}
            totals = self.history_db.execute(
                f"""
                SELECT SUM(received_bytes), SUM(sent_bytes)
                FROM traffic_history WHERE bucket >= ? AND bucket <= ?{excluded_clause}
                """,
                (start, end, *excluded_params),
            ).fetchone()
            rows = self.history_db.execute(
                f"""
                SELECT pid, start_ticks, MAX(name),
                       SUM(received_bytes), SUM(sent_bytes)
                FROM traffic_history
                WHERE bucket >= ? AND bucket <= ?{excluded_clause}
                GROUP BY pid, start_ticks
                ORDER BY SUM(received_bytes + sent_bytes) DESC
                LIMIT 100
                """,
                (start, end, *excluded_params),
            ).fetchall()
        return {
            "status": "ok",
            "start_timestamp": start,
            "received_bytes": int(totals[0] or 0),
            "sent_bytes": int(totals[1] or 0),
            "processes": [
                {
                    "pid": pid,
                    "start_ticks": start_ticks,
                    "name": name,
                    "received_bytes": int(received or 0),
                    "sent_bytes": int(sent or 0),
                }
                for pid, start_ticks, name, received, sent in rows
            ],
        }

    def domains_snapshot(self) -> dict[str, Any]:
        now = time.time()
        local_midnight = datetime.now().astimezone().replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        start = int(local_midnight.timestamp())
        end = int(now // 60 * 60)
        with self.lock:
            if not self.history_db:
                return {"status": "unavailable", "destinations": []}
            rows = self.history_db.execute(
                """
                SELECT destination, SUM(received_bytes), SUM(sent_bytes)
                FROM domain_history
                WHERE bucket >= ? AND bucket <= ?
                GROUP BY destination
                ORDER BY SUM(received_bytes + sent_bytes) DESC
                LIMIT 100
                """,
                (start, end),
            ).fetchall()
        return {
            "status": "ok",
            "dns_capture": self.dns_capture_status,
            "dns_message": self.dns_capture_message,
            "start_timestamp": start,
            "destinations": [
                {
                    "destination": destination,
                    "received_bytes": int(received or 0),
                    "sent_bytes": int(sent or 0),
                }
                for destination, received, sent in rows
            ],
        }

    def clear_history(self) -> dict[str, Any]:
        with self.lock:
            if not self.history_db:
                return {"status": "unavailable", "message": "La base del historial no está disponible."}
            try:
                self.history_db.execute("DELETE FROM traffic_history")
                self.history_db.execute("DELETE FROM domain_history")
                self.history_db.commit()
            except sqlite3.Error as exc:
                self.history_db.rollback()
                return {"status": "error", "message": f"No se pudo borrar el historial: {exc}"}

            reclaimed = True
            try:
                self.history_db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                self.history_db.execute("VACUUM")
            except sqlite3.Error:
                reclaimed = False
            return {"status": "ok", "space_reclaimed": reclaimed}

    def compact_history(self) -> dict[str, Any]:
        """Rebuild the database with only the retained seven-day history."""
        with self.lock:
            if not self.history_db:
                return {"status": "unavailable", "message": "La base del historial no está disponible."}

            database_path = Path(HISTORY_DB_PATH)
            try:
                temp_fd, temp_name = tempfile.mkstemp(
                    prefix=".netmeter-history-", suffix=".sqlite3", dir=database_path.parent
                )
                os.close(temp_fd)
            except OSError as exc:
                return {"status": "error", "message": f"No se pudo crear la base temporal: {exc}"}
            temp_path = Path(temp_name)
            rebuilt: sqlite3.Connection | None = None
            source = self.history_db
            source_closed = False
            try:
                source.commit()
                source.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                rebuilt = sqlite3.connect(temp_path)
                cutoff = int(time.time() - HISTORY_RETENTION_SECONDS)
                rebuilt.execute("ATTACH DATABASE ? AS existing", (str(database_path),))
                rebuilt.executescript(
                    """
                    CREATE TABLE traffic_history (
                        bucket INTEGER NOT NULL,
                        pid INTEGER NOT NULL,
                        start_ticks INTEGER NOT NULL,
                        name TEXT NOT NULL,
                        received_bytes INTEGER NOT NULL,
                        sent_bytes INTEGER NOT NULL,
                        PRIMARY KEY (bucket, pid, start_ticks)
                    );
                    CREATE TABLE domain_history (
                        bucket INTEGER NOT NULL,
                        destination TEXT NOT NULL,
                        received_bytes INTEGER NOT NULL,
                        sent_bytes INTEGER NOT NULL,
                        PRIMARY KEY (bucket, destination)
                    );
                    """
                )
                rebuilt.execute(
                    """INSERT INTO main.traffic_history
                       SELECT bucket, pid, start_ticks, name, received_bytes, sent_bytes
                       FROM existing.traffic_history WHERE bucket >= ?""",
                    (cutoff,),
                )
                rebuilt.execute(
                    """INSERT INTO main.domain_history
                       SELECT bucket, destination, received_bytes, sent_bytes
                       FROM existing.domain_history WHERE bucket >= ?""",
                    (cutoff,),
                )
                rebuilt.execute(
                    "CREATE INDEX traffic_history_bucket ON traffic_history(bucket)"
                )
                rebuilt.execute(
                    "CREATE INDEX domain_history_bucket ON domain_history(bucket)"
                )
                rebuilt.commit()
                rebuilt.execute("DETACH DATABASE existing")
                rebuilt.execute("VACUUM")
                rebuilt.close()
                rebuilt = None

                source.close()
                self.history_db = None
                source_closed = True
                os.replace(temp_path, database_path)
                self.history_db = sqlite3.connect(
                    HISTORY_DB_PATH, check_same_thread=False
                )
                self.history_db.execute("PRAGMA journal_mode=WAL")
                return {"status": "ok", "space_reclaimed": True}
            except (OSError, sqlite3.Error) as exc:
                if rebuilt:
                    try:
                        rebuilt.close()
                    except sqlite3.Error:
                        pass
                if source_closed or self.history_db is None:
                    try:
                        self.history_db = sqlite3.connect(
                            HISTORY_DB_PATH, check_same_thread=False
                        )
                        self.history_db.execute("PRAGMA journal_mode=WAL")
                    except sqlite3.Error:
                        self.history_db = None
                return {"status": "error", "message": f"No se pudo reconstruir la base: {exc}"}
            finally:
                for suffix in ("", "-wal", "-shm"):
                    try:
                        Path(f"{temp_path}{suffix}").unlink(missing_ok=True)
                    except OSError:
                        pass

    def initialize_history(self) -> None:
        Path(HISTORY_DB_PATH).parent.mkdir(parents=True, exist_ok=True)
        self.history_db = sqlite3.connect(HISTORY_DB_PATH, check_same_thread=False)
        self.history_db.execute("PRAGMA journal_mode=WAL")
        self.history_db.execute(
            """
            CREATE TABLE IF NOT EXISTS traffic_history (
                bucket INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                start_ticks INTEGER NOT NULL,
                name TEXT NOT NULL,
                received_bytes INTEGER NOT NULL,
                sent_bytes INTEGER NOT NULL,
                PRIMARY KEY (bucket, pid, start_ticks)
            )
            """
        )
        self.history_db.execute(
            "CREATE INDEX IF NOT EXISTS traffic_history_bucket ON traffic_history(bucket)"
        )
        self.history_db.execute(
            """
            CREATE TABLE IF NOT EXISTS domain_history (
                bucket INTEGER NOT NULL,
                destination TEXT NOT NULL,
                received_bytes INTEGER NOT NULL,
                sent_bytes INTEGER NOT NULL,
                PRIMARY KEY (bucket, destination)
            )
            """
        )
        self.history_db.execute(
            "CREATE INDEX IF NOT EXISTS domain_history_bucket ON domain_history(bucket)"
        )
        self.history_db.commit()

    def listen_dns(self) -> None:
        """Watch cleartext DNS answers and keep temporary IP-to-domain mappings."""
        # Classic socket filter: pass IPv4 UDP/53 and basic-header IPv6 UDP/53.
        # Keeping filtering in the kernel avoids copying unrelated packets to Python.
        class SockFilter(ctypes.Structure):
            _fields_ = [
                ("code", ctypes.c_ushort),
                ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte),
                ("k", ctypes.c_uint),
            ]

        class SockFprog(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]

        instructions = (SockFilter * 18)(
            SockFilter(0x28, 0, 0, 12),        # load ethertype
            SockFilter(0x15, 0, 8, 0x0800),    # IPv4, otherwise IPv6 path
            SockFilter(0x30, 0, 0, 23),        # IPv4 protocol
            SockFilter(0x15, 0, 13, 17),       # UDP, otherwise reject
            SockFilter(0xB1, 0, 0, 14),        # IPv4 header length
            SockFilter(0x48, 0, 0, 14),        # UDP source port
            SockFilter(0x15, 2, 0, 53),         # source 53 -> accept
            SockFilter(0x48, 0, 0, 16),        # UDP destination port
            SockFilter(0x15, 0, 8, 53),         # destination 53 -> reject if not
            SockFilter(0x06, 0, 0, 0xFFFFFFFF),# accept IPv4 DNS
            SockFilter(0x30, 0, 0, 20),        # IPv6 next-header
            SockFilter(0x15, 0, 5, 17),        # basic IPv6 UDP only
            SockFilter(0x28, 0, 0, 54),        # UDP source port
            SockFilter(0x15, 2, 0, 53),         # source 53 -> accept
            SockFilter(0x28, 0, 0, 56),        # UDP destination port
            SockFilter(0x15, 0, 1, 53),         # destination 53 -> reject if not
            SockFilter(0x06, 0, 0, 0xFFFFFFFF),# accept IPv6 DNS
            SockFilter(0x06, 0, 0, 0),          # reject
        )
        program = SockFprog(len(instructions), instructions)
        while not self.stop_event.is_set():
            capture: socket.socket | None = None
            try:
                capture = socket.socket(
                    socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)
                )
                capture.setsockopt(socket.SOL_SOCKET, 26, bytes(program))
                capture.settimeout(1)
                with self.lock:
                    self.dns_capture_status = "ok"
                    self.dns_capture_message = "Capturando respuestas DNS visibles en el equipo."
                while not self.stop_event.is_set():
                    try:
                        frame = capture.recv(65535)
                    except TimeoutError:
                        continue
                    payload = dns_payload_from_frame(frame)
                    if payload is None:
                        continue
                    for ip, domain, ttl in dns_answers(payload):
                        now = time.time()
                        expires_at = now + max(1, min(ttl, 86400))
                        with self.lock:
                            if now - self.last_dns_cleanup >= 300:
                                self.ip_domains = {
                                    address: record
                                    for address, record in self.ip_domains.items()
                                    if record[1] > now
                                }
                                self.last_dns_cleanup = now
                            self.ip_domains[ip] = (domain, expires_at)
            except OSError:
                # DNS visibility is optional; keep the traffic collector running.
                with self.lock:
                    self.dns_capture_status = "error"
                    self.dns_capture_message = "No se pudo capturar DNS; se mostrarán IPs cuando estén disponibles."
                self.stop_event.wait(5)
            finally:
                if capture:
                    capture.close()

    def run_bpftrace(self) -> None:
        try:
            cap_eff_line = next(
                line for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:")
            )
            cap_eff = cap_eff_line.split()[1]
        except (OSError, StopIteration, IndexError):
            cap_eff = "0"
        if not has_bpf_capabilities(cap_eff):
            self.set_error("Faltan CAP_BPF y CAP_PERFMON (o CAP_SYS_ADMIN) para cargar los probes.")
            while not self.stop_event.wait(5):
                pass
            return
        if not Path("/sys/kernel/btf/vmlinux").exists():
            self.set_error("Este kernel no expone BTF en /sys/kernel/btf/vmlinux.")
            while not self.stop_event.wait(5):
                pass
            return

        while not self.stop_event.is_set():
            try:
                self.status = "starting"
                self.message = "Cargando probes eBPF…"
                self.child = subprocess.Popen(
                    ["/usr/bin/bpftrace", "-q", SCRIPT_PATH],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                )
                self.child_diagnostics = []
                assert self.child.stdout is not None
                for line in self.child.stdout:
                    if self.stop_event.is_set():
                        break
                    if line.strip() and not line.lstrip().startswith("@") and line.strip() != "TICK":
                        self.child_diagnostics.append(line.strip())
                        self.child_diagnostics = self.child_diagnostics[-6:]
                    self.process_line(line)
                code = self.child.wait()
                if self.stop_event.is_set():
                    break
                detail = self.child_diagnostics[-1] if self.child_diagnostics else f"código {code}"
                self.set_error(f"bpftrace no pudo medir ({detail}); reintentando…")
            except FileNotFoundError:
                self.set_error("No se encontró bpftrace. Instala el paquete bpftrace.")
            except Exception as exc:  # keep the system service alive for diagnosis/retry
                self.set_error(f"No se pudo iniciar eBPF: {exc}")
            self.stop_event.wait(5)

    def serve(self) -> None:
        if os.geteuid() != 0:
            raise SystemExit("collector.py debe ejecutarse como root (servicio de sistema).")
        try:
            group_gid = grp.getgrnam(GROUP_NAME).gr_gid
        except KeyError as exc:
            raise SystemExit(f"No existe el grupo {GROUP_NAME}; ejecuta install.sh.") from exc

        try:
            os.unlink(SOCKET_PATH)
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(SOCKET_PATH)
        os.chown(SOCKET_PATH, 0, group_gid)
        os.chmod(SOCKET_PATH, 0o660)
        server.listen(16)
        server.settimeout(1)
        self.initialize_history()

        worker = threading.Thread(target=self.run_bpftrace, name="bpftrace", daemon=True)
        worker.start()
        dns_worker = threading.Thread(target=self.listen_dns, name="dns-capture", daemon=True)
        dns_worker.start()

        def shutdown(_signum: int, _frame: Any) -> None:
            self.stop_event.set()
            if self.child and self.child.poll() is None:
                self.child.terminate()

        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)
        try:
            while not self.stop_event.is_set():
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(1)
                    try:
                        request = conn.recv(65536).strip()
                        if request == b"GET":
                            response = self.snapshot()
                        else:
                            query = json.loads(request)
                            command = query.get("command")
                            excluded_processes = query.get("excluded_processes", [])
                            if command == "snapshot":
                                response = self.snapshot(excluded_processes)
                            elif command == "today":
                                response = self.today_snapshot(excluded_processes)
                            elif command == "domains":
                                response = self.domains_snapshot()
                            elif command == "clear_history":
                                response = self.clear_history()
                            elif command == "compact_history":
                                response = self.compact_history()
                            elif command == "history":
                                process = None
                                if query.get("pid") is not None and query.get("start_ticks") is not None:
                                    process = (int(query["pid"]), int(query["start_ticks"]))
                                response = self.history_snapshot(
                                    int(query.get("range_seconds", 3600)),
                                    process,
                                    excluded_processes,
                                )
                            else:
                                continue
                        conn.sendall(json.dumps(response).encode() + b"\n")
                    except (OSError, TimeoutError):
                        pass
                    except (json.JSONDecodeError, TypeError, ValueError, KeyError):
                        try:
                            conn.sendall(b'{"status":"error","message":"Solicitud de historial invalida"}\n')
                        except OSError:
                            pass
        finally:
            self.stop_event.set()
            if self.child and self.child.poll() is None:
                self.child.terminate()
            worker.join(timeout=3)
            server.close()
            if self.history_db:
                self.history_db.close()
            try:
                os.unlink(SOCKET_PATH)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    Collector().serve()
