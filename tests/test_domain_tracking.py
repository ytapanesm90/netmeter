import sqlite3
import socket
import struct
import time
import unittest

from collector import Collector, dns_answers


def dns_name(name):
    return b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.split(".")) + b"\0"


class DomainTrackingTests(unittest.TestCase):
    def test_dns_answer_maps_a_record_to_question_name(self):
        name = "example.test"
        question = dns_name(name) + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + bytes((192, 0, 2, 10))
        packet = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + question + answer

        self.assertEqual(dns_answers(packet), [("192.0.2.10", name, 120)])

    def test_destination_counters_are_saved_and_ranked_by_total(self):
        collector = Collector()
        collector.history_db = sqlite3.connect(":memory:")
        collector.history_db.execute(
            "CREATE TABLE traffic_history (bucket INTEGER, pid INTEGER, start_ticks INTEGER, "
            "name TEXT, received_bytes INTEGER, sent_bytes INTEGER, "
            "PRIMARY KEY(bucket, pid, start_ticks))"
        )
        collector.history_db.execute(
            "CREATE TABLE domain_history (bucket INTEGER, destination TEXT, received_bytes INTEGER, "
            "sent_bytes INTEGER, PRIMARY KEY(bucket, destination))"
        )
        collector.ip_domains["1.2.3.4"] = ("example.test", time.time() + 60)
        collector.process_line("@sent[99999999]: 400")
        collector.process_line("@received[99999999]: 250")
        collector.process_line("@sent_dest[99999999, 67305985]: 400")
        collector.process_line("@received_dest[99999999, 67305985]: 250")
        collector.process_line("TICK")

        result = collector.domains_snapshot()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(
            result["destinations"],
            [{"destination": "example.test", "received_bytes": 250, "sent_bytes": 400}],
        )
        collector.history_db.close()

    def test_unknown_destination_is_kept_as_an_ip(self):
        collector = Collector()
        collector.history_db = sqlite3.connect(":memory:")
        collector.history_db.execute(
            "CREATE TABLE traffic_history (bucket INTEGER, pid INTEGER, start_ticks INTEGER, "
            "name TEXT, received_bytes INTEGER, sent_bytes INTEGER, "
            "PRIMARY KEY(bucket, pid, start_ticks))"
        )
        collector.history_db.execute(
            "CREATE TABLE domain_history (bucket INTEGER, destination TEXT, received_bytes INTEGER, "
            "sent_bytes INTEGER, PRIMARY KEY(bucket, destination))"
        )
        words = struct.unpack("=IIII", socket.inet_pton(socket.AF_INET6, "2001:db8::8"))
        counters = ", ".join(str(word) for word in words)
        collector.process_line(f"@sent_dest6[99999999, {counters}]: 80")
        collector.process_line("@sent[99999999]: 80")
        collector.process_line("TICK")

        result = collector.domains_snapshot()
        self.assertEqual(result["destinations"][0]["destination"], "2001:db8::8")
        self.assertEqual(result["destinations"][0]["sent_bytes"], 80)
        collector.history_db.close()


if __name__ == "__main__":
    unittest.main()
