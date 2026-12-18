import sqlite3
import time
import unittest
from unittest.mock import patch

from collector import Collector, has_bpf_capabilities, proc_identity


class CollectorTests(unittest.TestCase):
    def test_accumulates_and_sorts_process_counters(self):
        collector = Collector()
        collector.add_event("sent", 99999999, 120)
        collector.add_event("received", 99999999, 300)
        collector.process_line("TICK")

        snapshot = collector.snapshot()
        self.assertEqual(snapshot["sent_bytes"], 120)
        self.assertEqual(snapshot["received_bytes"], 300)
        self.assertEqual(snapshot["processes"][0]["pid"], 99999999)
        self.assertEqual(snapshot["processes"][0]["name"], "pid 99999999 (terminado)")

    def test_parses_bpftrace_map_rows_and_clears_at_tick(self):
        collector = Collector()
        collector.process_line("@sent[99999999]: 400")
        collector.process_line("@received[99999999]: 200")
        collector.process_line("TICK")
        collector.process_line("TICK")

        row = collector.snapshot()["processes"][0]
        self.assertEqual(row["sent_bytes"], 400)
        self.assertEqual(row["received_bytes"], 200)
        self.assertEqual(row["sent_bps"], 0)
        self.assertEqual(row["received_bps"], 0)

    def test_reused_pid_creates_new_identity(self):
        collector = Collector()
        with patch("collector.proc_identity", side_effect=[(10, "old"), (11, "new")]):
            collector.add_event("sent", 123, 10)
            collector.flush_tick()
            collector.add_event("sent", 123, 20)
            collector.flush_tick()
        rows = collector.snapshot()["processes"]
        self.assertEqual({row["start_ticks"] for row in rows}, {10, 11})
        self.assertEqual(collector.snapshot()["sent_bytes"], 30)

    def test_snapshot_excludes_process_names_without_counting_them_in_totals(self):
        collector = Collector()
        identities = {101: (10, "openvpn"), 202: (20, "browser")}
        with patch("collector.proc_identity", side_effect=lambda pid: identities[pid]):
            collector.add_event("sent", 101, 1000)
            collector.add_event("received", 101, 2000)
            collector.add_event("sent", 202, 30)
            collector.add_event("received", 202, 40)
            collector.flush_tick()

        snapshot = collector.snapshot(["OpenVPN"])
        self.assertEqual([row["name"] for row in snapshot["processes"]], ["browser"])
        self.assertEqual(snapshot["sent_bytes"], 30)
        self.assertEqual(snapshot["received_bytes"], 40)
        self.assertEqual(collector.snapshot()["sent_bytes"], 1030)

    def test_history_and_today_exclusions_apply_to_stored_data_dynamically(self):
        collector = Collector()
        collector.history_db = sqlite3.connect(":memory:")
        collector.history_db.execute(
            "CREATE TABLE traffic_history (bucket INTEGER, pid INTEGER, start_ticks INTEGER, "
            "name TEXT, received_bytes INTEGER, sent_bytes INTEGER, "
            "PRIMARY KEY(bucket, pid, start_ticks))"
        )
        bucket = int(time.time() // 60 * 60)
        collector.history_db.executemany(
            "INSERT INTO traffic_history VALUES (?, ?, ?, ?, ?, ?)",
            [
                (bucket, 101, 10, "openvpn", 200, 300),
                (bucket, 202, 20, "browser", 40, 60),
            ],
        )

        today = collector.today_snapshot(["OPENVPN"])
        self.assertEqual((today["received_bytes"], today["sent_bytes"]), (40, 60))
        self.assertEqual([row["name"] for row in today["processes"]], ["browser"])

        history = collector.history_snapshot(3600, excluded_processes=["openvpn"])
        self.assertEqual([row["name"] for row in history["processes"]], ["browser"])
        self.assertEqual(sum(row["received_bytes"] for row in history["samples"]), 40)
        self.assertEqual(sum(row["sent_bytes"] for row in history["samples"]), 60)

        unfiltered_today = collector.today_snapshot()
        self.assertEqual((unfiltered_today["received_bytes"], unfiltered_today["sent_bytes"]), (240, 360))
        collector.history_db.close()

    def test_reads_real_proc_identity(self):
        import os

        identity = proc_identity(os.getpid())
        self.assertIsNotNone(identity)
        self.assertEqual(identity[1], "python3")

    def test_bpf_capability_check_accepts_modern_or_legacy_privileges(self):
        modern = (1 << 38) | (1 << 39)
        self.assertTrue(has_bpf_capabilities(hex(modern)))
        self.assertTrue(has_bpf_capabilities(hex(1 << 21)))
        self.assertFalse(has_bpf_capabilities(hex(1 << 39)))


if __name__ == "__main__":
    unittest.main()
