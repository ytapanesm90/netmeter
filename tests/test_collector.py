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
