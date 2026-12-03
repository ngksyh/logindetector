import unittest

from benchmarks.detection import EVENT_COUNT, compare, generate_events


class LargeDetectionDatasetTest(unittest.TestCase):
    def test_sqlite_and_deque_agree_on_large_dataset(self):
        events = list(generate_events())
        self.assertEqual(len(events), EVENT_COUNT)
        self.assertTrue(any(success for _, _, _, success in events))
        self.assertTrue(any(ip is None for _, _, ip, _ in events))

        results = compare(events, sample_every=389)
        self.assertGreaterEqual(results["sampled_windows"], 60)
