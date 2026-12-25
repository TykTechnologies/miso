import unittest

from synthetic import memory_targets


class MemoryTargets(unittest.TestCase):
    def test_qualification_stays_within_sleep_policy(self):
        self.assertEqual(memory_targets("trial", 1, False), [35])
        self.assertEqual(memory_targets("trial", 1, True), [5])
        self.assertEqual(memory_targets("benchmark", 1, False), [80])
        self.assertEqual(memory_targets("speed", 1, False), [80])

    def test_stress_distribution_unchanged(self):
        for n in range(2, 21):
            for services in (False, True):
                levels = [5, 35, 80] if services else [80, 35, 5]
                self.assertEqual(memory_targets("trial", n, services),
                                 [levels[i * 3 // n] for i in range(n)])
