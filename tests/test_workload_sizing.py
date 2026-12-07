import unittest
from tools.workload_sizing import Sample, estimate, quota_cycles
class SizingTests(unittest.TestCase):
    def test_observed_max(self): self.assertEqual(estimate(1)['head_encodes'],1199)
    def test_bytes(self): self.assertEqual(estimate(96)['head_encode_bytes'],1639743168)
    def test_reads(self): self.assertEqual(estimate(96)['head_reads'],335616)
    def test_mirrors(self): self.assertEqual(estimate(96)['mirror'],107616)
    def test_bad_cycles(self):
        for x in (0,-1,True,1.5,86401):
            with self.assertRaises(ValueError): estimate(x)
    def test_mixed_workload(self):
        with self.assertRaises(ValueError): estimate(1,samples=(Sample(1,1,1,1,1,1),Sample(2,1,1,1,1,1)))
    def test_quota(self): self.assertEqual(quota_cycles(100000,units_per_cycle=1199),66)
    def test_invalid_quota(self):
        with self.assertRaises(ValueError): quota_cycles(100000,units_per_cycle=0)
if __name__=='__main__': unittest.main()
