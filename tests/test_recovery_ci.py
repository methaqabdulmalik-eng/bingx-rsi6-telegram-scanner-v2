"""Guard the recovery test workflow and disabled production template."""

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RecoveryCIConfigurationTests(unittest.TestCase):
    def test_offline_tests_use_an_isolated_container(self):
        workflow = (ROOT / '.github/workflows/recovery-ci.yml').read_text()
        self.assertIn('--network none', workflow)
        self.assertIn('python -m unittest discover -s tests', workflow)
        self.assertIn('persist-credentials: false', workflow)
        self.assertNotIn('scanner.py', workflow)
        self.assertNotIn('secrets.', workflow)

    def test_production_workflow_remains_disabled(self):
        self.assertTrue((ROOT / 'docs/P16_production_scan.yml.disabled').is_file())
        self.assertFalse((ROOT / '.github/workflows/scan.yml').exists())


if __name__ == '__main__':
    unittest.main()
