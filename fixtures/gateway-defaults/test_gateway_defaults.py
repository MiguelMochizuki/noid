import json
import unittest
from pathlib import Path


class GatewayDefaultsTest(unittest.TestCase):
    def test_diagnostics_are_disabled_on_first_boot(self):
        defaults = json.loads(Path(__file__).with_name("gateway.json").read_text())
        self.assertIs(defaults["diagnostics_enabled"], False)
