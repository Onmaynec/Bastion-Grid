import subprocess
import sys
import unittest

from bastion import __version__
from tools.release_version import validate_release


class ReleaseTests(unittest.TestCase):
    def test_release_version_consistency(self):
        self.assertEqual(validate_release(), 'v'+__version__)

    def test_cli_version(self):
        result = subprocess.check_output([sys.executable, '-m', 'bastion', '--version'], text=True)
        self.assertEqual(result.strip(), __version__)
