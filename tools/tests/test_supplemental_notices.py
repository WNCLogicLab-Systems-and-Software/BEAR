import tempfile
import unittest
from pathlib import Path


class TestSupplementalNotices(unittest.TestCase):
    def test_nonstandard_and_outside_linux_notices_survive_generation(self):
        from tools.generate_third_party_notices import supplemental_notice_markdown
        source = Path(__file__).resolve().parents[2]
        text = supplemental_notice_markdown(source)
        for crate, name in [('curve25519-dalek-5.0.0', 'ACKNOWLEDGEMENTS.md'), ('uds_windows-1.2.1', 'THIRDPARTYNOTICES'), ('r-efi-6.0.0', 'AUTHORS'), ('r-efi-6.0.0', 'README.md')]:
            raw = (source / 'docs/legal/dependencies/third-party-license-texts' / crate / name).read_text()
            self.assertIn(raw.rstrip(), text)
