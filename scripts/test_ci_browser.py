"""Check both CI launchers with a fake browser, without network or Chrome."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class TestBrowserLaunch(unittest.TestCase):
    def test_preserves_offline_arguments_and_failure(self):
        with tempfile.TemporaryDirectory(prefix="qa browser's ") as tmp:
            root = Path(tmp)
            chrome = root / 'google-chrome'
            chrome.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 17\n')
            chrome.chmod(0o700)
            launchers = root / 'launchers'
            subprocess.run(['bash', Path(__file__).with_name('prepare_ci_browser.sh'), launchers],
                           env={'PATH': f'{root}:/usr/bin:/bin'}, check=True)
            flags = ['--headless=new', '--remote-debugging-pipe', '--disable-quic',
                     '--proxy-server=http://127.0.0.1:123',
                     '--proxy-bypass-list=<-loopback>;http://127.0.0.1:124',
                     '--host-resolver-rules=MAP * ^NOTFOUND, EXCLUDE 127.0.0.1',
                     f'--log-net-log={root}/log', 'about:blank']
            for theme in ('light', 'dark'):
                with self.subTest(theme=theme):
                    result = subprocess.run([launchers / theme / 'google-chrome', *flags],
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode, 17)
                    self.assertEqual(result.stdout.splitlines(), [
                        '--disable-features=PreconnectToSearch,AutofillServerCommunication,OptimizationHints',
                        '--enable-features=SkipListAccountsWithoutGaiaCookies',
                        *(['--force-dark-mode'] if theme == 'dark' else []), *flags])


if __name__ == '__main__':
    unittest.main()
