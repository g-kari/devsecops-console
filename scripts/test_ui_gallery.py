import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile
from PIL import Image


class TestGallery(unittest.TestCase):
    def test_synthetic_only(self):
        from ui_gallery import generate
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for side in ('before', 'after'):
                for theme in ('light', 'dark'):
                    folder = root / side / theme
                    folder.mkdir(parents=True)
                    images = []
                    for screen in ('assets', 'findings', 'overview', 'legacy-settings'):
                        for view, size in [('desktop', (1440, 1000)), ('mobile', (390, 844))]:
                            path = folder / f'{screen}.{view}.png'
                            image = Image.new('RGB', size, 'white' if theme == 'light' else 'black')
                            image.paste('gray', (20, 20, 160, 90))
                            image.save(path)
                            images.append(dict(file=path.name, status=200, actual_cdp=True, origin='primary',
                                               sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
                    manifest = dict(synthetic=True, automated_status='passed', images=images,
                                    metadata={'DEVSECOPS_BROWSER_QA_HEAD_SHA': 'a'*40 if side == 'before' else 'b'*40})
                    (folder / 'manifest.json').write_text(json.dumps(manifest))
                    (folder / 'private.png').write_bytes(b'not public')
            generate(root, root / 'out')
            with ZipFile(root / 'out' / 'screenshots.zip') as z:
                self.assertEqual(len(z.namelist()), 33)
                self.assertNotIn('private.png', str(z.namelist()))
                self.assertIn('compare/findings.desktop.dark.png', z.namelist())
            manifest['synthetic'] = False
            (folder / 'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                generate(root, root / 'bad')
            manifest['synthetic'] = True
            (folder / 'manifest.json').write_text(json.dumps(manifest))
            path.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                generate(root, root / 'tampered')


if __name__ == '__main__':
    unittest.main()
