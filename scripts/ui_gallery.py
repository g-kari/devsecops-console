"""Export only the four approved synthetic Chrome views, never the QA directory."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile

from PIL import Image, ImageDraw, ImageStat


SCREENS = ('overview', 'findings', 'assets', 'legacy-settings')
SIZES = {'desktop': (1440, 1000), 'mobile': (390, 844)}


def load(folder, theme):
    manifest = json.loads((folder / 'manifest.json').read_text())
    if manifest['synthetic'] is not True or manifest['automated_status'] != 'passed':
        raise ValueError('Requires successful synthetic QA')
    sha = manifest['metadata']['DEVSECOPS_BROWSER_QA_HEAD_SHA']
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('Missing revision')
    images = {}
    for screen in SCREENS:
        for view, size in SIZES.items():
            name = f'{screen}.{view}.png'
            entry, = [im for im in manifest['images'] if im['file'] == name]
            path = folder / name
            if (entry['origin'] != 'primary' or entry['status'] != 200 or entry['actual_cdp'] is not True
                    or path.is_symlink() or path.stat().st_size > 512 * 1024):
                raise ValueError(name)
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != entry['sha256']:
                raise ValueError('Checksum mismatch: ' + name)
            with Image.open(BytesIO(data), formats=['PNG']) as png:
                if png.size != size:
                    raise ValueError(name)
                image = png.convert('RGB')
                image.info.clear()
            stat = ImageStat.Stat(image.convert('L'))
            if (stat.median[0] < 128) != (theme == 'dark') or stat.stddev[0] < 1:
                raise ValueError('Unexpected theme or blank screen: ' + name)
            images[f'{screen}.{view}.{theme}.png'] = image
    return sha, images


def generate(root, dest):
    shots, revisions = {}, {}
    for side in ('before', 'after'):
        shots[side] = {}
        for theme in ('light', 'dark'):
            sha, images = load(root / side / theme, theme)
            if revisions.setdefault(side, sha) != sha:
                raise ValueError('Mixed revisions')
            shots[side].update(images)
    dest.mkdir()
    with ZipFile(dest / 'screenshots.zip', 'x') as archive:
        archive.writestr('revisions.json', json.dumps(revisions, indent=2))
        for name, image in shots['after'].items():
            width, height = image.size
            pair = Image.new('RGB', (2 * width + 8, height + 36), '#20252b')
            draw = ImageDraw.Draw(pair)
            for x, side in [(0, 'before'), (width + 8, 'after')]:
                draw.text((x+12, 10), f'{side.upper()}  {revisions[side][:10]}  /  {name}', fill='white')
                pair.paste(shots[side][name], (x, 36))
            for folder, picture in [('current', image), ('compare', pair)]:
                with archive.open(folder + '/' + name, 'w') as stream:
                    picture.save(stream, format='PNG')
    shots['after']['findings.desktop.light.png'].save(dest / 'console-preview.png')
    shots['after']['findings.desktop.dark.png'].save(dest / 'console-preview-dark.png')


if __name__ == '__main__':
    generate(Path(sys.argv[1]), Path(sys.argv[2]))
