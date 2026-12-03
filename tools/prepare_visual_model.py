"""Download the public Chinese-CLIP checkpoint with checksum verification."""
import hashlib
from pathlib import Path
import requests
import truststore

truststore.inject_into_ssl()

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / 'target' / 'visual-search' / 'model'
REVISION = '2cde3ccb200556a653d3e02e4c606793913d09a5'
FILES = {
    'pytorch_model.bin': '7198e28a6741c77c78df6ada4f4071aedb3ee3c57425f5fff0cf8603bc04a14d',
    'vision_model_config.json': '01c1c8795884b64e7ee5ee0e6185189c63c48e41cd666553a22b36940fa3998a',
}


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    MODEL.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.trust_env = False
    for name, expected in FILES.items():
        path = MODEL / name
        if path.exists() and sha256(path) == expected:
            print('verified', name, flush=True)
            continue
        url = 'https://modelscope.cn/models/iic/multi-modal_clip-vit-base-patch16_zh/resolve/' + REVISION + '/' + name
        partial = path.with_suffix('.partial')
        offset = partial.stat().st_size if partial.exists() else 0
        headers = {'Range': 'bytes=%d-' % offset} if offset else {}
        with session.get(url, headers=headers, stream=True, timeout=(20, 60)) as response:
            response.raise_for_status()
            with partial.open('ab' if response.status_code == 206 else 'wb') as output:
                for chunk in response.iter_content(1024 * 1024):
                    output.write(chunk)
        if sha256(partial) != expected:
            raise ValueError('Checksum mismatch: ' + name)
        partial.replace(path)
        print('downloaded and verified', name, path.stat().st_size, flush=True)

if __name__ == '__main__':
    main()
