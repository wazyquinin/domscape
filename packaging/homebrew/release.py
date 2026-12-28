"""Render the stable formula from the exact source tarball that will be published."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

parser = argparse.ArgumentParser()
parser.add_argument("archive", type=Path, help="domscape-X.Y.Z.tar.gz release asset")
args = parser.parse_args()
version = re.fullmatch(r"domscape-(\d+\.\d+\.\d+)\.tar\.gz", args.archive.name)
if not version:
    parser.error("expected domscape-X.Y.Z.tar.gz")
with tarfile.open(args.archive, "r:gz") as tar:
    names = set(tar.getnames())
    for required in ("CMakeLists.txt", "src/main.cpp", "models/dsocr01_cursive.bin", "plugin/plugin.json"):
        if f"domscape-{version[1]}/{required}" not in names:
            parser.error(f"missing {required} from release archive")
    with tar.extractfile(f"domscape-{version[1]}/plugin/plugin.json") as manifest:
        if json.load(manifest).get("version") != version[1]:
            parser.error("filename and plugin version differ")
digest = hashlib.sha256(args.archive.read_bytes()).hexdigest()
url = f"https://github.com/wazyquinin/domscape/releases/download/v{version[1]}/{args.archive.name}"
source = Path(__file__).with_name("domscape.rb").read_text()
print(source.replace('  head "', f'  url "{url}"\n  sha256 "{digest}"\n  head "'), end="")
