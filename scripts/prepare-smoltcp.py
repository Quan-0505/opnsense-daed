#!/usr/bin/env python3
"""Prepare a private smoltcp source and a Cargo --config file for FreeBSD builds.

Never edits the Cargo cache, workspace manifests, or lock files. Only a fresh
destination is accepted. Run on the build host with Python 3.11.4+ and Git.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

NAME = "smoltcp-0.12.0"
ARCHIVE_SHA256 = "dad095989c1533c1c266d9b1e8d70a1329dd3723c3edac6d03bbd67e7bf6f4bb"
PATCH = Path(__file__).resolve().parents[1] / "patches" / "smoltcp-0.12-window.patch"


def prepare(archive: Path, destination: Path) -> Path:
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("expected the locked smoltcp 0.12.0 .crate archive")
    if not hasattr(tarfile, "data_filter"):
        raise RuntimeError("Python with tarfile.data_filter is required")
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    parent = destination.parent.resolve(strict=True)
    final = parent / destination.name
    with tempfile.TemporaryDirectory(dir=parent) as folder:
        staging = Path(folder) / "private"
        staging.mkdir(mode=0o700)
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(staging, filter="data")
        tree = staging / NAME
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(staging))
        for key in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]:
            env.pop(key, None)
        for flags in [["--check"], []]:
            subprocess.run(
                ["git", "apply", "--whitespace=error", *flags, str(PATCH)],
                cwd=tree, env=env, check=True,
            )
        if "pub fn set_receive_limit(" not in (tree / "src/socket/tcp.rs").read_text("utf-8"):
            raise ValueError("smoltcp override missing after patch")
        path = json.dumps(str(final / NAME), ensure_ascii=False)
        (staging / "window.toml").write_text(
            f"paths = [{path}]\n", encoding="utf-8", newline="\n"
        )
        staging.rename(final)
    return final / "window.toml"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="locked smoltcp-0.12.0.crate")
    parser.add_argument("destination", type=Path, help="new private build directory")
    args = parser.parse_args()
    print(prepare(args.archive, args.destination))
