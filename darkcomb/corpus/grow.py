"""Grow-only corpus merge. A published corpus never drops a content hash it started with.

A first run, with an empty previous set, may start from the checked-in
``containers/gnu-patch-seeds/`` files. Later runs start from the last saved
corpus. New queue files may be added. Replacing or deleting a previous file
is refused.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def load_files(folder: Path) -> dict[str, bytes]:
    """Read the regular files in one directory. Subdirectories are skipped."""
    if not isinstance(folder, Path):
        raise TypeError("folder must be a Path")
    found: dict[str, bytes] = {}
    if not folder.is_dir():
        return found
    for path in sorted(folder.iterdir()):
        if path.is_file():
            found[path.name] = path.read_bytes()
    return found


def merge_kept(previous: dict[str, bytes], extra: dict[str, bytes]) -> dict[str, bytes]:
    """Keep every previous file's bytes. Add names that are only in extra."""
    if not isinstance(previous, dict) or not isinstance(extra, dict):
        raise TypeError("corpus must be a dict")
    result = dict(previous)
    for name, data in extra.items():
        if not isinstance(name, str) or not isinstance(data, bytes):
            raise TypeError("corpus entries must map str to bytes")
        if name not in result:
            result[name] = data
    return result


def refuse_shrink(started: dict[str, bytes], proposed: dict[str, bytes]) -> None:
    """Raise SystemExit when proposed drops a file the run started with."""
    if not isinstance(started, dict) or not isinstance(proposed, dict):
        raise TypeError("corpus must be a dict")
    missing = sorted(name for name in started if name not in proposed)
    if missing or len(proposed) < len(started):
        detail = ", ".join(missing) if missing else "fewer files"
        raise SystemExit(f"corpus shrink refused: {detail}")


def starting_corpus(previous: dict[str, bytes], seeds: dict[str, bytes]) -> dict[str, bytes]:
    """Empty previous may start from the checked-in seeds. Otherwise keep previous."""
    if not previous:
        return dict(seeds)
    return merge_kept(previous, seeds)


def collect_queue(root: Path) -> dict[str, bytes]:
    """Files from AFL ``queue`` directories under ``root``.

    Two instances use the same names for different inputs, so a name that is
    taken by other bytes gets the content hash as well.
    """
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    found: dict[str, bytes] = {}
    if not root.is_dir():
        return found
    folders: list[Path] = []
    if root.name == "queue":
        folders.append(root)
    folders.extend(path for path in root.rglob("queue") if path.is_dir())
    for folder in folders:
        for name, data in load_files(folder).items():
            if found.setdefault(name, data) != data:
                found[f"{name},{content_hash(data)}"] = data
    return found


def content_hash(data: bytes) -> str:
    """sha256 hex of file bytes. Published names use this, not the basename."""
    if not isinstance(data, bytes):
        raise TypeError("corpus entries must map str to bytes")
    return hashlib.sha256(data).hexdigest()


def hashes_of(files: dict[str, bytes]) -> dict[str, bytes]:
    """One entry per distinct content. The key is the sha256 hex."""
    if not isinstance(files, dict):
        raise TypeError("corpus must be a dict")
    found: dict[str, bytes] = {}
    for name, data in files.items():
        if not isinstance(name, str) or not isinstance(data, bytes):
            raise TypeError("corpus entries must map str to bytes")
        found.setdefault(content_hash(data), data)
    return found


def refuse_hash_shrink(started: dict[str, bytes], proposed: dict[str, bytes]) -> None:
    """Raise SystemExit when proposed drops a content hash the run started with."""
    if not isinstance(started, dict) or not isinstance(proposed, dict):
        raise TypeError("corpus must be a dict")
    missing = sorted(digest for digest in started if digest not in proposed)
    if missing:
        raise SystemExit("corpus shrink refused: " + ", ".join(missing))


def publish_tree(start: Path, queue: Path, dest: Path) -> dict[str, bytes]:
    """Write the hash-named union of start and queue. Refuse a lost start hash.

    Duplicate contents become one file. A publish may add hashes. It may
    not drop a hash that was already in start. Names are the sha256 hex.
    """
    started = hashes_of(load_files(start))
    merged = dict(started)
    for data in collect_queue(queue).values():
        merged.setdefault(content_hash(data), data)
    refuse_hash_shrink(started, merged)
    dest.mkdir(parents=True, exist_ok=True)
    for digest, data in merged.items():
        target = dest / digest
        if target.is_file() and target.read_bytes() == data:
            continue
        target.write_bytes(data)
    written = hashes_of(load_files(dest))
    refuse_hash_shrink(started, written)
    return {digest: merged[digest] for digest in merged}


def register(subparsers) -> None:
    command = subparsers.add_parser("grow", help="union a corpus and refuse a shrink")
    command.add_argument("--start", required=True, help="corpus the run started from")
    command.add_argument("--queue", required=True, help="AFL output or queue directory")
    command.add_argument("--out", required=True, help="directory to publish")
    command.set_defaults(func=_cmd)


def _cmd(args) -> int:
    publish_tree(Path(args.start), Path(args.queue), Path(args.out))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 3:
        raise SystemExit("usage: python3 -m darkcomb.corpus.grow START QUEUE DEST")
    publish_tree(Path(args[0]), Path(args[1]), Path(args[2]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
