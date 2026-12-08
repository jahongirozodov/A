"""Manba kodini tanlab ARKON Desktop testlarini ishga tushiradi."""
import argparse
from pathlib import Path
import sys
import unittest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("test",))
    parser.add_argument("targets", nargs=argparse.REMAINDER, metavar="UNITTEST_TARGET")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    backend = root / "backend"
    # Embedded Python lists the bundled app in _pth. Namespace imports must not fall back to it.
    bundled_app = Path(sys.executable).resolve().parent.parent
    bundled_paths = {bundled_app, bundled_app / "backend"}
    sys.path[:] = [entry for entry in sys.path if Path(entry).resolve() not in bundled_paths]
    sys.path[:0] = [str(backend), str(root)]
    sys.dont_write_bytecode = True

    targets = args.targets or ["discover", "-s", str(backend / "tests"), "-v"]
    unittest.main(module=None, argv=["scripts/dev.py test", *targets])


if __name__ == "__main__":
    main()
