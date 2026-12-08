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
    # Embedded Python ignores PYTHONPATH and already lists the portable copy.
    sys.path[:0] = [str(backend), str(root)]
    sys.dont_write_bytecode = True

    targets = args.targets or ["discover", "-s", str(backend / "tests"), "-v"]
    unittest.main(module=None, argv=["scripts/dev.py test", *targets])


if __name__ == "__main__":
    main()
