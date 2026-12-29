"""One-command CLI for the wallet exit harness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .harness import CLASS_INCONCLUSIVE, ROOT, check_manifest, expected_match, run_suite
from .manifest import ManifestError


def _write(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check whether a delegated wallet can be left with owner keys.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    one = sub.add_parser("check", help="Check one manifest")
    one.add_argument("--manifest", required=True)
    one.add_argument("--out", required=True)

    suite = sub.add_parser("suite", help="Check every manifest in a directory")
    suite.add_argument("--manifests", default=str(ROOT / "fixtures" / "manifests"))
    suite.add_argument("--out", required=True)

    args = parser.parse_args(argv)
    out = Path(args.out)
    try:
        if args.cmd == "check":
            report = check_manifest(Path(args.manifest))
            matched = expected_match(report)
            report["ok"] = matched
            if report.get("expected"):
                code = 0 if matched else 1
            elif report.get("classification") == CLASS_INCONCLUSIVE:
                code = 3
            else:
                code = 0 if matched else 1
        else:
            report = run_suite(Path(args.manifests))
            code = 0 if report["ok"] else 1
    except ManifestError as exc:
        report = {"ok": False, "error": str(exc), "exitCode": 2}
        _write(out, report)
        print(json.dumps({"ok": False, "exitCode": 2, "error": str(exc), "out": str(out)}))
        return 2
    except Exception as exc:
        report = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "exitCode": 2}
        _write(out, report)
        print(json.dumps({"ok": False, "exitCode": 2, "error": report["error"], "out": str(out)}))
        return 2

    report["exitCode"] = code
    _write(out, report)
    print(json.dumps({"ok": code == 0, "exitCode": code, "out": str(out)}))
    return code


if __name__ == "__main__":
    sys.exit(main())
