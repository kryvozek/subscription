"""Offline publication gate: load each generated profile with its intended Xray core."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def validate(group, profile_path, binary):
    # Core messages can contain share credentials. Log only the format and the
    # one-based ordinal of a rejected profile, never stderr, a URL or its label.
    try:
        if profile_path.is_symlink() or not (0 < profile_path.stat().st_size <= 64 * 1024**2):
            raise ValueError
        data = json.loads(profile_path.read_bytes())
        if not isinstance(data, list) or not 1 <= len(data) <= 1024:
            raise ValueError
        binary = binary.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="xray-check-") as directory:
            config = Path(directory) / "config.json"
            for index, profile in enumerate(data, 1):
                try:
                    if not isinstance(profile, dict) or not profile.get("outbounds"):
                        raise ValueError
                    config.write_text(json.dumps(profile, allow_nan=False), encoding="utf-8")
                    proc = subprocess.run(
                        [str(binary), "run", "-test", "-config", str(config)],
                        cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, check=False, timeout=8,
                    )
                    if proc.returncode:
                        raise ValueError
                except (ValueError, OSError, subprocess.TimeoutExpired, RecursionError):
                    print(f"{group}: config test failed at profile {index}/{len(data)}.", file=sys.stderr)
                    return False
    except (ValueError, OSError, RecursionError):
        print(f"{group}: invalid profile file or unavailable validator.", file=sys.stderr)
        return False
    print(f"{group}: {len(data)} profiles passed the offline config test.")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modern-core", required=True, type=Path)
    parser.add_argument("--legacy-core", required=True, type=Path)
    parser.add_argument("--output-dir", default=Path("."), type=Path)
    args = parser.parse_args()
    # Check both families even when one fails, but never start a forwarding process.
    modern = validate("modern", args.output_dir / "subscription.txt", args.modern_core)
    legacy = validate("legacy", args.output_dir / "subscription_legacy.txt", args.legacy_core)
    return 0 if modern and legacy else 1


if __name__ == "__main__":
    raise SystemExit(main())
