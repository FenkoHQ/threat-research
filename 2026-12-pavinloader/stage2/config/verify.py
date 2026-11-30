"""Compare extracted JSON with the pinned stage-2 configuration references."""

import argparse
from hashlib import sha256
import json
from pathlib import Path


REFERENCE = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))


def canonical_sha256(value):
    # Normalize integer string-table IDs to JSON object keys before sorting.
    normalized = json.loads(json.dumps(value))
    data = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256(data.encode("utf-8")).hexdigest()


def verify(config):
    assembly = config["assembly"]
    profile = REFERENCE["profiles"].get(assembly)
    if profile is None or config["sha256"] != profile["sample_sha256"]:
        raise ValueError("No reference for this assembly and SHA-256")
    static = {key: value for key, value in config.items() if key != "daily_utc_rotation"}
    if canonical_sha256(static) != profile["static_config_sha256"]:
        raise ValueError(f"{assembly} static configuration differs from the reference")
    if "daily_utc_rotation" in config:
        schedule = config["daily_utc_rotation"]
        if canonical_sha256(schedule) != profile["daily_rotation_sha256"]:
            raise ValueError(f"{assembly} daily schedule differs from the reference")
        return f"{assembly}: verified static configuration and {len(schedule)} daily UTC windows"
    return f"{assembly}: verified static configuration"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=f"A schedule is optional. If present, it must cover {REFERENCE['first_day']} through "
               f"{REFERENCE['last_day']}, inclusive.",
    )
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        print(verify(json.loads(args.config.read_text(encoding="utf-8"))))
    except (ValueError, TypeError, KeyError, OSError) as exc:
        parser.exit(1, f"verify: {exc}\n")


if __name__ == "__main__":
    main()
