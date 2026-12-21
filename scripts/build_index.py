"""Validate TTP manifests and build a deterministic summary index."""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
INDEX_FILENAME = "INDEX.json"


def _required_string(manifest: dict[str, Any], field: str, path: Path) -> str:
    value = manifest.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path}: {field} must be a non-empty string")
    return value


def load_manifest(path: Path) -> dict[str, Any]:
    """Load and validate one event manifest, rejecting ambiguous records."""
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError(f"{path}: manifest must be a JSON object")

    session_id = _required_string(manifest, "session_id", path)
    if not SESSION_ID_PATTERN.fullmatch(session_id):
        raise ValueError(f"{path}: invalid session_id")
    _required_string(manifest, "command", path)
    timestamp = _required_string(manifest, "timestamp", path)
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{path}: invalid timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{path}: timestamp must include a timezone")

    for field in ("tactic", "technique", "description", "client_ip", "user_agent"):
        if field in manifest and not isinstance(manifest[field], str):
            raise ValueError(f"{path}: {field} must be a string when present")
    return manifest


def build_index(manifest_dir: Path) -> dict[str, Any]:
    """Build an index from event files, never from a previously generated index."""
    manifests = [
        load_manifest(path)
        for path in sorted(manifest_dir.glob("*.json"))
        if path.name != INDEX_FILENAME
    ]
    tactics = Counter(
        manifest["tactic"] for manifest in manifests if manifest.get("tactic")
    )
    techniques = Counter(
        manifest["technique"] for manifest in manifests if manifest.get("technique")
    )
    sessions = {manifest["session_id"] for manifest in manifests}

    def sorted_counts(counts: Counter[str]) -> dict[str, int]:
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    return {
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "total_events": len(manifests),
        "unique_sessions": len(sessions),
        "tactics_summary": sorted_counts(tactics),
        "technique_summary": sorted_counts(techniques),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest_dir", nargs="?", type=Path, default=Path("manifests"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    index = build_index(args.manifest_dir)
    output = args.output or args.manifest_dir / INDEX_FILENAME
    output.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(
        f"Indexed {index['total_events']} events across "
        f"{index['unique_sessions']} sessions."
    )


if __name__ == "__main__":
    main()
