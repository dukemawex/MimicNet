from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts.build_index import build_index, load_manifest


def event(session_id: str = "session-0001", command: str = "whoami") -> dict[str, str]:
    return {
        "session_id": session_id,
        "timestamp": "2026-01-02T03:04:05Z",
        "command": command,
        "tactic": "Discovery",
        "technique": "T1033",
    }


class BuildIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)

    def write(self, name: str, payload: object) -> Path:
        path = self.directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_excludes_existing_index_and_counts_real_events(self) -> None:
        self.write("one.json", event())
        self.write("two.json", event(session_id="session-0002", command="cat file"))
        self.write(
            "INDEX.json",
            {"session_id": "not-an-event", "total_events": 999},
        )
        index = build_index(self.directory)
        self.assertEqual(index["total_events"], 2)
        self.assertEqual(index["unique_sessions"], 2)
        self.assertEqual(index["tactics_summary"], {"Discovery": 2})
        self.assertEqual(index["technique_summary"], {"T1033": 2})

    def test_empty_directory_produces_an_empty_index(self) -> None:
        index = build_index(self.directory)
        self.assertEqual(index["total_events"], 0)
        self.assertEqual(index["unique_sessions"], 0)
        self.assertEqual(index["tactics_summary"], {})

    def test_rejects_invalid_session_id(self) -> None:
        path = self.write("bad.json", event(session_id="../escape"))
        with self.assertRaisesRegex(ValueError, "invalid session_id"):
            load_manifest(path)

    def test_rejects_naive_timestamp(self) -> None:
        payload = event()
        payload["timestamp"] = "2026-01-02T03:04:05"
        path = self.write("bad.json", payload)
        with self.assertRaisesRegex(ValueError, "timezone"):
            load_manifest(path)

    def test_rejects_malformed_json(self) -> None:
        path = self.directory / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid JSON"):
            load_manifest(path)

    def test_rejects_non_string_technique(self) -> None:
        payload = event()
        payload["technique"] = 1033  # type: ignore[assignment]
        path = self.write("bad.json", payload)
        with self.assertRaisesRegex(ValueError, "technique must be a string"):
            load_manifest(path)


if __name__ == "__main__":
    unittest.main()
