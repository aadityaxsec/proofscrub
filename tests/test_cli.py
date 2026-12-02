import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from proofscrub.cli import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_text_file_redacts_to_output_file(self):
        src = self.root / "notes.txt"
        src.write_text("Cookie: session=deadbeef\nreporter: a@example.com\n", encoding="utf-8")
        dst = self.root / "clean.txt"
        code, _, err = self.run_cli(str(src), "-o", str(dst))
        self.assertEqual(code, 0)
        body = dst.read_text(encoding="utf-8")
        self.assertNotIn("deadbeef", body)
        self.assertNotIn("a@example.com", body)
        self.assertIn("email=1", err)
        self.assertIn("header=1", err)

    def test_har_detected_from_suffix(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "headers": [{"name": "Authorization", "value": "Bearer abc.def.ghi"}]
                        }
                    }
                ]
            }
        }
        src = self.root / "capture.har"
        src.write_text(json.dumps(har), encoding="utf-8")
        dst = self.root / "clean.har"
        code, _, _ = self.run_cli(str(src), "-o", str(dst))
        self.assertEqual(code, 0)
        parsed = json.loads(dst.read_text(encoding="utf-8"))
        header = parsed["log"]["entries"][0]["request"]["headers"][0]
        self.assertEqual(header["name"], "Authorization")
        self.assertTrue(header["value"].startswith("<REDACTED:"))

    def test_map_file_written(self):
        src = self.root / "notes.log"
        src.write_text("password=hunter2\n", encoding="utf-8")
        dst = self.root / "clean.log"
        map_path = self.root / "map.json"
        code, _, _ = self.run_cli(str(src), "-o", str(dst), "--map", str(map_path))
        self.assertEqual(code, 0)
        payload = json.loads(map_path.read_text(encoding="utf-8"))
        self.assertIn("fingerprints", payload)
        self.assertEqual(payload["counts"], {"credential": 1})

    def test_stdin_and_stdout(self):
        raw = io.BytesIO(b"password=secretvalue\n")
        fake_stdin = io.TextIOWrapper(raw, encoding="utf-8")
        with mock.patch("sys.stdin", fake_stdin):
            code, out, _ = self.run_cli("-", "-f", "text")
        self.assertEqual(code, 0)
        self.assertNotIn("secretvalue", out)
        self.assertIn("<REDACTED:", out)

    def test_invalid_json_exits_two(self):
        src = self.root / "broken.json"
        src.write_text("{not json", encoding="utf-8")
        code, _, err = self.run_cli(str(src))
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_missing_input_exits_two(self):
        code, _, err = self.run_cli(str(self.root / "nope.txt"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read input", err)


if __name__ == "__main__":
    unittest.main()
