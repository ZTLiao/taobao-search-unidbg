"""Offline tests only. Synthetic envelopes below never enter a signing engine."""
import base64
import contextlib
import io
import json
from pathlib import Path
import unittest

from decode_sgext import compare, decode, main, summarize

ROOT = Path(__file__).resolve().parents[1]


def envelope(fields, count=19):
    header = bytes([0x24, count]) + bytes(29)
    body = b"".join(b"\x1e\x6e" + bytes([t, i, 0x7c]) + v for t, i, v in fields)
    return header + bytes(b ^ (0x23 if i % 2 == 0 else 0x31) for i, b in enumerate(body))


class DecoderTest(unittest.TestCase):
    def test_rejects_short_or_unrecognizable_inputs(self):
        for raw in [b"", b"\x24", bytes(32), b"\x24\x13" + bytes(40)]:
            with self.assertRaises(ValueError):
                decode(raw)

    def test_partial_marker_is_not_a_record_boundary(self):
        value = b"\x70\x1e\x6e\x00\x70\x00\x00\x00\x00\x00\x00"
        raw = envelope([(0x10, 0, value), (0x11, 8, bytes(15))])
        self.assertEqual(value, decode(raw)[2][0][2])
        self.assertTrue(summarize(raw)["id00ShapeMatches"])
        self.assertFalse(summarize(raw)["sourceVerified"])

    def test_bare_terminal_marker_is_not_part_of_last_value(self):
        raw = envelope([(0x11, 8, bytes(15)), (0x10, 5, b"last")])
        # Encrypt terminal marker at its correct parity in the stream.
        pos = len(raw) - 31
        raw += bytes(b ^ (0x23 if (pos + i) % 2 == 0 else 0x31)
                     for i, b in enumerate(b"\x1e\x6e"))
        self.assertEqual(b"last", decode(raw)[2][-1][2])

    def test_rejects_single_marker_and_ambiguous_keys(self):
        with self.assertRaises(ValueError):
            decode(envelope([(0x10, 0, bytes(11))]))
        # Two equally supported keys, no basis for claiming a field is absent.
        first = envelope([(0x10, 0, bytes(11)), (0x11, 8, bytes(15))])
        second = envelope([(0x10, 3, bytes(11)), (0x10, 5, bytes(15))])[31:]
        with self.assertRaises(ValueError):
            decode(first + bytes(b ^ 0x55 for b in second))

    def test_base64_cli_json_does_not_print_values_or_keys(self):
        raw = envelope([(0x11, 8, bytes(15)), (0x10, 3, bytes(15))])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(0, main(["decode_sgext.py", "--b64", base64.b64encode(raw).decode(), "--json"]))
        report = json.loads(out.getvalue())
        self.assertEqual(19, report["headerCount"])
        self.assertEqual(2, len(report["records"]))
        self.assertNotIn("value", report["records"][0])
        self.assertNotIn("key", report)

    def test_diff_reports_missing_bytes_without_requiring_id07(self):
        reference = {"records": [{"type": "10", "id": "00", "length": 11},
                                 {"type": "12", "id": "07", "length": 135}]}
        actual = summarize(envelope([(0x11, 8, bytes(15)), (0x10, 3, bytes(15))]))
        self.assertEqual([11, 135], [r["missingBytes"] for r in compare(reference, actual)])

    def test_existing_samples_match_redacted_metadata_when_available(self):
        for name in ["real-19-metadata.json", "real-20-metadata.json"]:
            metadata = json.loads((ROOT / "src/test/resources/sgext" / name).read_text(encoding="utf-8"))
            path = ROOT / metadata["sample"]
            if not path.is_file():
                self.skipTest("Local binary samples are not committed; metadata contains no replayable request")
            report = summarize(path.read_bytes())
            self.assertEqual(metadata["headerCount"], report["headerCount"])
            self.assertEqual(metadata["records"], report["records"])
            self.assertTrue(report["id00ShapeMatches"])
            self.assertEqual(metadata["headerCount"] == 20, report["id07ShapeMatches"])


if __name__ == "__main__":
    unittest.main()
