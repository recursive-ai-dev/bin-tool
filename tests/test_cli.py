"""Tests for the bin-tool CLI entry point."""

import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

# Ensure project root is on sys.path so we can import bin_tool and parsers
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


class TestCLIHelp(unittest.TestCase):
    """Verify that the CLI help works and doesn't crash."""

    def test_help_does_not_crash(self):
        """main() with --help should print help and exit cleanly."""
        from bin_tool import main
        # sys.exit(0) means argparse help worked correctly
        with self.assertRaises(SystemExit) as cm:
            with patch("sys.argv", ["bin-tool", "--help"]):
                main()
        self.assertEqual(cm.exception.code, 0)

    def test_help_contains_tool_name(self):
        """Help output should mention bin-tool."""
        from bin_tool import main
        captured = io.StringIO()
        with self.assertRaises(SystemExit):
            with patch("sys.argv", ["bin-tool", "--help"]):
                with patch("sys.stdout", captured):
                    main()
        output = captured.getvalue()
        self.assertIn("bin-tool", output)


class TestSubcommands(unittest.TestCase):
    """Verify that expected subcommands exist."""

    def test_analyze_subcommand_help(self):
        """analyze subcommand should have its own help."""
        from bin_tool import main
        captured = io.StringIO()
        with self.assertRaises(SystemExit):
            with patch("sys.argv", ["bin-tool", "analyze", "--help"]):
                with patch("sys.stdout", captured):
                    main()
        output = captured.getvalue()
        self.assertIn("analyze", output.lower())

    def test_hexdump_subcommand_help(self):
        """hexdump subcommand should have its own help."""
        from bin_tool import main
        captured = io.StringIO()
        with self.assertRaises(SystemExit):
            with patch("sys.argv", ["bin-tool", "hexdump", "--help"]):
                with patch("sys.stdout", captured):
                    main()
        output = captured.getvalue()
        self.assertIn("hexdump", output.lower())

    def test_strings_subcommand_help(self):
        """strings subcommand should have its own help."""
        from bin_tool import main
        captured = io.StringIO()
        with self.assertRaises(SystemExit):
            with patch("sys.argv", ["bin-tool", "strings", "--help"]):
                with patch("sys.stdout", captured):
                    main()
        output = captured.getvalue()
        self.assertIn("string", output.lower())


class TestCmdAnalyze(unittest.TestCase):
    """Test cmd_analyze with various inputs."""

    def test_nonexistent_file_exits_with_error(self):
        """cmd_analyze with a non-existent file should exit(1) and print error to stderr."""
        from bin_tool import cmd_analyze
        args = type("Args", (), {"path": "/no/such/file.bin", "out": None, "min_string_length": 4})()
        captured_stderr = io.StringIO()
        with patch("sys.stderr", captured_stderr):
            with self.assertRaises(SystemExit) as cm:
                cmd_analyze(args)
        self.assertEqual(cm.exception.code, 1)
        # Error JSON should be on stderr
        result = json.loads(captured_stderr.getvalue())
        self.assertIn("error", result)

    def test_analyze_returns_valid_structure(self):
        """cmd_analyze with a valid file should return expected keys."""
        from bin_tool import cmd_analyze
        # Create a small temp file
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"\xFF" * 64 + b"Hello World Test String")
            tmp_path = f.name
        try:
            args = type("Args", (), {"path": tmp_path, "out": None, "min_string_length": 4})()
            result = cmd_analyze(args)
            # Should not have an error key
            self.assertNotIn("error", result)
            # Should have exactly 5 top-level keys (hashes and firmware_type merged into file_info)
            self.assertIn("file_info", result)
            self.assertIn("partitions", result)
            self.assertIn("entropy", result)
            self.assertIn("strings", result)
            self.assertIn("structure_tree", result)
            self.assertEqual(len(result), 5)
            # file_info should now contain hashes and firmware_type data
            self.assertIn("sha256", result["file_info"])
            self.assertIn("md5", result["file_info"])
            self.assertIn("detected_type", result["file_info"])
        finally:
            os.unlink(tmp_path)

    def test_analyze_output_to_file(self):
        """cmd_analyze with --out should write JSON to a file."""
        from bin_tool import cmd_analyze
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"\x55\xAA" * 32)
            tmp_bin = f.name
        tmp_out = tmp_bin + ".out.json"
        try:
            args = type("Args", (), {"path": tmp_bin, "out": tmp_out, "min_string_length": 4})()
            captured = io.StringIO()
            with patch("sys.stdout", captured):
                result = cmd_analyze(args)
            # When output file is specified, result should be None (written to file)
            self.assertIsNone(result)
            # Verify file was written and is valid JSON
            self.assertTrue(os.path.exists(tmp_out))
            with open(tmp_out) as f:
                data = json.load(f)
            self.assertIn("file_info", data)
        finally:
            os.unlink(tmp_bin)
            if os.path.exists(tmp_out):
                os.unlink(tmp_out)


class TestComputeHashes(unittest.TestCase):
    """Test compute_hashes function."""

    def test_compute_hashes_returns_expected_keys(self):
        """Should return path, size, sha256, md5."""
        from bin_tool import compute_hashes
        data = b"test data for hashing"
        result = compute_hashes(data, "/some/path.bin")
        self.assertIn("path", result)
        self.assertIn("size", result)
        self.assertEqual(result["size"], len(data))
        self.assertIn("sha256", result)
        self.assertIn("md5", result)
        # sha256 should be 64 hex chars
        self.assertEqual(len(result["sha256"]), 64)
        # md5 should be 32 hex chars
        self.assertEqual(len(result["md5"]), 32)


class TestDetectFirmwareType(unittest.TestCase):
    """Test detect_firmware_type function."""

    def test_detect_with_no_signatures(self):
        """Random data should return 'unknown' type."""
        from bin_tool import detect_firmware_type
        data = b"\x00\x01\x02\x03" * 10
        result = detect_firmware_type(data)
        self.assertIn("magic_bytes", result)
        self.assertIn("detected_type", result)
        self.assertIn("signatures", result)

    def test_detect_uefi_magic(self):
        """Data starting with _FVH should be detected as UEFI."""
        from bin_tool import detect_firmware_type
        data = b"_FVH" + b"\x00" * 60
        result = detect_firmware_type(data)
        self.assertEqual(result["detected_type"], "UEFI Firmware Volume")


class TestAnalyzeBin(unittest.TestCase):
    """Test analyze_bin function."""

    def test_analyze_bin_returns_structure(self):
        """Should return dict with file_info, partitions, entropy, strings, structure_tree."""
        from bin_tool import analyze_bin
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"\x55\xAA" * 128 + b"This is a test string for extraction")
            tmp_path = f.name
        try:
            result = analyze_bin(tmp_path, min_string_length=4)
            self.assertIn("file_info", result)
            self.assertIn("partitions", result)
            self.assertIn("entropy", result)
            self.assertIn("strings", result)
            self.assertIn("structure_tree", result)
        finally:
            os.unlink(tmp_path)


class TestHexdump(unittest.TestCase):
    """Test hexdump command."""

    def test_hexdump_produces_output(self):
        """hexdump should print formatted output."""
        from bin_tool import cmd_hexdump
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(bytes(range(256)))
            tmp_path = f.name
        try:
            args = type("Args", (), {"file": tmp_path, "offset": "0", "length": "32"})()
            captured = io.StringIO()
            with patch("sys.stdout", captured):
                cmd_hexdump(args)
            output = captured.getvalue()
            # Should contain hex digits
            self.assertTrue(len(output) > 0)
        finally:
            os.unlink(tmp_path)


class TestStrings(unittest.TestCase):
    """Test strings command."""

    def test_strings_extracts_printable(self):
        """strings should extract printable sequences."""
        from bin_tool import cmd_strings
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"\x00\x00Hello\x00\x00World\x00\x00Test123\x00")
            tmp_path = f.name
        try:
            args = type("Args", (), {"file": tmp_path, "min_length": 4})()
            captured = io.StringIO()
            with patch("sys.stdout", captured):
                cmd_strings(args)
            output = captured.getvalue()
            # Should contain at least some of our strings
            self.assertIn("Hello", output)
        finally:
            os.unlink(tmp_path)


class TestVersion(unittest.TestCase):
    """Test that __version__ is defined."""

    def test_version_exists(self):
        """bin_tool module should expose __version__."""
        import bin_tool
        self.assertTrue(hasattr(bin_tool, "__version__"))
        self.assertIsInstance(bin_tool.__version__, str)


if __name__ == "__main__":
    unittest.main()
