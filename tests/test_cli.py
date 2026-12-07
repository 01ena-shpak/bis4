import base64
import getpass
import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from main import main, parse_key


SCRIPT = Path(__file__).resolve().parents[1] / "main.py"
K1 = "133457799BBCDFF1"
K2 = "0123456789ABCDEF"
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/"
    "pLvAAAAAElFTkSuQmCC"
)
FILE_CASES = (
    ("empty.bin", b""),
    ("one.bin", b"\x00"),
    ("eight.bin", bytes(range(8))),
    ("seventeen.bin", bytes(range(17))),
    ("pixel.png", PNG),
    ("cyrillic text.txt", "Лабораторна робота №4\nПеревірка файлу.\n".encode("utf-8")),
)


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CLITest(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(temp)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )

    def assert_exit(self, result, code, stdout=""):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, stdout)
        if code in (0, 1):
            self.assertEqual(result.stderr, "")
        else:
            self.assertTrue(result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_file_round_trips(self):
        encrypted = self.directory / "encrypted.bin"
        restored = self.directory / "restored.bin"
        for filename, data in FILE_CASES:
            with self.subTest(file=filename):
                source = self.directory / filename
                source.write_bytes(data)
                self.assert_exit(self.run_cli("enc", K1, source, encrypted), 0)
                self.assertEqual(encrypted.stat().st_size, 8 + (len(data) // 8 + 1) * 8)
                self.assert_exit(self.run_cli("dec", K1, encrypted, restored), 0)
                self.assertEqual(sha256_file(source), sha256_file(restored))

    def test_mac_verification(self):
        source = self.directory / "source.bin"
        data = b"Now is the time for all "
        source.write_bytes(data)
        self.assert_exit(self.run_cli("mac", K2, source), 0, "11B27D834A55577B\n")
        tag = "11B27D834A55577B"
        self.assert_exit(self.run_cli("verify", K2, source, tag.lower()), 0, "OK\n")
        self.assert_exit(self.run_cli("verify", K1, source, tag), 1, "FAIL\n")
        source.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        self.assert_exit(self.run_cli("verify", K2, source, tag), 1, "FAIL\n")

    def test_encrypt_then_mac(self):
        source = self.directory / "source.txt"
        encrypted = self.directory / "encrypted.bin"
        restored = self.directory / "restored.txt"
        source.write_bytes(FILE_CASES[-1][1])
        self.assert_exit(self.run_cli("enc", K1, source, encrypted), 0)
        mac_result = self.run_cli("mac", K2, encrypted)
        self.assertEqual(mac_result.returncode, 0, mac_result.stderr)
        self.assertRegex(mac_result.stdout, r"\A[0-9A-F]{16}\n\Z")
        tag = mac_result.stdout.strip()
        self.assert_exit(self.run_cli("verify", K2, encrypted, tag), 0, "OK\n")
        self.assert_exit(self.run_cli("dec", K1, encrypted, restored), 0)
        self.assertEqual(sha256_file(source), sha256_file(restored))

        tampered = self.directory / "tampered.bin"
        data = encrypted.read_bytes()
        tampered.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        blocked_output = self.directory / "blocked.txt"
        verification = self.run_cli("verify", K2, tampered, tag)
        if verification.returncode == 0:
            self.run_cli("dec", K1, tampered, blocked_output)
        self.assert_exit(verification, 1, "FAIL\n")
        self.assertFalse(blocked_output.exists())

    def test_key_format_and_parity(self):
        for key in ("", K1[:-1], K1 + "0", "Z" + K1[1:], " " + K1[1:]):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "hexadecimal"):
                parse_key(key)
        self.assertEqual(parse_key(K1.lower()), bytes.fromhex(K1))
        self.assertEqual(parse_key(K2), bytes.fromhex(K2))
        key = bytes.fromhex(K1)
        for index in range(8):
            with self.subTest(byte=index):
                wrong = key[:index] + bytes([key[index] ^ 1]) + key[index + 1:]
                with self.assertRaisesRegex(ValueError, f"byte {index + 1}.*odd parity"):
                    parse_key(wrong.hex())
        for key in ("Z" + K1[1:], K1[:-1], "123457799BBCDFF1"):
            with self.subTest(cli_key=key):
                self.assert_exit(self.run_cli("mac", key, "missing.bin"), 2)

    def test_weak_and_semi_weak_keys(self):
        weak = "0101010101010101 FEFEFEFEFEFEFEFE E0E0E0E0F1F1F1F1 1F1F1F1F0E0E0E0E"
        semi_weak = (
            "01FE01FE01FE01FE FE01FE01FE01FE01 1FE01FE00EF10EF1 E01FE01FF10EF10E "
            "01E001E001F101F1 E001E001F101F101 1FFE1FFE0EFE0EFE FE1FFE1FFE0EFE0E "
            "011F011F010E010E 1F011F010E010E01 E0FEE0FEF1FEF1FE FEE0FEE0FEF1FEF1"
        )
        for keys, message in ((weak, "Weak DES key"), (semi_weak, "Semi-weak DES key")):
            for key in keys.split():
                with self.subTest(key=key):
                    result = self.run_cli("mac", key, "missing.bin")
                    self.assert_exit(result, 2)
                    self.assertIn(message, result.stderr)

    def test_invalid_arguments_and_tag(self):
        for args in ((), ("unknown",), ("enc", K1, "in"), ("mac", K2, "in", "extra"),
                     ("verify", K2, "in")):
            with self.subTest(args=args):
                self.assert_exit(self.run_cli(*args), 2)
        for tag in ("0" * 15, "0" * 17, "G" + "0" * 15, " " + "0" * 15):
            with self.subTest(tag=tag):
                result = self.run_cli("verify", K2, "missing.bin", tag)
                self.assert_exit(result, 2)
                self.assertIn("MAC tag", result.stderr)

    def test_file_and_decryption_errors(self):
        output = self.directory / "output.bin"
        self.assert_exit(self.run_cli("enc", K1, "missing.bin", output), 2)
        self.assert_exit(self.run_cli("mac", K1, self.directory), 2)

        bad = self.directory / "bad.bin"
        bad.write_bytes(bytes(15))
        result = self.run_cli("dec", K1, bad, output)
        self.assert_exit(result, 2)
        self.assertIn("complete blocks", result.stderr)
        self.assertFalse(output.exists())

        bad.write_bytes(bytes.fromhex("1123456789ABCDEF85E813540F0AB405"))
        result = self.run_cli("dec", K1, bad, output)
        self.assert_exit(result, 2)
        self.assertIn("Invalid PKCS#7 padding", result.stderr)
        self.assertFalse(output.exists())

    def test_interactive_key_all_modes(self):
        source = self.directory / "source.txt"
        encrypted = self.directory / "encrypted.bin"
        restored = self.directory / "restored.txt"
        source.write_bytes(b"Now is the time for all ")
        with patch("main.getpass.getpass", side_effect=[K1, K1, K2, K2]) as prompt:
            self.assertEqual(main(["enc", "-", str(source), str(encrypted)]), 0)
            self.assertEqual(main(["dec", "-", str(encrypted), str(restored)]), 0)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["mac", "-", str(source)]), 0)
                self.assertEqual(main(["verify", "-", str(source), "11B27D834A55577B"]), 0)
        self.assertEqual(prompt.call_count, 4)
        self.assertEqual(output.getvalue(), "11B27D834A55577B\nOK\n")
        self.assertEqual(sha256_file(source), sha256_file(restored))

    def test_interactive_key_input_errors(self):
        for error, message in (
            (EOFError, "key input cancelled"),
            (getpass.GetPassWarning, "terminal with hidden input is required"),
        ):
            with self.subTest(error=error), patch("main.getpass.getpass", side_effect=error):
                errors = io.StringIO()
                with redirect_stderr(errors):
                    self.assertEqual(main(["mac", "-", "unused"]), 2)
                self.assertIn(message, errors.getvalue())
