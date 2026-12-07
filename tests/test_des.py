import io
import unittest
from contextlib import redirect_stdout

from des import decrypt_block, encrypt_block, generate_round_keys


FIRST_KEY = bytes.fromhex("133457799BBCDFF1")
FIRST_BLOCK = bytes.fromhex("0123456789ABCDEF")
FIRST_CIPHERTEXT = bytes.fromhex("85E813540F0AB405")
FIPS_KEY = bytes.fromhex("0123456789ABCDEF")
FIPS_BLOCK = b"Now is t"
FIPS_CIPHERTEXT = bytes.fromhex("3FA40E8A984D4815")


class DESTest(unittest.TestCase):
    def test_encrypt_first_vector(self):
        self.assertEqual(encrypt_block(FIRST_BLOCK, FIRST_KEY), FIRST_CIPHERTEXT)

    def test_decrypt_first_vector(self):
        self.assertEqual(decrypt_block(FIRST_CIPHERTEXT, FIRST_KEY), FIRST_BLOCK)

    def test_encrypt_fips_81_vector(self):
        self.assertEqual(encrypt_block(FIPS_BLOCK, FIPS_KEY), FIPS_CIPHERTEXT)

    def test_decrypt_fips_81_vector(self):
        self.assertEqual(decrypt_block(FIPS_CIPHERTEXT, FIPS_KEY), FIPS_BLOCK)

    def test_round_keys(self):
        round_keys = generate_round_keys(FIRST_KEY)
        self.assertEqual(len(round_keys), 16)
        for number, round_key in enumerate(round_keys, start=1):
            with self.subTest(round=number):
                self.assertGreaterEqual(round_key, 0)
                self.assertLess(round_key, 1 << 48)
        self.assertEqual(round_keys[0], 0x1B02EFFC7072)
        self.assertEqual(round_keys[-1], 0xCB3D8B0E17F5)

    def test_rejects_invalid_key_size(self):
        for size in (0, 7, 9):
            with self.subTest(size=size):
                key = bytes(size)
                with self.assertRaises(ValueError):
                    generate_round_keys(key)
                with self.assertRaises(ValueError):
                    encrypt_block(FIRST_BLOCK, key)
                with self.assertRaises(ValueError):
                    decrypt_block(FIRST_CIPHERTEXT, key)

    def test_rejects_invalid_block_size(self):
        for size in (0, 7, 9):
            with self.subTest(size=size):
                block = bytes(size)
                with self.assertRaises(ValueError):
                    encrypt_block(block, FIRST_KEY)
                with self.assertRaises(ValueError):
                    decrypt_block(block, FIRST_KEY)

    def test_encryption_trace(self):
        traced_output = io.StringIO()
        with redirect_stdout(traced_output):
            traced_ciphertext = encrypt_block(FIRST_BLOCK, FIRST_KEY, trace=True)

        normal_output = io.StringIO()
        with redirect_stdout(normal_output):
            normal_ciphertext = encrypt_block(FIRST_BLOCK, FIRST_KEY)

        self.assertEqual(traced_ciphertext, normal_ciphertext)
        self.assertEqual(normal_output.getvalue(), "")

        _, *rows = traced_output.getvalue().splitlines()
        self.assertEqual(len(rows), 16)
        round_keys = generate_round_keys(FIRST_KEY)
        for number, row in enumerate(rows, start=1):
            with self.subTest(round=number):
                round_label, key, left, right = row.split()
                self.assertEqual(round_label, str(number))
                self.assertEqual(key, f"{round_keys[number - 1]:012X}")
                self.assertRegex(left, r"^[0-9A-F]{8}$")
                self.assertRegex(right, r"^[0-9A-F]{8}$")
        self.assertEqual(rows[0].split()[2:], ["F0AAF0AA", "EF4A6544"])
        self.assertEqual(rows[-1].split()[2:], ["43423234", "0A4CD995"])
