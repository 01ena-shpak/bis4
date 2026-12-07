import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import call, patch

from modes import (
    cbc_decrypt,
    cbc_decrypt_blocks,
    cbc_encrypt,
    cbc_encrypt_blocks,
    cbc_mac,
    pkcs7_pad,
    pkcs7_unpad,
    verify_mac,
)


KEY = bytes.fromhex("0123456789ABCDEF")
IV = bytes.fromhex("1234567890ABCDEF")
MESSAGE = b"Now is the time for all "
FIPS_CIPHERTEXT = bytes.fromhex(
    "E5C7CDDE872BF27C 43E934008C389C0F 683788499A7C05F6"
)
FULL_PADDING = bytes([8]) * 8
MESSAGE_MAC = bytes.fromhex("11B27D834A55577B")


class PKCS7Test(unittest.TestCase):
    def test_pad_and_unpad(self):
        for size in range(1, 8):
            with self.subTest(size=size):
                data = b"A" * size
                padded = data + bytes([8 - size]) * (8 - size)
                self.assertEqual(pkcs7_pad(data), padded)
                self.assertEqual(pkcs7_unpad(padded), data)

    def test_pad_empty_and_aligned_data(self):
        for data in (b"", b"12345678", MESSAGE):
            with self.subTest(data=data):
                padded = data + FULL_PADDING
                self.assertEqual(pkcs7_pad(data), padded)
                self.assertEqual(pkcs7_unpad(padded), data)

    def test_reject_invalid_padding(self):
        for data in (b"", b"\x01", b"1234567\x00", b"1234567\x09", b"123456\x01\x02"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                pkcs7_unpad(data)


class CBCTest(unittest.TestCase):
    def test_fips_81_vector(self):
        self.assertEqual(cbc_encrypt_blocks(MESSAGE, KEY, IV), FIPS_CIPHERTEXT)
        self.assertEqual(cbc_decrypt_blocks(FIPS_CIPHERTEXT, KEY, IV), MESSAGE)

        padded = cbc_encrypt_blocks(pkcs7_pad(MESSAGE), KEY, IV)
        self.assertEqual(padded, FIPS_CIPHERTEXT + bytes.fromhex("62C16A27E4FCF277"))
        self.assertEqual(cbc_decrypt(IV + padded, KEY), MESSAGE)

    def test_encrypt_decrypt_round_trip(self):
        for data in (b"", b"1234567", b"12345678", bytes(range(256))):
            with self.subTest(data=data):
                encrypted = cbc_encrypt(data, KEY)
                self.assertEqual(len(encrypted), 8 + len(pkcs7_pad(data)))
                self.assertEqual(cbc_decrypt(encrypted, KEY), data)

    def test_random_iv_and_output_format(self):
        second_iv = bytes.fromhex("FEDCBA0987654321")
        with patch("modes.secrets.token_bytes", side_effect=[IV, second_iv]) as random_bytes:
            first = cbc_encrypt(MESSAGE, KEY)
            second = cbc_encrypt(MESSAGE, KEY)

        self.assertEqual(random_bytes.call_args_list, [call(8), call(8)])
        self.assertEqual(first, IV + cbc_encrypt_blocks(pkcs7_pad(MESSAGE), KEY, IV))
        self.assertEqual(
            second, second_iv + cbc_encrypt_blocks(pkcs7_pad(MESSAGE), KEY, second_iv)
        )
        self.assertNotEqual(first[8:], second[8:])

    def test_reject_invalid_iv_lengths(self):
        for operation in (cbc_encrypt_blocks, cbc_decrypt_blocks):
            for size in (0, 7, 9):
                with self.subTest(operation=operation.__name__, size=size):
                    with self.assertRaises(ValueError):
                        operation(MESSAGE, KEY, bytes(size))

    def test_reject_invalid_block_lengths(self):
        for operation in (cbc_encrypt_blocks, cbc_decrypt_blocks):
            for size in (0, 7, 9, 15):
                with self.subTest(operation=operation.__name__, size=size):
                    with self.assertRaises(ValueError):
                        operation(bytes(size), KEY, IV)

    def test_reject_invalid_ciphertext_lengths(self):
        for size in (0, 7, 8, 15, 17, 23):
            with self.subTest(size=size), self.assertRaises(ValueError):
                cbc_decrypt(bytes(size), KEY)

    def test_reject_invalid_decrypted_padding(self):
        ciphertext = cbc_encrypt_blocks(b"1234567\x00", KEY, IV)
        with self.assertRaises(ValueError):
            cbc_decrypt(IV + ciphertext, KEY)

    def test_encryption_trace(self):
        trace_output = io.StringIO()
        with redirect_stdout(trace_output):
            traced = cbc_encrypt_blocks(MESSAGE, KEY, IV, trace=True)

        normal_output = io.StringIO()
        with redirect_stdout(normal_output):
            normal = cbc_encrypt_blocks(MESSAGE, KEY, IV)

        self.assertEqual(traced, normal)
        self.assertEqual(normal_output.getvalue(), "")
        self.assertEqual(
            [line.split() for line in trace_output.getvalue().splitlines()[1:]],
            [
                ["1", "4E6F772069732074", "1234567890ABCDEF", "5C5B2158F9D8ED9B", "E5C7CDDE872BF27C"],
                ["2", "68652074696D6520", "E5C7CDDE872BF27C", "8DA2EDAAEE46975C", "43E934008C389C0F"],
                ["3", "666F7220616C6C20", "43E934008C389C0F", "25864620ED54F02F", "683788499A7C05F6"],
            ],
        )


class CBCMACTest(unittest.TestCase):
    def test_message_vector(self):
        self.assertEqual(cbc_mac(MESSAGE, KEY), MESSAGE_MAC)

    def test_empty_message_vector(self):
        self.assertEqual(cbc_mac(b"", KEY), bytes.fromhex("086F9A1D74C94D4E"))

    def test_verify_mac(self):
        self.assertIs(verify_mac(MESSAGE, KEY, MESSAGE_MAC), True)
        self.assertIs(verify_mac(MESSAGE + b"!", KEY, MESSAGE_MAC), False)
        self.assertIs(verify_mac(MESSAGE, KEY, MESSAGE_MAC[:-1] + b"\x00"), False)
        self.assertIs(verify_mac(MESSAGE, KEY, MESSAGE_MAC[:-1]), False)
