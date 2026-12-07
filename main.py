import argparse
import getpass
import re
import sys
import warnings
from pathlib import Path

from modes import cbc_decrypt, cbc_encrypt, cbc_mac, verify_mac


WEAK_KEYS = {
    "0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "E0E0E0E0F1F1F1F1",
    "1F1F1F1F0E0E0E0E",
}

SEMI_WEAK_KEYS = {
    "01FE01FE01FE01FE", "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E001E001F101F1", "E001E001F101F101",
    "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F011F010E010E", "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
}


def parse_hex(value: str, name: str) -> bytes:
    if re.fullmatch(r"[0-9a-fA-F]{16}", value) is None:
        raise ValueError(f"{name} must contain exactly 16 hexadecimal characters")
    return bytes.fromhex(value)


def parse_key(value: str) -> bytes:
    key = parse_hex(value, "DES key")
    for position, byte in enumerate(key, start=1):
        if byte.bit_count() % 2 == 0:
            raise ValueError(f"DES key byte {position} must have odd parity")

    key_hex = value.upper()
    if key_hex in WEAK_KEYS:
        raise ValueError("Weak DES key")
    if key_hex in SEMI_WEAK_KEYS:
        raise ValueError("Semi-weak DES key")
    return key


def read_key(value: str) -> bytes:
    if value == "-":
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("DES key (16 hex characters): ")
    return parse_key(value)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="sh run.sh")
    commands = parser.add_subparsers(dest="mode", required=True)
    for mode in ("enc", "dec", "mac", "verify"):
        command = commands.add_parser(mode)
        command.add_argument("key", metavar="KEYHEX")
        command.add_argument("input_file", type=Path)
        if mode in ("enc", "dec"):
            command.add_argument("output_file", type=Path)
        if mode == "verify":
            command.add_argument("tag", metavar="TAGHEX")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        key = read_key(args.key)
        if args.mode == "verify":
            tag = parse_hex(args.tag, "MAC tag")
        data = args.input_file.read_bytes()

        if args.mode == "enc":
            args.output_file.write_bytes(cbc_encrypt(data, key))
        elif args.mode == "dec":
            args.output_file.write_bytes(cbc_decrypt(data, key))
        elif args.mode == "mac":
            print(cbc_mac(data, key).hex().upper())
        elif verify_mac(data, key, tag):
            print("OK")
        else:
            print("FAIL")
            return 1
    except getpass.GetPassWarning:
        print("Error: a terminal with hidden input is required for the DES key", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("Error: DES key input cancelled", file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
