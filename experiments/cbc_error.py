from modes import BLOCK_SIZE, cbc_decrypt_blocks, cbc_encrypt_blocks, pkcs7_pad


KEY = bytes.fromhex("0123456789ABCDEF")
IV = bytes.fromhex("1234567890ABCDEF")
MESSAGE = b"Now is the time for all "


def split_blocks(data: bytes) -> list[bytes]:
    return [data[offset:offset + BLOCK_SIZE] for offset in range(0, len(data), BLOCK_SIZE)]


def main() -> None:
    padded = pkcs7_pad(MESSAGE)
    ciphertext = cbc_encrypt_blocks(padded, KEY, IV)
    damaged_ciphertext = bytearray(ciphertext)
    damaged_ciphertext[BLOCK_SIZE] ^= 1

    original = cbc_decrypt_blocks(ciphertext, KEY, IV)
    damaged = cbc_decrypt_blocks(bytes(damaged_ciphertext), KEY, IV)
    if original != padded:
        raise ValueError("Розшифрований блоковий текст не збігається з доповненим повідомленням")

    original_blocks = split_blocks(original)
    damaged_blocks = split_blocks(damaged)
    differences = [
        int.from_bytes(before, "big") ^ int.from_bytes(after, "big")
        for before, after in zip(original_blocks, damaged_blocks, strict=True)
    ]
    first, second, third, fourth = differences
    expected_bit = int.from_bytes(b"\x01" + bytes(BLOCK_SIZE - 1), "big")
    if first != 0 or second == 0 or third != expected_bit or fourth != 0:
        raise ValueError("Помилка поширилася інакше, ніж передбачає режим CBC")

    print(f"IV: {IV.hex().upper()}")
    print("Блок  Початковий шифротекст  Змінений шифротекст")
    for number, (before, after) in enumerate(
        zip(split_blocks(ciphertext), split_blocks(damaged_ciphertext), strict=True), start=1
    ):
        print(f"{number:>4}  {before.hex().upper():<21}  {after.hex().upper()}")

    effects = ("Без змін", "Спотворений блок", "Інверсія одного біта", "Без змін")
    print()
    print("Блок  Початковий текст  Після пошкодження  XOR               Біти  Характер")
    for number, (before, after, difference, effect) in enumerate(
        zip(original_blocks, damaged_blocks, differences, effects, strict=True), start=1
    ):
        print(
            f"{number:>4}  {before.hex().upper()}  {after.hex().upper():<17}  "
            f"{difference:016X}  {difference.bit_count():>4}  {effect}"
        )


if __name__ == "__main__":
    main()
