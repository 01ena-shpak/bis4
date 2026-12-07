import hmac
import secrets

from des import decrypt_block, encrypt_block


BLOCK_SIZE = 8


def pkcs7_pad(data: bytes) -> bytes:
    padding_size = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_size]) * padding_size


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Padded data must contain complete DES blocks")

    padding_size = data[-1]
    if not 1 <= padding_size <= BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")
    if data[-padding_size:] != bytes([padding_size]) * padding_size:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-padding_size]


def _validate_cbc_input(data: bytes, iv: bytes) -> None:
    if len(iv) != BLOCK_SIZE:
        raise ValueError("DES CBC IV must be exactly 8 bytes")
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("DES CBC input must contain complete blocks")


def _xor_blocks(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def cbc_encrypt_blocks(
    data: bytes, key: bytes, iv: bytes, *, trace: bool = False
) -> bytes:
    _validate_cbc_input(data, iv)
    ciphertext = bytearray()
    previous = iv

    if trace:
        print("Block  Plaintext         Previous (IV/C)   XOR               Ciphertext")
    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]
        mixed = _xor_blocks(block, previous)
        encrypted = encrypt_block(mixed, key)
        ciphertext.extend(encrypted)
        if trace:
            block_number = offset // BLOCK_SIZE + 1
            print(
                f"{block_number:>5}  {block.hex().upper()}  "
                f"{previous.hex().upper()}  {mixed.hex().upper()}  "
                f"{encrypted.hex().upper()}"
            )
        previous = encrypted
    return bytes(ciphertext)


def cbc_decrypt_blocks(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    _validate_cbc_input(ciphertext, iv)
    plaintext = bytearray()
    previous = iv

    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset:offset + BLOCK_SIZE]
        decrypted = decrypt_block(block, key)
        plaintext.extend(_xor_blocks(decrypted, previous))
        previous = block
    return bytes(plaintext)


def cbc_encrypt(data: bytes, key: bytes, *, trace: bool = False) -> bytes:
    iv = secrets.token_bytes(BLOCK_SIZE)
    ciphertext = cbc_encrypt_blocks(pkcs7_pad(data), key, iv, trace=trace)
    return iv + ciphertext


def cbc_decrypt(data: bytes, key: bytes) -> bytes:
    iv = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]
    plaintext = cbc_decrypt_blocks(ciphertext, key, iv)
    return pkcs7_unpad(plaintext)


def cbc_mac(data: bytes, key: bytes) -> bytes:
    ciphertext = cbc_encrypt_blocks(pkcs7_pad(data), key, bytes(BLOCK_SIZE))
    return ciphertext[-BLOCK_SIZE:]


def verify_mac(data: bytes, key: bytes, mac: bytes) -> bool:
    return hmac.compare_digest(cbc_mac(data, key), mac)
