from collections import Counter
from pathlib import Path
from statistics import mean

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from des import encrypt_block


KEY = bytes.fromhex("133457799BBCDFF1")
PLAINTEXT = bytes.fromhex("0123456789ABCDEF")
EXPECTED_CIPHERTEXT = bytes.fromhex("85E813540F0AB405")
BIT_COUNT = 64
OUTPUT = Path(__file__).resolve().parents[1] / "results" / "avalanche.png"


def flip_bit(value: bytes, bit: int) -> bytes:
    return (int.from_bytes(value, "big") ^ (1 << bit)).to_bytes(8, "big")


def bit_distance(first: bytes, second: bytes) -> int:
    return (int.from_bytes(first, "big") ^ int.from_bytes(second, "big")).bit_count()


def print_statistics(label: str, distances: list[int]) -> None:
    average = mean(distances)
    frequencies = sorted(Counter(distances).items())
    print(f"{label} ({len(distances)} змін):")
    print(f"  Мінімум {min(distances)}, максимум {max(distances)}")
    print(f"  Середнє {average:.4f} біта ({average / BIT_COUNT:.4%})")
    print("  Частоти (змінені біти: кількість випадків):")
    print("  " + ", ".join(f"{value}: {count}" for value, count in frequencies))


def save_histograms(plaintext_distances: list[int], key_distances: list[int]) -> None:
    figure, axes = plt.subplots(
        1, 2, figsize=(11, 4.3), sharex=True, sharey=True, layout="constrained"
    )
    bins = [value - 0.5 for value in range(BIT_COUNT + 2)]
    for axis, distances, title in zip(
        axes,
        (plaintext_distances, key_distances),
        ("Зміна біта відкритого тексту", "Зміна біта ключа, включно з бітами парності"),
        strict=True,
    ):
        axis.hist(distances, bins=bins, color="#285C96", edgecolor="white", linewidth=0.4)
        axis.set_title(title)
        axis.set_xlabel("Кількість змінених бітів шифротексту")
        axis.set_xticks(range(0, BIT_COUNT + 1, 8))
        axis.set_xlim(-1, BIT_COUNT + 1)
        axis.set_axisbelow(True)
        axis.grid(axis="y", alpha=0.25)
    axes[0].set_ylabel("Кількість випадків")
    axes[1].annotate(
        "8 бітів парності",
        xy=(0, key_distances.count(0)),
        xytext=(6, -4),
        textcoords="offset points",
        va="top",
    )
    OUTPUT.parent.mkdir(exist_ok=True)
    figure.savefig(OUTPUT, dpi=240)
    plt.close(figure)


def main() -> None:
    baseline = encrypt_block(PLAINTEXT, KEY)
    if baseline != EXPECTED_CIPHERTEXT:
        raise ValueError("Початковий шифротекст не збігається з тестовим вектором")

    plaintext_distances = [
        bit_distance(baseline, encrypt_block(flip_bit(PLAINTEXT, bit), KEY))
        for bit in range(BIT_COUNT)
    ]
    key_distances = [
        bit_distance(baseline, encrypt_block(PLAINTEXT, flip_bit(KEY, bit)))
        for bit in range(BIT_COUNT)
    ]
    parity_distances = key_distances[::8]
    effective_distances = [distance for bit, distance in enumerate(key_distances) if bit % 8]
    if any(parity_distances):
        raise ValueError("Зміна біта парності вплинула на шифротекст")

    print(f"Початковий шифротекст: {baseline.hex().upper()}")
    print_statistics("Біти відкритого тексту", plaintext_distances)
    print_statistics("Усі біти ключа", key_distances)
    print_statistics("Ефективні біти ключа", effective_distances)
    print(f"Відстані для восьми бітів парності: {parity_distances}")
    save_histograms(plaintext_distances, key_distances)
    print(f"Гістограми: {OUTPUT}")


if __name__ == "__main__":
    main()
