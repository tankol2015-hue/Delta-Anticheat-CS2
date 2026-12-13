#!/usr/bin/env python3
# decrypt_log.py
# Расшифровывает журнал anticheat.log (XOR+Base64) и выводит записи построчно.
# Только стандартная библиотека.
#
# Использование:
#   python decrypt_log.py [путь_к_логу]
# По умолчанию читается anticheat.log в текущей директории.
# Ключ побайтово идентичен ключу в anticheat_logger.cpp.

import base64
import sys

KEY = b"Kx9pV2mQ7wR4nZ1tL8yB6cD3fH5jG0aSmEuNiCoCs2_2024"


def decrypt_line(raw: str) -> str:
    """Base64-decode -> XOR с циклическим ключом -> UTF-8 (errors='replace')."""
    cipher = base64.b64decode(raw)
    plain = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(cipher))
    return plain.decode("utf-8", errors="replace")


def main(argv: list) -> int:
    path = argv[1] if len(argv) > 1 else "anticheat.log"
    try:
        f = open(path, "rb")
    except OSError as e:
        sys.stderr.write("cannot open %s: %s\n" % (path, e))
        return 1

    with f:
        for n, raw in enumerate(f, 1):
            line = raw.rstrip(b"\r\n").decode("ascii", errors="replace")
            if not line:
                continue
            try:
                sys.stdout.write(decrypt_line(line) + "\n")
            except Exception as e:
                sys.stdout.write("[line %d: decode error — %s]\n" % (n, e))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
