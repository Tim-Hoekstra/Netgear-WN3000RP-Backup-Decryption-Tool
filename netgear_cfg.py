#!/usr/bin/env python3
"""Decrypt a Netgear WN3000RP (and similar Broadcom-era) .cfg backup and dump the whole config.

Encryption: single DES, ECB, 8-byte blocks. Base key "NtgrBak\\0"; for every
block key[0] += 8, with the overflow carried into key[1], key[2], and so on.
Each 8-byte ASCII key is packed 7 bits at a time into a 56-bit DES key.
Based on Roberto Paleari's 2013 WNR1000v3 advisory, with the carry fix
that 64 KB WN3000RP backups need.

Usage:
  netgear_cfg.py NETGEAR_WN3000RP.cfg                 dump every entry to NETGEAR_WN3000RP.txt
  netgear_cfg.py NETGEAR_WN3000RP.cfg -o out.txt      choose the output file
  netgear_cfg.py NETGEAR_WN3000RP.cfg --raw out.bin   also save the raw decrypted image
"""
import argparse, os, sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
except ImportError:
    sys.exit("needs the 'cryptography' package: pip install cryptography")

BASE_KEY = b"NtgrBak\x00"
HEADER_LEN = 24


def derive_des_key(ascii_key: bytes) -> bytes:
    bits = int.from_bytes(ascii_key, "big")
    return bytes(((bits >> (64 - 7 * (i + 1))) & 0x7F) << 1 for i in range(8))


def block_keys(n):
    k = bytearray(BASE_KEY)
    for _ in range(n):
        inc = 8
        for j in range(len(k)):
            v = k[j] + inc
            k[j] = v & 0xFF
            if v <= 0xFF:
                break
            inc = 1
        yield derive_des_key(bytes(k))


def decrypt(data: bytes) -> bytes:
    if len(data) % 8:
        sys.exit("length %d is not a multiple of 8: not an NtgrBak .cfg?" % len(data))
    out = bytearray()
    for i, key in enumerate(block_keys(len(data) // 8)):
        d = Cipher(TripleDES(key * 3), modes.ECB()).decryptor()  # K1=K2=K3 is single DES
        out += d.update(data[i * 8:i * 8 + 8]) + d.finalize()
    return bytes(out)


def entries(raw: bytes):
    # NVRAM entries are NUL-separated; erased flash is 0xFF. Keep everything else, in file order.
    for e in raw[HEADER_LEN:].split(b"\0"):
        e = e.strip(b"\xff")
        if e:
            yield e.decode("latin1").encode("unicode_escape").decode("ascii")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("-o", "--out", help="output text file (default: <input>.txt)")
    ap.add_argument("--raw", help="also write the raw decrypted image here")
    a = ap.parse_args()

    raw = decrypt(open(a.input, "rb").read())
    lines = list(entries(raw))

    out = a.out or os.path.splitext(a.input)[0] + ".txt"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote %d entries to %s" % (len(lines), out))

    if a.raw:
        fd = os.open(a.raw, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        print("wrote raw image to %s" % a.raw)


if __name__ == "__main__":
    main()
