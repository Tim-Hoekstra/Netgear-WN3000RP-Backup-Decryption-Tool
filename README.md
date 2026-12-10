# Netgear WN3000RP Backup Decrypt Tool

Decrypts a Netgear WN3000RP (and similar Broadcom-era Netgear device) `.cfg` configuration backup and dumps every NVRAM entry to a plain text file.

> [!WARNING]
> **For authorised testing only.** Use this tool only on devices and backup files that you own, or that you have explicit written permission to test. A decrypted backup can reveal Wi-Fi passphrases, admin credentials and other sensitive settings. Unauthorised access to computer systems or data is illegal in most jurisdictions.

## How it works

The backup is encrypted with single DES in ECB mode, in 8-byte blocks:

- The base key is `NtgrBak\0`.
- For each block, `key[0]` is increased by 8, and any overflow carries into `key[1]`, `key[2]` and so on.
- Each 8-byte ASCII key is packed 7 bits at a time into a 56-bit DES key.

The method comes from Roberto Paleari's 2013 WNR1000v3 advisory. This tool adds the carry fix that 64 KB WN3000RP backups need.

After decryption, the tool skips the 24-byte header, splits the image on NUL bytes, drops erased-flash `0xFF` padding, and writes each entry on its own line in file order.

## Requirements

- Python 3
- The `cryptography` package:

```sh
pip install cryptography
```

## Usage

```sh
# Dump every entry to NETGEAR_WN3000RP.txt
python netgear_cfg.py NETGEAR_WN3000RP.cfg

# Choose the output file
python netgear_cfg.py NETGEAR_WN3000RP.cfg -o out.txt

# Also save the raw decrypted image
python netgear_cfg.py NETGEAR_WN3000RP.cfg --raw out.bin
```

Output files are created with `0600` permissions on systems that support them, because they may contain credentials. Handle them carefully and delete them when you no longer need them.

## Disclaimer and no liability

This software is provided **"as is", without warranty of any kind**, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose and non-infringement.

The author and contributors accept **no liability** for any claim, damage, loss or legal consequence, whether direct or indirect, arising from the use or misuse of this tool. That includes data loss, device damage, service disruption or breach of any law or agreement.

You are solely responsible for making sure your use is lawful and authorised. By using this tool you agree to these terms.

This project is not affiliated with, endorsed by or supported by NETGEAR, Inc. "Netgear" and "WN3000RP" are trademarks of their respective owner and are used here only to describe compatibility.

## License

Released under the [MIT License](LICENSE).
