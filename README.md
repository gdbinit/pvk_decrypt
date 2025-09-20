<p align="center"><img src="images/nfo.png"></p>

## About

A small utility to decrypt 40-bit encrypted PVK files.
(c
) fG!, 2025 - reverser@put.as - [https://reverse.put.as](https://reverse.put.as)

Real PVK files available from the APT Down - The North Korea Files leak
* https://phrack.org/issues/72/7_md#article
* https://ddosecrets.com/article/apt-down-the-north-korea-files

Reference blogpost: https://reverse.put.as/2025/08/24/rc4bruteforce/

## Greetings

The put.as team, Saber + cyb0rg, #dc351, 0xOpoSec, and all the good friends around the world.

A special fuck you 🖕 to all APTs.

## Usage

```bash
./pvk_decrypt -i input pvk -o output pvk -k key
```

If everything went ok you should have a new PVK file with a decrypted private RSA key that you can use OpenSSL to extract to PEM format.

## Requirements

- A valid decryption key. A Metal based bruteforcer available [here](https://github.com/gdbinit/metal_bruteforce).

- A Mac system with Xcode.

- To use OpenSSL and/or build in Linux: Older OpenSSL versions because PVK and RC4 code was removed on newer versions. Tested with `1.0.2g`. Update the OpenSSL path in Makefile and enable the OpenSSL code and disable CoreCrypto code in source file.
