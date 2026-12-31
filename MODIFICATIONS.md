# libsmb2 and AMSMB2 as used in CLAUDIO

CLAUDIO ships a modified copy of [AMSMB2](https://github.com/amosavian/AMSMB2)
and [libsmb2](https://github.com/sahlberg/libsmb2), both licensed under LGPL 2.1.
This repository holds the complete source of that copy.

- Tag `claudio-17`: as used in CLAUDIO up to version 17.
- Tag `claudio-18`: as used from version 18. AES-CCM and AES-CMAC are removed;
  AES-GCM and GMAC use Apple's CryptoKit (`SMB2Crypto`).
- Tag `claudio-18.0-b1578`: as used from CLAUDIO 18.0 build 1578. The CryptoKit
  functions are public, so that release builds link.

The commit history between the two tags shows every change.
The licence texts are in `LICENSE` and `Dependencies/libsmb2/`.
