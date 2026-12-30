/*
 * LOCAL PATCH (Vendor/AMSMB2.patch section 8, claudio-app T-1573): AES-128-GCM
 * and AES-128-GMAC, implemented on CryptoKit in SMB2Crypto/SMB2Crypto.swift.
 * Keys and tags are 16 bytes, nonces 12 bytes. All return 0 on success.
 */
#ifndef _SMB2_AEAD_H_
#define _SMB2_AEAD_H_

#include <stddef.h>
#include <stdint.h>

int smb2_aes_gcm_encrypt(const uint8_t *key, const uint8_t *nonce,
                         const uint8_t *aad, ptrdiff_t aad_len,
                         uint8_t *data, ptrdiff_t len, uint8_t *tag);
int smb2_aes_gcm_decrypt(const uint8_t *key, const uint8_t *nonce,
                         const uint8_t *aad, ptrdiff_t aad_len,
                         uint8_t *data, ptrdiff_t len, const uint8_t *tag);
int smb2_aes_gmac(const uint8_t *key, const uint8_t *nonce,
                  const uint8_t *msg, ptrdiff_t len, uint8_t *mac);

#endif /* !_SMB2_AEAD_H_ */
