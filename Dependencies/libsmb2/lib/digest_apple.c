/*
 * LOCAL PATCH (Vendor/AMSMB2.patch section 7, claudio-app T-1461): the digests
 * of libsmb2 on CommonCrypto, behind the interfaces of sha.h, md4.h and
 * hmac-md5.h. Replaces sha*.c, usha.c, hmac.c, md4c.c, md5.c and hmac-md5.c.
 *
 * Only what libsmb2 calls exists here: SHA-512 (pre-authentication hash),
 * HMAC-SHA256 (signing, key derivation), HMAC-MD5 and MD4 (NTLMv2). Another
 * version is refused, another function fails to link.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdint.h>

#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>

#include "hmac-md5.h"
#include "md4.h"
#include "sha.h"

int USHAReset(USHAContext *context, SHAversion whichSha)
{
        if (whichSha != SHA512)
                return shaBadParam;
        CC_SHA512_Init(&context->sha512);
        return shaSuccess;
}

int USHAInput(USHAContext *context, const uint8_t *bytes, size_t bytecount)
{
        CC_SHA512_Update(&context->sha512, bytes, (CC_LONG)bytecount);
        return shaSuccess;
}

int USHAResult(USHAContext *context, uint8_t digest[USHAMaxHashSize])
{
        CC_SHA512_Final(digest, &context->sha512);
        return shaSuccess;
}

int hmacReset(HMACContext *context, SHAversion whichSha,
              const unsigned char *key, size_t key_len)
{
        if (whichSha != SHA256)
                return shaBadParam;
        CCHmacInit(&context->hmac, kCCHmacAlgSHA256, key, key_len);
        return shaSuccess;
}

int hmacInput(HMACContext *context, const unsigned char *text, size_t text_len)
{
        CCHmacUpdate(&context->hmac, text, text_len);
        return shaSuccess;
}

int hmacResult(HMACContext *context, uint8_t *digest)
{
        CCHmacFinal(&context->hmac, digest);
        return shaSuccess;
}

void smb2_hmac_md5(unsigned char *text, int text_len, unsigned char *key,
                   unsigned int key_len, unsigned char *digest)
{
        CCHmac(kCCHmacAlgMD5, key, key_len, text, (size_t)text_len, digest);
}

/* NTLMv2 derives its key from the MD4 of the password; CommonCrypto marks MD4
 * as deprecated because it is broken as a digest. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

void MD4Init(MD4_CTX *context)
{
        CC_MD4_Init(context);
}

void MD4Update(MD4_CTX *context, unsigned char *input, unsigned int length)
{
        CC_MD4_Update(context, input, length);
}

void MD4Final(unsigned char digest[16], MD4_CTX *context)
{
        CC_MD4_Final(digest, context);
}

#pragma clang diagnostic pop
