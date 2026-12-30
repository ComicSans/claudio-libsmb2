// LOCAL TEST (claudio-app T-1573): AES-GCM/GMAC behind lib/smb2-aead.h, the
// SMB signature nonce and which security a negotiate reply allows. GCM values
// are test cases 1 and 4 of the GCM specification (NIST SP 800-38D).
#import <XCTest/XCTest.h>

#include "compat.h"
#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-private.h"
#include "smb2-aead.h"
#include "smb2-security.h"
#include "smb2-signing.h"

static NSData *bytes(NSString *hex) {
    NSMutableData *data = [NSMutableData data];
    for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        uint8_t byte = (uint8_t)strtoul([hex substringWithRange:NSMakeRange(i, 2)].UTF8String, NULL, 16);
        [data appendBytes:&byte length:1];
    }
    return data;
}

@interface SecurityTests : XCTestCase
@end

@implementation SecurityTests

- (void)testGCMKnownAnswerRoundTripAndTampering {
    NSData *key = bytes(@"feffe9928665731c6d6a8f9467308308");
    NSData *iv = bytes(@"cafebabefacedbaddecaf888");
    NSData *aad = bytes(@"feedfacedeadbeeffeedfacedeadbeefabaddad2");
    NSData *plain = bytes(@"d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                          @"1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    NSData *cipher = bytes(@"42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                           @"21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091");
    NSData *tag = bytes(@"5bc94fbc3221a5db94fae95ae7121a47");

    NSMutableData *data = [plain mutableCopy];
    uint8_t computed[16];
    XCTAssertEqual(smb2_aes_gcm_encrypt(key.bytes, iv.bytes, aad.bytes, aad.length,
                                        data.mutableBytes, data.length, computed), 0);
    XCTAssertEqualObjects(data, cipher);
    XCTAssertEqualObjects([NSData dataWithBytes:computed length:16], tag);

    XCTAssertEqual(smb2_aes_gcm_decrypt(key.bytes, iv.bytes, aad.bytes, aad.length,
                                        data.mutableBytes, data.length, computed), 0);
    XCTAssertEqualObjects(data, plain);

    data = [cipher mutableCopy];
    ((uint8_t *)data.mutableBytes)[0] ^= 1;
    XCTAssertNotEqual(smb2_aes_gcm_decrypt(key.bytes, iv.bytes, aad.bytes, aad.length,
                                           data.mutableBytes, data.length, tag.bytes), 0);
}

- (void)testGMACOfNothing {
    uint8_t zero[16] = {0}, mac[16];
    XCTAssertEqual(smb2_aes_gmac(zero, zero, zero, 0, mac), 0);
    XCTAssertEqualObjects([NSData dataWithBytes:mac length:16], bytes(@"58e2fccefa7e3061367f1d57a4e7455a"));
}

// MS-SMB2 3.1.4.1: message id, then bit 0 for a reply and bit 1 for CANCEL.
- (void)testSignatureNonceNamesMessageSenderAndCancel {
    struct smb2_context *smb2 = smb2_init_context();
    smb2->dialect = SMB2_VERSION_0311;
    smb2->signing_algorithm = SMB2_SIGNING_AES_128_GMAC;
    memset(smb2->signing_key, 7, sizeof(smb2->signing_key));
    NSArray *cases = @[@[@(SMB2_READ), @0, @0], @[@(SMB2_READ), @(SMB2_FLAGS_SERVER_TO_REDIR), @1],
                       @[@(SMB2_CANCEL), @0, @2]];
    for (NSArray *entry in cases) {
        uint8_t message[80] = {0};
        message[12] = [entry[0] unsignedCharValue];
        message[16] = [entry[1] unsignedCharValue];
        message[24] = 0x2a;
        uint8_t nonce[12] = {0x2a, 0, 0, 0, 0, 0, 0, 0, [entry[2] unsignedCharValue]};
        uint8_t expected[16], signature[16];
        XCTAssertEqual(smb2_aes_gmac(smb2->signing_key, nonce, message, sizeof(message), expected), 0);
        struct smb2_iovec iov = {message, sizeof(message), NULL};
        XCTAssertEqual(smb2_calc_signature(smb2, signature, &iov, 1), 0);
        XCTAssertEqualObjects([NSData dataWithBytes:signature length:16],
                              [NSData dataWithBytes:expected length:16], @"%@", entry);
    }
    smb2->signing_algorithm = 0;
    uint8_t message[80] = {0}, signature[16];
    struct smb2_iovec iov = {message, sizeof(message), NULL};
    XCTAssertLessThan(smb2_calc_signature(smb2, signature, &iov, 1), 0);
    smb2_destroy_context(smb2);
}

- (void)testSecurityForEveryReply {
    const uint16_t gcm = SMB2_ENCRYPTION_AES_128_GCM, ccm = SMB2_ENCRYPTION_AES_128_CCM;
    const uint16_t gmac = SMB2_SIGNING_AES_128_GMAC, cmac = 1;
    struct { uint16_t dialect, cipher, signing; int asked; enum smb2_security expected; } rows[] = {
        {SMB2_VERSION_0202, 0, 0, 0, SMB2_SECURITY_AS_REQUESTED},
        {SMB2_VERSION_0210, 0, 0, 0, SMB2_SECURITY_AS_REQUESTED},
        {SMB2_VERSION_0210, 0, 0, 1, SMB2_SECURITY_NO_ENCRYPTION},
        {SMB2_VERSION_0300, 0, 0, 0, SMB2_SECURITY_USE_SMB2},
        {SMB2_VERSION_0302, 0, 0, 1, SMB2_SECURITY_NO_ENCRYPTION},
        {SMB2_VERSION_0311, gcm, gmac, 0, SMB2_SECURITY_AS_REQUESTED},
        {SMB2_VERSION_0311, gcm, gmac, 1, SMB2_SECURITY_AS_REQUESTED},
        {SMB2_VERSION_0311, 0, gmac, 0, SMB2_SECURITY_AS_REQUESTED},
        {SMB2_VERSION_0311, ccm, gmac, 1, SMB2_SECURITY_NO_ENCRYPTION},
        {SMB2_VERSION_0311, gcm, cmac, 0, SMB2_SECURITY_ENCRYPT_ALL},
        {SMB2_VERSION_0311, gcm, 0, 1, SMB2_SECURITY_ENCRYPT_ALL},
        {SMB2_VERSION_0311, ccm, 0, 0, SMB2_SECURITY_USE_SMB2},
        {SMB2_VERSION_0311, 0, cmac, 1, SMB2_SECURITY_NO_ENCRYPTION},
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XCTAssertEqual(smb2_security_for(rows[i].dialect, rows[i].cipher, rows[i].signing, rows[i].asked),
                       rows[i].expected, @"row %zu", i);
    }
}

@end
