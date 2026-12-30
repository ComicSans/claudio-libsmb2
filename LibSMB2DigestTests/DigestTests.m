// LOCAL TEST (claudio-app T-1461): pins the digests libsmb2 signs and logs in
// with, through the C interface its callers use. The expected values come from
// Python's hashlib/hmac (MD4: RFC 1320), not from this library.
#import <XCTest/XCTest.h>

#include "compat.h"
#include "sha.h"
#include "md4.h"
#include "md5.h"
#include "hmac-md5.h"

typedef struct {
    NSUInteger length;
    __unsafe_unretained NSString *md4;
    __unsafe_unretained NSString *sha512;
    __unsafe_unretained NSString *hmacSHA256;
    __unsafe_unretained NSString *hmacMD5;
    __unsafe_unretained NSString *hmacMD5LongKey;
} DigestVector;

// Empty, partial block, one MD4/MD5/SHA-256 block, one SHA-512 block, many blocks.
static const DigestVector vectors[] = {
    {0, @"31d6cfe0d16ae931b73c59d7e0c089c0",
     @"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
     @"84e6de662128db6a45ccc396dfbba07040f40631347afe789da347396eae523a",
     @"80c49b8e61201a5bebda184d97449a36",
     @"4941d1c69b69ac3150b650e0698a5870"},
    {3, @"e9a4db2923faf634cbb12cc1f8ac5c66",
     @"8081da5f9c1e3d0e1aa16f604d5e5064543cff5d7bace2bb312252461e151b3fe0f034ea8dc1dacff3361a892d625fbe1b614cda265f87a473c24b0fa1d91dfd",
     @"dc01e8d898ee294120e63567a602a0e33d5b1a6e9cdecf52350798b4bd66fd4c",
     @"0994360ecdb96cb7fca94acf5a764de6",
     @"aa04ba994fb470b68ad8134b891c80c2"},
    {64, @"2de6578f0e7898fa17acd84b79685d3a",
     @"ee4320ebaf3fdb4f2c832b137200c08e235e0fa7bbd0eb1740c7063ba8a0d151da77e003398e1714a955d475b05e3e950b639503b452ec185de4229bc4873949",
     @"2f09e81ec3cc3c7aeeb6e9be3a4ea5e1d9ea7751af27c844eb9ce90927ab47a7",
     @"c5ec8553fd05bb9d0f8e29ed6c23347a",
     @"35384c59d329f2866edd7d963f63ab71"},
    {128, @"e1275970eb67d2d996e6e658270aa149",
     @"1dffd5e3adb71d45d2245939665521ae001a317a03720a45732ba1900ca3b8351fc5c9b4ca513eba6f80bc7b1d1fdad4abd13491cb824d61b08d8c0e1561b3f7",
     @"e6b942eaf4a5f7b444d4d9f17377cae822a95068d925a11b07e54acef75441d9",
     @"fdc26d364bd527038f089f94611972fc",
     @"6eeab7770e3bbaeb915bc8050571ca3a"},
    {1000, @"9146d274cb46d791aefb861959aa5e98",
     @"5096498d96f50f9a137c4db5b8b0cd38383ad55350fb5a98805fedc31fa1262f1f0cf4d6f12d7ecd8dedd933a4c9126344fe22e937a8ad35fdeae1e876ae698b",
     @"3b89d739aa1120762f09e0745aef87e7a5a22c113ef7d722dc4e99ece2c96535",
     @"3fa15f3c02df693026428ac60e32332e",
     @"64ac83bb8d26be453ebce55f3216e8ad"},
};
static NSString *const hmacSHA256LongKey1000 = @"c82771e4d73bdd1e0248172b90a0cd0f3e67a0ed14435bd033a5b85ce7d9e7a6";

static NSMutableData *message(NSUInteger length) {
    NSMutableData *data = [NSMutableData dataWithLength:length];
    for (NSUInteger i = 0; i < length; i++) ((uint8_t *)data.mutableBytes)[i] = i % 251;
    return data;
}

static NSMutableData *key(NSUInteger length) {
    NSMutableData *data = [NSMutableData dataWithLength:length];
    for (NSUInteger i = 0; i < length; i++) ((uint8_t *)data.mutableBytes)[i] = (uint8_t)(i * 7 + 1);
    return data;
}

static NSString *hex(const uint8_t *bytes, NSUInteger length) {
    NSMutableString *string = [NSMutableString string];
    for (NSUInteger i = 0; i < length; i++) [string appendFormat:@"%02x", bytes[i]];
    return string;
}

// Hands `data` over in pieces of `step` bytes; at least one call, as for an empty message.
static void pieces(NSMutableData *data, NSUInteger step, void (^update)(uint8_t *bytes, size_t length)) {
    NSUInteger offset = 0;
    do {
        NSUInteger length = MIN(step, data.length - offset);
        update((uint8_t *)data.mutableBytes + offset, length);
        offset += length;
    } while (offset < data.length);
}

@interface DigestTests : XCTestCase
@end

@implementation DigestTests

// 7 splits blocks unevenly, 64 hits their edges, 4096 is one call.
- (void)forEachVector:(void (^)(DigestVector vector, NSMutableData *data, NSUInteger step))check {
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        for (NSNumber *step in @[@7, @64, @4096]) {
            check(vectors[i], message(vectors[i].length), step.unsignedIntegerValue);
        }
    }
}

- (void)testMD4 {
    [self forEachVector:^(DigestVector vector, NSMutableData *data, NSUInteger step) {
        __block MD4_CTX context;
        uint8_t digest[16];
        MD4Init(&context);
        pieces(data, step, ^(uint8_t *bytes, size_t length) { MD4Update(&context, bytes, (unsigned int)length); });
        MD4Final(digest, &context);
        XCTAssertEqualObjects(hex(digest, 16), vector.md4, @"%lu in %lu", vector.length, step);
    }];
}

- (void)testSHA512 {
    [self forEachVector:^(DigestVector vector, NSMutableData *data, NSUInteger step) {
        __block USHAContext context;
        uint8_t digest[USHAMaxHashSize];
        XCTAssertEqual(USHAReset(&context, SHA512), shaSuccess);
        pieces(data, step, ^(uint8_t *bytes, size_t length) {
            XCTAssertEqual(USHAInput(&context, bytes, length), shaSuccess);
        });
        XCTAssertEqual(USHAResult(&context, digest), shaSuccess);
        XCTAssertEqualObjects(hex(digest, SHA512HashSize), vector.sha512, @"%lu in %lu", vector.length, step);
    }];
}

- (NSString *)hmacSHA256Of:(NSMutableData *)data key:(NSMutableData *)key step:(NSUInteger)step {
    __block HMACContext context;
    uint8_t digest[USHAMaxHashSize];
    XCTAssertEqual(hmacReset(&context, SHA256, key.bytes, key.length), shaSuccess);
    pieces(data, step, ^(uint8_t *bytes, size_t length) {
        XCTAssertEqual(hmacInput(&context, bytes, length), shaSuccess);
    });
    XCTAssertEqual(hmacResult(&context, digest), shaSuccess);
    return hex(digest, SHA256HashSize);
}

- (void)testHMACSHA256 {
    [self forEachVector:^(DigestVector vector, NSMutableData *data, NSUInteger step) {
        XCTAssertEqualObjects([self hmacSHA256Of:data key:key(16) step:step], vector.hmacSHA256,
                              @"%lu in %lu", vector.length, step);
    }];
    XCTAssertEqualObjects([self hmacSHA256Of:message(1000) key:key(100) step:7], hmacSHA256LongKey1000);
}

- (void)testHMACMD5 {
    [self forEachVector:^(DigestVector vector, NSMutableData *data, NSUInteger step) {
        uint8_t digest[16];
        smb2_hmac_md5(data.mutableBytes, (int)data.length, key(16).mutableBytes, 16, digest);
        XCTAssertEqualObjects(hex(digest, 16), vector.hmacMD5, @"%lu", vector.length);
        smb2_hmac_md5(data.mutableBytes, (int)data.length, key(100).mutableBytes, 100, digest);
        XCTAssertEqualObjects(hex(digest, 16), vector.hmacMD5LongKey, @"%lu, long key", vector.length);
    }];
}

@end
