//
//  AES-128-GCM and AES-128-GMAC for libsmb2 on CryptoKit.
//
//  LOCAL PATCH (claudio-app T-1573, Vendor/AMSMB2.patch section 8): not part of
//  upstream. libsmb2 is C and calls these through `lib/smb2-aead.h`; iOS has no
//  public C interface for GCM. The app ships no cipher of its own.
//
//  The functions must stay `public`: an internal `@_cdecl` function is a
//  private symbol in Release builds, and libsmb2 no longer links.
//

import CryptoKit
import Foundation

private let keyLength = 16
private let nonceLength = 12
private let tagLength = 16

private func symmetricKey(_ key: UnsafePointer<UInt8>) -> SymmetricKey {
    SymmetricKey(data: UnsafeBufferPointer(start: key, count: keyLength))
}

private func gcmNonce(_ nonce: UnsafePointer<UInt8>) throws -> AES.GCM.Nonce {
    try AES.GCM.Nonce(data: UnsafeBufferPointer(start: nonce, count: nonceLength))
}

/// Encrypts `data` in place and writes the tag. 0 on success.
@_cdecl("smb2_aes_gcm_encrypt")
public func smb2AESGCMEncrypt(
    _ key: UnsafePointer<UInt8>, _ nonce: UnsafePointer<UInt8>,
    _ aad: UnsafePointer<UInt8>, _ aadLength: Int,
    _ data: UnsafeMutablePointer<UInt8>, _ length: Int,
    _ tag: UnsafeMutablePointer<UInt8>
) -> Int32 {
    do {
        let box = try AES.GCM.seal(
            UnsafeBufferPointer(start: data, count: length),
            using: symmetricKey(key),
            nonce: gcmNonce(nonce),
            authenticating: UnsafeBufferPointer(start: aad, count: aadLength)
        )
        box.ciphertext.copyBytes(to: data, count: length)
        box.tag.copyBytes(to: tag, count: tagLength)
        return 0
    } catch {
        return -1
    }
}

/// Decrypts `data` in place. Non-zero, leaving `data` untouched, if the tag
/// does not match.
@_cdecl("smb2_aes_gcm_decrypt")
public func smb2AESGCMDecrypt(
    _ key: UnsafePointer<UInt8>, _ nonce: UnsafePointer<UInt8>,
    _ aad: UnsafePointer<UInt8>, _ aadLength: Int,
    _ data: UnsafeMutablePointer<UInt8>, _ length: Int,
    _ tag: UnsafePointer<UInt8>
) -> Int32 {
    do {
        let box = try AES.GCM.SealedBox(
            nonce: gcmNonce(nonce),
            ciphertext: Data(bytes: data, count: length),
            tag: Data(bytes: tag, count: tagLength)
        )
        let plain = try AES.GCM.open(
            box, using: symmetricKey(key),
            authenticating: UnsafeBufferPointer(start: aad, count: aadLength)
        )
        plain.copyBytes(to: data, count: length)
        return 0
    } catch {
        return -1
    }
}

/// GMAC: the GCM tag over `message` as additional data, without plaintext.
@_cdecl("smb2_aes_gmac")
public func smb2AESGMAC(
    _ key: UnsafePointer<UInt8>, _ nonce: UnsafePointer<UInt8>,
    _ message: UnsafePointer<UInt8>, _ length: Int,
    _ mac: UnsafeMutablePointer<UInt8>
) -> Int32 {
    do {
        let box = try AES.GCM.seal(
            Data(),
            using: symmetricKey(key),
            nonce: gcmNonce(nonce),
            authenticating: UnsafeBufferPointer(start: message, count: length)
        )
        box.tag.copyBytes(to: mac, count: tagLength)
        return 0
    } catch {
        return -1
    }
}
