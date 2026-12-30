//
//  AMSMB2 (vendored)
//
//  LOCAL PATCH (claudio-app T-1573): not part of upstream AMSMB2. Connects to
//  real Samba servers; testenvironment/smb-variants/run.sh starts them and sets
//  SMB_VARIANTS. Without it every test is skipped, so only run.sh proves them.
//

import CryptoKit
import Foundation
import XCTest

@testable import AMSMB2

final class SMBServerVariantTests: XCTestCase {
    /// Ports as in testenvironment/smb-variants/compose.yml. The Samba build
    /// in that image has no AES-GMAC, so its 3.1.1 servers behave like
    /// Windows 10 and Server 2019 (signing only with CMAC).
    private enum Server: Int {
        case smb21 = 44521
        case smb311 = 44522
        case required = 44523
        case noEncryption = 44524
        case smb302 = 44525
        case smb302Required = 44526
        case min311NoCommonSecurity = 44527
        case signingRequired = 44528
    }

    override func setUpWithError() throws {
        try XCTSkipUnless(
            ProcessInfo.processInfo.environment["SMB_VARIANTS"] != nil,
            "testenvironment/smb-variants/run.sh starts the servers"
        )
    }

    private func manager(_ server: Server, password: String = "variants") throws -> SMB2Manager {
        let url = try XCTUnwrap(URL(string: "smb://127.0.0.1:\(server.rawValue)"))
        let credential = URLCredential(user: "variants", password: password, persistence: .forSession)
        let manager = try XCTUnwrap(SMB2Manager(url: url, credential: credential))
        manager.timeout = 20
        return manager
    }

    /// Connects, lists and reads both files back against the server's checksums.
    private func assertReads(
        _ server: Server, encrypted: Bool = false, dialect: UInt16, sealed: Bool,
        file: StaticString = #filePath, line: UInt = #line
    ) async throws {
        let manager = try manager(server)
        try await manager.connectShare(name: "share", encrypted: encrypted)
        let negotiated = try XCTUnwrap(manager.negotiated)
        XCTAssertEqual(negotiated.dialect, dialect, "dialect", file: file, line: line)
        XCTAssertEqual(negotiated.encrypted, sealed, "encrypted", file: file, line: line)

        let names = try await manager.contentsOfDirectory(atPath: "/")
            .compactMap { $0[.nameKey] as? String }
        XCTAssertEqual(Set(names), ["large.bin", "large.sha256"], file: file, line: line)
        let content = try await manager.contents(atPath: "large.bin")
        let checksum = try await manager.contents(atPath: "large.sha256")
        XCTAssertEqual(content.count, 3_000_000, file: file, line: line)
        XCTAssertEqual(
            SHA256.hash(data: content).map { String(format: "%02x", $0) }.joined(),
            String(decoding: checksum, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines),
            file: file, line: line
        )
        // Upstream reports the server closing the socket as an error here.
        try? await manager.disconnectShare()
    }

    private func connectError(
        _ server: Server, encrypted: Bool = false, password: String = "variants",
        file: StaticString = #filePath, line: UInt = #line
    ) async throws -> NSError {
        let manager = try manager(server, password: password)
        do {
            try await manager.connectShare(name: "share", encrypted: encrypted)
        } catch {
            return error as NSError
        }
        XCTFail("connected", file: file, line: line)
        return NSError(domain: "none", code: 0)
    }

    private func isUnsupported(_ error: NSError) -> Bool {
        error.userInfo["SMB2Unsupported"] as? Bool == true
    }

    func testSMB210() async throws {
        try await assertReads(.smb21, dialect: 0x0210, sealed: false)
    }

    /// 3.1.1 with GCM but without GMAC: nothing can be signed.
    func testSMB311WithoutGMACEncryptsEverything() async throws {
        try await assertReads(.smb311, dialect: 0x0311, sealed: true)
        try await assertReads(.smb311, encrypted: true, dialect: 0x0311, sealed: true)
    }

    func testServerThatRequiresEncryption() async throws {
        try await assertReads(.required, dialect: 0x0311, sealed: true)
        try await assertReads(.required, encrypted: true, dialect: 0x0311, sealed: true)
    }

    func testWithoutGCMAndGMACFallsBackToSMB210() async throws {
        try await assertReads(.noEncryption, dialect: 0x0210, sealed: false)
        try await assertReads(.signingRequired, dialect: 0x0210, sealed: false)
    }

    func testEncryptionOnAServerWithoutItIsRefused() async throws {
        let error = try await connectError(.noEncryption, encrypted: true)
        XCTAssertTrue(isUnsupported(error), "\(error)")
    }

    func testSMB302IsReadWithSMB210() async throws {
        try await assertReads(.smb302, dialect: 0x0210, sealed: false)
    }

    /// As Windows Server 2012 with mandatory encryption: no way in, and said so.
    func testSMB302ThatRequiresEncryptionIsRefused() async throws {
        let plain = try await connectError(.smb302Required)
        XCTAssertTrue(isUnsupported(plain), "\(plain)")
        let encrypted = try await connectError(.smb302Required, encrypted: true)
        XCTAssertTrue(isUnsupported(encrypted), "\(encrypted)")
    }

    func testSMB311WithoutCommonSecurityIsRefused() async throws {
        let error = try await connectError(.min311NoCommonSecurity)
        XCTAssertTrue(isUnsupported(error), "\(error)")
    }

    func testWrongPasswordStaysARefusedLogin() async throws {
        for server in [Server.smb311, .noEncryption, .required] {
            let error = try await connectError(server, password: "wrong")
            XCTAssertEqual(error.userInfo["SMB2NTStatus"] as? UInt32, 0xC000_006D, "\(server) \(error)")
            XCTAssertFalse(isUnsupported(error), "\(server)")
        }
    }
}
