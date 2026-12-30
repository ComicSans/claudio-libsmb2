//
//  BackportedFixesTests.swift
//  AMSMB2 (vendored)
//
//  LOCAL PATCH (iCloud Audio Player): not part of upstream AMSMB2.
//  Regression tests for the upstream fix backported in the third section of
//  Vendor/AMSMB2.patch (497ce6e3, hunks 1+2), see docs/technik/VENDORING.md.
//  Delete together with that section once the vendored AMSMB2 contains
//  497ce6e3.
//

import XCTest
@testable import AMSMB2
import SMB2

final class BackportedFixesTests: XCTestCase {

    // 497ce6e3 hunk 2: an empty password reaches libsmb2 as NULL, not as "".
    // Anonymous SMB (empty user mapped to "guest") always sends one.
    func testEmptyPasswordIsPassedToLibsmb2AsNil() throws {
        let client = try SMB2Client(timeout: 1)
        client.password = "secret"
        XCTAssertNotNil(client.context?.pointee.password)

        client.password = ""

        XCTAssertNil(client.context?.pointee.password)
        XCTAssertEqual(client.password, "")
    }

    func testNonEmptyPasswordIsStillPassedThrough() throws {
        let client = try SMB2Client(timeout: 1)
        client.password = "secret"
        XCTAssertEqual(client.password, "secret")
    }

    // 497ce6e3 hunk 1: deinit returns early once the libsmb2 context is gone
    // (service(revents:) frees it on a fatal error and sets it to nil).
    // Without the guard deinit still survives here, because every access
    // falls back through try?; this pins crash-safety only. The guard itself
    // is held by scripts/check-vendor-patches.sh.
    func testDeinitWithReleasedContextIsSafe() throws {
        var client: SMB2Client? = try SMB2Client(timeout: 1)
        if let context = client?.context {
            smb2_destroy_context(context)
        }
        client?.context = nil
        XCTAssertFalse(client?.isConnected ?? true)
        client = nil
    }
}
