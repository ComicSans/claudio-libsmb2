//
//  MaxWriteSizeClampTests.swift
//  AMSMB2ClampTests
//
//  Regression test for the local iCloud Audio Player patch documented in
//  Vendor/AMSMB2.patch — clamps the `maxWriteSize` fallback to 64 KiB
//  instead of -1, mirroring the `maxReadSize` fix (TestFlight build 155
//  crash class: a transient `smb2_get_max_write_size` failure would
//  otherwise propagate a negative length into a downstream buffer
//  allocation and trap the process).
//
//  This is a self-contained regression test for `SMB2FileHandle
//  .clampedWriteSize(from:)`, independent of the app's own test suite —
//  run it with `swift test --package-path Vendor/AMSMB2
//  --filter AMSMB2ClampTests`. See docs/technik/VENDORING.md for the update
//  runbook this backstops.
//

import XCTest
@testable import AMSMB2

final class MaxWriteSizeClampTests: XCTestCase {
    func testSuccessfulWriteReturnsTheReportedSize() {
        XCTAssertEqual(SMB2FileHandle.clampedWriteSize(from: 1_048_576), 1_048_576)
    }

    func testNilFallsBackTo64KiBNotNegativeOne() {
        // This is the exact regression: before this fix, the fallback was
        // `?? -1`, the same crash class already patched on the read path.
        XCTAssertEqual(SMB2FileHandle.clampedWriteSize(from: nil), 65_536)
    }

    func testFallbackIsNeverNegative() {
        XCTAssertGreaterThanOrEqual(SMB2FileHandle.clampedWriteSize(from: nil), 0)
    }

    func testZeroClampsToFallback() {
        // A server-reported 0 would produce zero-length write chunks and
        // stall the upload loop — clamped like the transient-failure case.
        XCTAssertEqual(SMB2FileHandle.clampedWriteSize(from: 0), 65_536)
    }

    func testNegativeReportedSizeClampsToFallback() {
        XCTAssertEqual(SMB2FileHandle.clampedWriteSize(from: -1), 65_536)
    }
}
