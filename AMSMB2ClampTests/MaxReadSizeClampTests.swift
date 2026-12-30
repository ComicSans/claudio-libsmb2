//
//  MaxReadSizeClampTests.swift
//  AMSMB2ClampTests
//
//  Regression test for the local iCloud Audio Player patch documented in
//  Vendor/AMSMB2.patch — clamps the `maxReadSize` fallback to 64 KiB
//  instead of -1 so a transient `smb2_get_max_read_size` failure cannot
//  propagate a negative length into `Data(repeating:count:)` and trap the
//  process (crash observed in TestFlight build 155).
//
//  This is a self-contained regression test for `SMB2FileHandle
//  .clampedReadSize(from:)`, independent of the app's own test suite —
//  run it with `swift test --package-path Vendor/AMSMB2
//  --filter AMSMB2ClampTests`. See docs/technik/VENDORING.md for the update
//  runbook this backstops.
//

import XCTest
@testable import AMSMB2

final class MaxReadSizeClampTests: XCTestCase {
    func testSuccessfulReadReturnsTheReportedSize() {
        XCTAssertEqual(SMB2FileHandle.clampedReadSize(from: 1_048_576), 1_048_576)
    }

    func testNilFallsBackTo64KiBNotNegativeOne() {
        // This is the exact regression: before the patch, the fallback was
        // `?? -1`, which trapped `Data(repeating:count:)` downstream.
        XCTAssertEqual(SMB2FileHandle.clampedReadSize(from: nil), 65_536)
    }

    func testFallbackIsNeverNegative() {
        XCTAssertGreaterThanOrEqual(SMB2FileHandle.clampedReadSize(from: nil), 0)
    }

    func testZeroClampsToFallback() {
        // A server-reported 0 would produce zero-length read buffers and
        // stall the streaming loop — clamped like the transient-failure case.
        XCTAssertEqual(SMB2FileHandle.clampedReadSize(from: 0), 65_536)
    }

    func testNegativeReportedSizeClampsToFallback() {
        XCTAssertEqual(SMB2FileHandle.clampedReadSize(from: -1), 65_536)
    }
}
