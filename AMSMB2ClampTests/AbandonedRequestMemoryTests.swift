//
//  AbandonedRequestMemoryTests.swift
//  AMSMB2 (vendored)
//
//  LOCAL PATCH (iCloud Audio Player): not part of upstream AMSMB2.
//  Regression tests for the fifth section of Vendor/AMSMB2.patch
//  (memory of a request whose wait ended without its reply), see
//  docs/technik/VENDORING.md.
//
//  T-308: a pread whose wait timed out stays queued in libsmb2. Its reply
//  can arrive in a later wait on the same client (the close in
//  SMB2FileHandle.deinit, the disconnect), and libsmb2 then writes the
//  payload into the receive buffer and calls back with the request's
//  CBData. Upstream both lived on the Swift stack frame that had already
//  returned.
//

import XCTest
@testable import AMSMB2
import SMB2

final class AbandonedRequestMemoryTests: XCTestCase {

    private func queuePread(
        on client: SMB2Client,
        into buffer: SMB2RequestBuffer,
        count: Int
    ) throws {
        try client.async_await(requestMemory: buffer) { context, cbPtr -> Int32 in
            var fileID: smb2_file_id = (
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
            )
            let handle = try smb2_fh_from_file_id(context, &fileID).unwrap()
            return smb2_pread_async(
                context, handle, buffer.bytes.baseAddress, .init(count), 0,
                SMB2Client.generic_handler, cbPtr
            )
        }
    }

    // No connection: the wait ends at once (fd < 0) with the request still
    // queued. Its buffer must survive the throw and live until the context
    // is destroyed, and destroying the context must not crash on the
    // request's callback.
    func testBufferOfAbandonedReadLivesUntilClientIsGone() throws {
        weak var weakBuffer: SMB2RequestBuffer?
        var client: SMB2Client? = try SMB2Client(timeout: 0.1)

        do {
            let buffer = SMB2RequestBuffer(count: 16)
            weakBuffer = buffer
            XCTAssertThrowsError(try queuePread(on: try XCTUnwrap(client), into: buffer, count: 16))
        }
        XCTAssertNotNil(weakBuffer, "the queued read still points libsmb2 at this buffer")

        client = nil

        XCTAssertNil(weakBuffer, "released together with the client, after the context")
    }

    // A request libsmb2 never queued leaves nothing behind.
    func testBufferOfUnqueuedRequestIsNotRetained() throws {
        weak var weakBuffer: SMB2RequestBuffer?
        let client = try SMB2Client(timeout: 0.1)

        do {
            let buffer = SMB2RequestBuffer(count: 16)
            weakBuffer = buffer
            // The handler fails before anything is queued.
            XCTAssertThrowsError(try client.async_await(requestMemory: buffer) { _, _ -> Int32 in -1 })
        }

        XCTAssertNil(weakBuffer)
    }

    // A write still queued is sent later and reads its buffer then: the
    // copied buffer must survive the throw just like a read's.
    func testBufferOfAbandonedWriteLivesUntilClientIsGone() throws {
        weak var weakBuffer: SMB2RequestBuffer?
        var client: SMB2Client? = try SMB2Client(timeout: 0.1)

        do {
            let payload = Data((0..<16).map { UInt8($0) })
            let buffer = SMB2RequestBuffer(copying: payload)
            weakBuffer = buffer
            XCTAssertEqual(Data(UnsafeRawBufferPointer(buffer.bytes)), payload, "the buffer owns a copy of the data")
            XCTAssertThrowsError(try XCTUnwrap(client).async_await(requestMemory: buffer) { context, cbPtr -> Int32 in
                var fileID: smb2_file_id = (
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
                )
                let handle = try smb2_fh_from_file_id(context, &fileID).unwrap()
                return smb2_pwrite_async(
                    context, handle, buffer.bytes.baseAddress, 16, 0,
                    SMB2Client.generic_handler, cbPtr
                )
            })
        }
        XCTAssertNotNil(weakBuffer)

        client = nil

        XCTAssertNil(weakBuffer)
    }

    // A server that answers a read of N bytes with a longer data_length must
    // not make the copy-out read past the buffer (T-308 round 2).
    func testCopyOutIsClampedToTheBuffer() {
        let buffer = SMB2RequestBuffer(copying: Data([1, 2, 3, 4]))

        XCTAssertEqual(buffer.prefix(4, requested: 4), Data([1, 2, 3, 4]))
        XCTAssertEqual(buffer.prefix(2, requested: 4), Data([1, 2]))
        XCTAssertEqual(buffer.prefix(1_000_000, requested: 4), Data([1, 2, 3, 4]), "an oversized reply length is clamped")
        XCTAssertEqual(buffer.prefix(-5, requested: 4), Data(), "a negative length yields nothing")
        XCTAssertEqual(buffer.prefix(4, requested: 2), Data([1, 2]), "never more than was requested")
    }
}
