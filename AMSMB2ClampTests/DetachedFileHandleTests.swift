//
//  DetachedFileHandleTests.swift
//  AMSMB2 (vendored)
//
//  LOCAL PATCH (iCloud Audio Player): not part of upstream AMSMB2.
//  Regression test for the fourth section of Vendor/AMSMB2.patch
//  (free_smb2fh detaches queued PDUs), see docs/technik/VENDORING.md.
//
//  Store crash 14.5 (1450), T-305: SMB2Client.disconnect() calls
//  smb2_free_all_fhs() while a close PDU of an earlier, timed-out
//  SMB2FileHandle.deinit still sits in the queue with the freed handle as
//  its private data. The failing disconnect then destroys the context,
//  which runs close_cb with SMB2_STATUS_SHUTDOWN and calls fh->cb through
//  freed memory (EXC_BAD_ACCESS at 0xd4 in close_cb, libsmb2.c).
//

import XCTest
import SMB2

nonisolated(unsafe) private var closeCallbackCount = 0

private let countingCloseCallback: smb2_command_cb = { _, _, _, _ in
    closeCallbackCount += 1
}

final class DetachedFileHandleTests: XCTestCase {

    func testFreedHandleIsNotCalledBackWhenContextIsDestroyed() throws {
        closeCallbackCount = 0
        let context = try XCTUnwrap(smb2_init_context())
        var fileID: smb2_file_id = (
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
        )
        let handle = try XCTUnwrap(smb2_fh_from_file_id(context, &fileID))

        // The close request stays queued: there is no connection to send it on.
        XCTAssertEqual(smb2_close_async(context, handle, countingCloseCallback, nil), 0)

        // SMB2Client.disconnect() frees every handle before the disconnect request.
        smb2_free_all_fhs(context)

        // service(revents:) destroys the context once the disconnect fails.
        smb2_destroy_context(context)

        XCTAssertEqual(closeCallbackCount, 0)
    }

    // Reads and writes carry a heap wrapper holding the handle; read_cb and
    // write_cb update fh->offset on a late successful reply and call back
    // with the wrapper's handle. After the free they only release the wrapper.
    func testFreedHandleReadAndWriteAreDetached() throws {
        closeCallbackCount = 0
        let context = try XCTUnwrap(smb2_init_context())
        var fileID: smb2_file_id = (
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
        )
        let handle = try XCTUnwrap(smb2_fh_from_file_id(context, &fileID))
        var buffer = [UInt8](repeating: 0, count: 16)

        buffer.withUnsafeMutableBufferPointer { buf in
            XCTAssertEqual(smb2_pread_async(context, handle, buf.baseAddress, 16, 0, countingCloseCallback, nil), 0)
            XCTAssertEqual(smb2_pwrite_async(context, handle, buf.baseAddress, 16, 0, countingCloseCallback, nil), 0)
        }

        smb2_free_all_fhs(context)
        smb2_destroy_context(context)

        XCTAssertEqual(closeCallbackCount, 0)
    }
}
