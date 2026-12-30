// LOCAL TEST (claudio-app T-1573): which replies socket.c takes on an encrypted
// or signed session. A reply arrives over a socket pair, as from the server.
#import <XCTest/XCTest.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "compat.h"
#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-private.h"
#include "slist.h"

static int answered;

static void replied(struct smb2_context *smb2, int status, void *data, void *cb_data) {
    if (status != SMB2_STATUS_SHUTDOWN) {
        answered++;
    }
}

@interface ReplyProtectionTests : XCTestCase
@end

@implementation ReplyProtectionTests

// Sends one request with message id 5, answers it in clear and unsigned with a
// header naming `command`, and returns what reading that answer did.
- (int)serviceRequest:(uint16_t)request replyNaming:(uint16_t)command status:(uint32_t)status
               sealed:(BOOL)sealed signing:(BOOL)signing {
    struct smb2_context *smb2 = smb2_init_context();
    smb2->dialect = SMB2_VERSION_0210;
    smb2->seal = sealed;
    smb2->sign = signing;
    int fds[2];
    XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    // The reader loops until the socket would block.
    XCTAssertEqual(fcntl(fds[0], F_SETFL, O_NONBLOCK), 0);
    smb2->fd = fds[0];

    struct smb2_pdu *pdu = smb2_allocate_pdu(smb2, request, replied, NULL);
    pdu->header.message_id = 5;
    SMB2_LIST_ADD_END(&smb2->waitqueue, pdu);

    // SPL, header, then the 4 bytes of an ECHO reply.
    uint8_t reply[4 + 64 + 4] = {0, 0, 0, 68, 0xFE, 'S', 'M', 'B', 64};
    uint8_t *header = reply + 4;
    header[8] = status & 0xff;
    header[9] = (status >> 8) & 0xff;
    header[12] = command & 0xff;
    header[16] = SMB2_FLAGS_SERVER_TO_REDIR;
    header[24] = 5;
    reply[68] = 4;
    XCTAssertEqual(write(fds[1], reply, sizeof(reply)), (ssize_t)sizeof(reply));

    answered = 0;
    int result = smb2_service_fd(smb2, fds[0], POLLIN);
    smb2_destroy_context(smb2);
    close(fds[1]);
    return result;
}

- (void)testPlainSessionTakesAPlainReply {
    XCTAssertEqual([self serviceRequest:SMB2_ECHO replyNaming:SMB2_ECHO status:0 sealed:NO signing:NO], 0);
    XCTAssertEqual(answered, 1);
}

// The command in a clear reply is the sender's claim, so it excuses nothing.
- (void)testEncryptedRequestTakesNoClearReply {
    const uint16_t claims[] = {SMB2_ECHO, SMB2_NEGOTIATE, SMB2_SESSION_SETUP};
    for (size_t i = 0; i < 3; i++) {
        for (NSNumber *status in @[@(SMB2_STATUS_SUCCESS), @(SMB2_STATUS_PENDING)]) {
            XCTAssertLessThan([self serviceRequest:SMB2_ECHO replyNaming:claims[i]
                                            status:status.unsignedIntValue sealed:YES signing:NO],
                              0, @"claim %d status %@", claims[i], status);
            XCTAssertEqual(answered, 0);
        }
    }
}

// SESSION_SETUP is never sent encrypted, so its reply is clear.
- (void)testClearRequestOnAnEncryptedSessionTakesAClearReply {
    XCTAssertEqual([self serviceRequest:SMB2_SESSION_SETUP replyNaming:SMB2_SESSION_SETUP
                                 status:SMB2_STATUS_PENDING sealed:YES signing:NO], 0);
}

- (void)testSignedSessionRefusesAnUnsignedReply {
    const uint16_t claims[] = {SMB2_ECHO, SMB2_SESSION_SETUP, SMB2_NEGOTIATE};
    for (size_t i = 0; i < 3; i++) {
        XCTAssertLessThan([self serviceRequest:SMB2_ECHO replyNaming:claims[i] status:0
                                        sealed:NO signing:YES], 0, @"claim %d", claims[i]);
        XCTAssertEqual(answered, 0);
    }
}

// Interim replies may be unsigned; the request stays open.
- (void)testSignedSessionTakesAnUnsignedInterimReply {
    XCTAssertEqual([self serviceRequest:SMB2_ECHO replyNaming:SMB2_ECHO status:SMB2_STATUS_PENDING
                                 sealed:NO signing:YES], 0);
    XCTAssertEqual(answered, 0);
}

@end
