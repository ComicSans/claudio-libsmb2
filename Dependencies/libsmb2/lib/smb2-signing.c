/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2018 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#endif

#ifdef STDC_HEADERS
#include <stddef.h>
#endif

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#include "compat.h"

#include "smb2-signing.h"

#include "sha.h"
#include "sha-private.h"
#include "smb2-aead.h"

#define AES_BLOCK_SIZE     16

int
smb2_calc_signature(struct smb2_context *smb2, uint8_t *signature,
                    struct smb2_iovec *iov, size_t niov)

{
        /* Clear the smb2 header signature field field */
        memset(iov[0].buf + 48, 0, 16);

        if (smb2->dialect > SMB2_VERSION_0210) {
                /* LOCAL PATCH (Vendor/AMSMB2.patch section 8, claudio-app
                 * T-1573): AES-GMAC instead of AES-CMAC (MS-SMB2 3.1.4.1).
                 * The nonce is the message id, then the sender and whether it
                 * is a CANCEL. */
                uint8_t nonce[12] = {0};
                uint32_t flags = 0;
                uint16_t command = 0;
                size_t i = 0;
                size_t len = 0, offset = 0;
                uint8_t aes_mac[AES_BLOCK_SIZE];
                /* combine the buffers into one */
                uint8_t *msg = NULL;

                if (smb2->signing_algorithm != SMB2_SIGNING_AES_128_GMAC) {
                        smb2_set_error(smb2, "No signing algorithm for this "
                                       "dialect");
                        return -1;
                }
                smb2_get_uint16(&iov[0], 12, &command);
                smb2_get_uint32(&iov[0], 16, &flags);
                memcpy(nonce, iov[0].buf + 24, 8);
                nonce[8] = ((flags & SMB2_FLAGS_SERVER_TO_REDIR) ? 1 : 0) |
                           (command == SMB2_CANCEL ? 2 : 0);

                for (i=0; i < niov; i++) {
                        len += iov[i].len;
                }
                msg = (uint8_t *) malloc(len);
                if (msg == NULL) {
                        smb2_set_error(smb2, "Failed to allocate buffer for "
                                       "signature calculation");
                        return -1;
                }

                for (i=0; i < niov; i++) {
                        memcpy(msg + offset, iov[i].buf, iov[i].len);
                        offset += iov[i].len;
                }
                if (smb2_aes_gmac(smb2->signing_key, nonce, msg,
                                  (ptrdiff_t)offset, aes_mac) != 0) {
                        free(msg);
                        smb2_set_error(smb2, "AES-GMAC failed");
                        return -1;
                }
                free(msg);
                memcpy(&signature[0], aes_mac, SMB2_SIGNATURE_SIZE);
        } else {
                HMACContext ctx;
                uint8_t digest[USHAMaxHashSize];
                size_t i;

                hmacReset(&ctx, SHA256, &smb2->signing_key[0], SMB2_KEY_SIZE);
                for (i=0; i < niov; i++) {
                        hmacInput(&ctx, iov[i].buf, iov[i].len);
                }
                hmacResult(&ctx, digest);
                memcpy(&signature[0], digest, SMB2_SIGNATURE_SIZE);
        }

        return 0;
}

int
smb2_pdu_add_signature(struct smb2_context *smb2,
                       struct smb2_pdu *pdu
                       )
{
        struct smb2_header *hdr = NULL;
        uint8_t signature[16] = {0};
        struct smb2_iovec *iov = NULL;
        int niov;

        if (pdu->header.command == SMB2_SESSION_SETUP) {
                /* the first session setup response with ok status
                 * is the first signed message
                 */
                if (pdu->header.status != 0 ||
                                !(pdu->header.flags & SMB2_FLAGS_SERVER_TO_REDIR)) {
                        return 0;
                }
        }
        if (pdu->out.niov < 2) {
                smb2_set_error(smb2, "Too few vectors to sign");
                return -1;
        }
        if (pdu->out.iov[0].len != SMB2_HEADER_SIZE) {
                smb2_set_error(smb2, "First vector is not same size as smb2 "
                               "header");
                return -1;
        }
        if (smb2->session_id == 0) {
                return 0; /* DO NOT sign the PDU if session id is 0 */
        }
        if (smb2->session_key_size == 0) {
                return -1;
        }

        hdr = &pdu->header;

        /* Set the flag before calculating signature */
        iov = &pdu->out.iov[0];
        niov = pdu->out.niov;
        hdr->flags |= SMB2_FLAGS_SIGNED;
        smb2_set_uint32(iov, 16, hdr->flags);

        /* sign the pdu and store the signature in pdu->header.signature
         * if pdu is signed then add SMB2_FLAGS_SIGNED to pdu->header.flags
         */
        if (smb2_calc_signature(smb2, signature, iov, niov) < 0) {
                return -1;
        }

        memcpy(&(hdr->signature[0]), signature, SMB2_SIGNATURE_SIZE);
        memcpy(iov->buf + 48, hdr->signature, 16);

        return 0;
}

int
smb2_pdu_check_signature(struct smb2_context *smb2,
                         struct smb2_pdu *pdu
                         )
{
        return 0;
}
