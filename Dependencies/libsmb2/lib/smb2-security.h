/*
 * LOCAL PATCH (Vendor/AMSMB2.patch section 8, claudio-app T-1573): which SMB
 * security a negotiate reply allows. Only AES-GCM and AES-GMAC exist here, so
 * SMB 3.0 and 3.0.2 (CCM, CMAC) are neither offered nor accepted.
 */
#ifndef _SMB2_SECURITY_H_
#define _SMB2_SECURITY_H_

#include <stdint.h>

enum smb2_security {
        SMB2_SECURITY_AS_REQUESTED = 0,
        /* 3.1.1 with GCM but without GMAC: nothing can be signed, so
         * everything is encrypted. */
        SMB2_SECURITY_ENCRYPT_ALL,
        /* 3.1.1 without GCM and GMAC: connect again with SMB 2.x. */
        SMB2_SECURITY_USE_SMB2,
        /* Encryption was asked for and this server cannot do it with GCM. */
        SMB2_SECURITY_NO_ENCRYPTION,
};

enum smb2_security smb2_security_for(uint16_t dialect, uint16_t cipher,
                                     uint16_t signing_algorithm,
                                     int encryption_requested);

#endif /* !_SMB2_SECURITY_H_ */
