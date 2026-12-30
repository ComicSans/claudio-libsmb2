/* LOCAL PATCH (Vendor/AMSMB2.patch section 8, claudio-app T-1573), see the header. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "smb2.h"
#include "libsmb2.h"
#include "smb2-security.h"

enum smb2_security smb2_security_for(uint16_t dialect, uint16_t cipher,
                                     uint16_t signing_algorithm,
                                     int encryption_requested)
{
        int gcm = cipher == SMB2_ENCRYPTION_AES_128_GCM;
        int gmac = signing_algorithm == SMB2_SIGNING_AES_128_GMAC;

        if (dialect <= SMB2_VERSION_0210) {
                return encryption_requested ? SMB2_SECURITY_NO_ENCRYPTION
                                            : SMB2_SECURITY_AS_REQUESTED;
        }
        if (dialect == SMB2_VERSION_0311) {
                if (encryption_requested && !gcm) {
                        return SMB2_SECURITY_NO_ENCRYPTION;
                }
                if (gmac) {
                        return SMB2_SECURITY_AS_REQUESTED;
                }
                if (gcm) {
                        return SMB2_SECURITY_ENCRYPT_ALL;
                }
        }
        return encryption_requested ? SMB2_SECURITY_NO_ENCRYPTION
                                    : SMB2_SECURITY_USE_SMB2;
}
