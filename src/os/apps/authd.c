#include "stdlib.h"
#include "string.h"
#include "stdio.h"
#include "ctype.h"
#include "../libyam/syscall.h"
#include "../libyam/ipc.h"
#include "../libyam/app.h"

int main();

void _start(void) {
    exit(main());
}

int main() {
    yam_app_manifest_t manifest = YAM_APP_MANIFEST(
        "authd",
        YAM_APP_TYPE_SERVICE,
        YAM_APP_PERM_IPC,
        "Authentication service"
    );
    yam_app_register(&manifest);

    yam_os_info_t os_info;
    if (yam_os_info(&os_info) == 0) {
        printf("[AUTHD] ABI=%u syscalls=%u kernel=%s\n",
               os_info.abi_version, os_info.syscall_max, os_info.kernel_name);
    }

    printf("[AUTHD] Authentication Daemon started in Ring 3!\n");
    
    // Wait for a peer to create the "auth_channel". With the GUI gone the
    // console login reads the profile directly, so authd stays opt-in.
    u32 chan_id = -1;
    while (1) {
        chan_id = yam_channel_lookup("auth_channel");
        if (chan_id != (u32)-1) break;
        yam_sleep_ms(100);
    }
    
    printf("[AUTHD] Found auth_channel! Listening for auth requests...\n");
    
    while(1) {
        yam_message_t msg;
        if (yam_channel_recv(chan_id, &msg)) {
            // Check if it's an auth request
            // For now, we only support msg_type 1 (AUTH_REQ)
            if (msg.msg_type == 1) {
                // The data contains the password string
                char password[64] = {0};
                int len = msg.length < 64 ? msg.length : 63;
                for (int i = 0; i < len; i++) {
                    password[i] = (char)msg.data[i];
                }
                
                printf("[AUTHD] Received auth request: '%s'\n", password);
                
                // Hardcoded password verification
                bool success = false;
                if (strcmp(password, "password") == 0) {
                    success = true;
                    printf("[AUTHD] Access GRANTED!\n");
                } else {
                    printf("[AUTHD] Access DENIED!\n");
                }
                
                // Send reply back to the sender
                u32 reply_type = success ? 2 : 3; // 2=SUCCESS, 3=FAIL
                yam_channel_send(chan_id, reply_type, NULL, 0);
            }
        } else {
            yam_sleep_ms(50); // polling
        }
    }
    
    return 0;
}
