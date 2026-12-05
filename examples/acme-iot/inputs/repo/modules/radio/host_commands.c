/* Synthetic command dialect for the fictional Example Radio R2 module. */
#include <stddef.h>

int radio_configure(int (*send_command)(const char *command, void *state), void *state)
{
    static const char *const commands[] = {
        "AT+TLSVERSION=1.2\r\n",
        "AT+TLSCIPHER=ECDHE-ECDSA-AES128-GCM-SHA256\r\n",
        "AT+TLSHOST=radio.iot.example.net\r\n"
    };
    size_t index;
    if (send_command == NULL) {
        return -1;
    }
    for (index = 0; index < sizeof(commands) / sizeof(commands[0]); ++index) {
        int rc = send_command(commands[index], state);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}
