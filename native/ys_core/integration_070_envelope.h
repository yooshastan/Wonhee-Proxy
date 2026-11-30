/* Offline candidate common request decoder. No IPC or authorization.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef YS_INTEGRATION_070_ENVELOPE_H
#define YS_INTEGRATION_070_ENVELOPE_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define YS070_HEADER 44u
#define YS070_MAX_FRAME 4096u
struct ys070_frame {
    uint8_t opcode;
    uint16_t capability, schema;
    uint8_t session[16];
    uint64_t generation;
    const uint8_t *payload;
    size_t payload_size;
};
static inline uint64_t ys070_be(const uint8_t *p,size_t n) {
    uint64_t r=0;
    for(size_t i=0;i<n;i++) r=(r<<8)|p[i];
    return r;
}
static inline bool ys070_decode(const uint8_t *p,size_t n,struct ys070_frame *out) {
    const uint8_t zero[16]={0};
    struct ys070_frame f={0};
    if(!p||!out||n<YS070_HEADER||n>YS070_MAX_FRAME) return false;
    if(memcmp(p,"YSCORE70",8)||p[8]!=1||p[9]!=0||p[11]||ys070_be(p+16,4)!=n-YS070_HEADER) return false;
    f.opcode=p[10]; f.capability=(uint16_t)ys070_be(p+12,2); f.schema=(uint16_t)ys070_be(p+14,2);
    memcpy(f.session,p+20,16); f.generation=ys070_be(p+36,8);
    f.payload=p+YS070_HEADER; f.payload_size=n-YS070_HEADER;
    bool empty=!memcmp(f.session,zero,16);
    if(f.opcode==1) {
        if(f.capability||f.schema||!empty||f.generation||f.payload_size) return false;
    } else {
        if(f.opcode<2||f.opcode>7||!f.capability||!f.schema) return false;
        if(f.opcode==2) {
            if(!empty||f.generation||f.payload_size) return false;
        } else {
            if(empty) return false;
            if(f.opcode==3||f.opcode==4) {
                if(!f.generation) return false;
                if(f.opcode==3&&f.payload_size) return false;
                if(f.opcode==4&&f.payload_size<16) return false;
            } else if(f.generation||f.payload_size) return false;
        }
    }
    /* Returned payload is a borrowed view, valid only with input lifetime.
     * Success is syntactic validity, never permission or verified evidence. */
    *out=f;
    return true;
}
#endif
