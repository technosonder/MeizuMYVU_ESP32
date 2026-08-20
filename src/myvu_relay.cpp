#include "myvu_relay.h"
#include <cstring>

namespace myvu {

bool relay_parse_frame(const uint8_t* data, size_t len, RelayMessage* msg) {
    memset(msg, 0, sizeof(RelayMessage));

    if (len == 0 || data[0] != RELAY_FRAME_PREFIX) return false;

    // Parse outer TlvBox (skip frame prefix byte)
    // Static to avoid ~33KB stack usage (each TlvBox is ~16.5KB)
    static TlvBox outer;
    if (!outer.parse(data + 1, len - 1)) return false;

    // Get category (tag 112)
    uint8_t cat = 0;
    outer.get_byte(TAG_CATEGORY, &cat);
    msg->category = cat;

    // Get payload (tag 113) — this is the inner TlvBox
    const uint8_t* payload_data = nullptr;
    uint16_t payload_len = 0;
    if (!outer.get_bytes(TAG_PAYLOAD, &payload_data, &payload_len)) return false;

    static TlvBox inner;
    if (!inner.parse(payload_data, payload_len)) return false;

    // msgType (tag 100)
    uint8_t mt = 0;
    inner.get_byte(TAG_MSG_TYPE, &mt);
    msg->msg_type = mt;

    // msgId (tag 101) — big-endian int32
    int32_t mid = 0;
    inner.get_int(TAG_MSG_ID, &mid);
    msg->msg_id = mid;

    // needCallback (tag 103)
    uint8_t nc = 0;
    inner.get_byte(TAG_NEED_CALLBACK, &nc);
    msg->need_callback = nc;

    // appUniteCode (tag 109)
    uint8_t auc = 0;
    inner.get_byte(TAG_APP_UNITE_CODE, &auc);
    msg->app_unite_code = auc;

    // msgBody (tag 105)
    const uint8_t* body = nullptr;
    uint16_t body_len = 0;
    if (inner.get_bytes(TAG_MSG_BODY, &body, &body_len)) {
        size_t n = body_len > 512 ? 512 : body_len;
        memcpy(msg->msg_body, body, n);
        msg->msg_body_len = n;
    }

    return true;
}

size_t relay_data_frame(RelaySequencer* seq, uint8_t* out, size_t out_max,
                        const uint8_t* msg_body, size_t msg_body_len,
                        uint8_t category, uint8_t need_callback,
                        uint8_t app_unite_code) {
    int32_t msg_id = seq->next_id();

    // Build inner TlvBox (ChannelMessage)
    // Static to avoid ~33KB stack usage (each TlvBox is ~16.5KB)
    static TlvBox inner;
    inner.init();
    inner.put_byte(TAG_MSG_TYPE, MSG_SEND);
    inner.put_int(TAG_MSG_ID, msg_id);
    inner.put_byte(TAG_NEED_CALLBACK, need_callback);
    inner.put_byte(TAG_APP_UNITE_CODE, app_unite_code);
    if (msg_body && msg_body_len > 0) {
        inner.put_bytes(TAG_MSG_BODY, msg_body, msg_body_len);
    }

    // Build outer TlvBox
    static TlvBox outer;
    outer.init();
    outer.put_byte(TAG_CATEGORY, category);
    outer.put_box(TAG_PAYLOAD, inner);

    // Serialize with frame prefix
    size_t pos = 0;
    if (out_max < 1) return 0;
    out[pos++] = RELAY_FRAME_PREFIX;
    pos += outer.serialize(out + pos, out_max - pos);
    return pos;
}

size_t relay_ack_frame(const RelayMessage* received, uint8_t* out, size_t out_max) {
    // Build inner TlvBox (ACK)
    static TlvBox ack_inner;
    ack_inner.init();
    ack_inner.put_byte(TAG_MSG_TYPE, MSG_SEND_SUCCESS);
    ack_inner.put_int(TAG_MSG_ID, received->msg_id);

    // Build outer TlvBox
    static TlvBox ack_outer;
    ack_outer.init();
    ack_outer.put_byte(TAG_CATEGORY, received->category);
    ack_outer.put_box(TAG_PAYLOAD, ack_inner);

    // Serialize with frame prefix
    size_t pos = 0;
    if (out_max < 1) return 0;
    out[pos++] = RELAY_FRAME_PREFIX;
    pos += ack_outer.serialize(out + pos, out_max - pos);
    return pos;
}

}  // namespace myvu
