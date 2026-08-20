#include "myvu_session.h"
#include "myvu_linkproto.h"
#include "myvu_tlv.h"
#include <cstring>
#include <cstdio>
#include <sys/time.h>

namespace myvu {

// AuthBean attributes exactly as the official app advertised them
static const char* ABILITY_ATTRS_JSON =
    "{\"abilityRelay\":\"{\\\"agreementType\\\":0,\\\"json\\\":\\\"{\\\\\\\"isSupportMapping\\\\\\\":false,\\\\\\\"metaInfo\\\\\\\":[],\\\\\\\"metaMap\\\\\\\":{}}\\\",\\\"supportTlv\\\":true}\""
    ",\"abilityAir\":\"{\\\"agreementType\\\":0,\\\"json\\\":\\\"{\\\\\\\"airMapping\\\\\\\":{\\\\\\\"1\\\\\\\":\\\\\\\"com.upuphone.star.launcher\\\\\\\",\\\\\\\"2\\\\\\\":\\\\\\\"com.upuphone.thanos.sdk_test\\\\\\\"}}\\\",\\\"supportTlv\\\":true}\"}";

// Build AuthBean JSON with patched identity fields
static size_t build_auth_bean_json(char* out, size_t out_max,
                                   const char* device_id_hex,
                                   const char* device_name,
                                   const char* session) {
    return snprintf(out, out_max,
        "{\"ability\":[\"abilityRelay\",\"abilityRelayBypass\",\"abilityAir\",\"abilityShare\"],"
        "\"abilityAttributes\":%s,"
        "\"agreementType\":0,"
        "\"deviceId\":\"%s\","
        "\"deviceName\":\"%s\","
        "\"session\":\"%s\","
        "\"supportTlv\":true,"
        "\"supportVirtual\":false,"
        "\"version\":\"2.40.51\","
        "\"weight\":233333}",
        ABILITY_ATTRS_JSON,
        device_id_hex,
        device_name,
        session);
}

static size_t build_stream_req(uint8_t* out, size_t out_max,
                                uint8_t stream_type,
                                const char* device_id_hex,
                                const char* device_name,
                                const char* session) {
    // Build AuthBean JSON
    char bean_json[1024];
    size_t bean_len = build_auth_bean_json(bean_json, sizeof(bean_json),
                                           device_id_hex, device_name, session);

    // Get current timestamp in milliseconds
    struct timeval tv;
    gettimeofday(&tv, NULL);
    int64_t now_ms = (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;

    char ts_str[64];
    snprintf(ts_str, sizeof(ts_str), "timestamp-%lld", (long long)now_ms);

    // Build the protobuf body (0x02 class prefix is added at the end)
    uint8_t body[1536];
    size_t pos = 0;

    // field 1: stream_type (varint) — type 0 (AUTH) is the proto default and is omitted
    if (stream_type != 0) {
        pos += pb_varint(body + pos, sizeof(body) - pos, 1, stream_type);
    }

    // field 3: device_id bytes (ASCII hex string)
    pos += pb_bytes_field(body + pos, sizeof(body) - pos, 3,
                          (const uint8_t*)device_id_hex, strlen(device_id_hex));

    // field 4: AuthBean JSON bytes
    pos += pb_bytes_field(body + pos, sizeof(body) - pos, 4,
                          (const uint8_t*)bean_json, bean_len);

    // field 7: protocol version "1.2"
    pos += pb_bytes_field(body + pos, sizeof(body) - pos, 7,
                          (const uint8_t*)"1.2", 2);

    // field 9: timestamp
    pos += pb_bytes_field(body + pos, sizeof(body) - pos, 9,
                          (const uint8_t*)ts_str, strlen(ts_str));

    // field 12: deltaSysTime (AUTH_SUCCESS only)
    if (stream_type == STREAM_AUTH_SUCCESS) {
        pos += pb_varint(body + pos, sizeof(body) - pos, 12, (uint32_t)now_ms);
    }

    // Prepend 0x02 class byte
    size_t total = 1 + pos;
    if (total > out_max) return 0;
    out[0] = AUTH_CLASS_BYTE;
    memcpy(out + 1, body, pos);
    return total;
}

size_t session_build_ability(uint8_t* out, size_t out_max,
                             const char* device_id_hex,
                             const char* device_name,
                             const char* session) {
    return build_stream_req(out, out_max, STREAM_AUTH,
                            device_id_hex, device_name, session);
}

size_t session_build_auth_success(uint8_t* out, size_t out_max,
                                  const char* device_id_hex,
                                  const char* device_name,
                                  const char* session) {
    return build_stream_req(out, out_max, STREAM_AUTH_SUCCESS,
                            device_id_hex, device_name, session);
}

bool session_parse_reply(const uint8_t* payload, size_t len, SessionReply* reply) {
    memset(reply, 0, sizeof(SessionReply));

    if (len == 0) return false;

    size_t offset = 0;
    if (payload[0] == AUTH_CLASS_BYTE) {
        offset = 1;
    }

    PbMessage msg;
    if (!pb_parse(payload + offset, len - offset, &msg)) return false;

    // field 3: device_id
    const PbField* f3 = nullptr;
    if (pb_find_field(&msg, 3, &f3) && f3->data_len < sizeof(reply->device_id)) {
        memcpy(reply->device_id, f3->data, f3->data_len);
        reply->device_id[f3->data_len] = 0;
    }

    // field 4: AuthBean JSON — if present, the handshake succeeded
    const PbField* f4 = nullptr;
    if (pb_find_field(&msg, 4, &f4)) {
        reply->has_auth_bean = true;
    }

    return true;
}

}  // namespace myvu
