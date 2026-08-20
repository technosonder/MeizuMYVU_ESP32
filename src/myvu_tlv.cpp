#include "myvu_tlv.h"
#include <cstring>

namespace myvu {

void TlvBox::init() {
    count = 0;
}

void TlvBox::put_byte(uint8_t tag, uint8_t val) {
    if (count >= TLV_MAX_ENTRIES) return;
    entries[count].tag = tag;
    entries[count].length = 1;
    entries[count].value[0] = val;
    count++;
}

void TlvBox::put_int(uint8_t tag, int32_t val) {
    if (count >= TLV_MAX_ENTRIES) return;
    entries[count].tag = tag;
    entries[count].length = 4;
    // Big-endian int32
    entries[count].value[0] = (val >> 24) & 0xFF;
    entries[count].value[1] = (val >> 16) & 0xFF;
    entries[count].value[2] = (val >> 8)  & 0xFF;
    entries[count].value[3] = val & 0xFF;
    count++;
}

void TlvBox::put_bytes(uint8_t tag, const uint8_t* data, size_t len) {
    if (count >= TLV_MAX_ENTRIES || len > TLV_MAX_VALUE_SIZE) return;
    entries[count].tag = tag;
    entries[count].length = (uint16_t)len;
    memcpy(entries[count].value, data, len);
    count++;
}

void TlvBox::put_str(uint8_t tag, const char* str) {
    put_bytes(tag, (const uint8_t*)str, strlen(str));
}

void TlvBox::put_box(uint8_t tag, const TlvBox& nested) {
    uint8_t buf[TLV_MAX_VALUE_SIZE];
    size_t len = nested.serialize(buf, sizeof(buf));
    put_bytes(tag, buf, len);
}

bool TlvBox::get_byte(uint8_t tag, uint8_t* val) const {
    for (size_t i = 0; i < count; i++) {
        if (entries[i].tag == tag && entries[i].length >= 1) {
            *val = entries[i].value[0];
            return true;
        }
    }
    return false;
}

bool TlvBox::get_int(uint8_t tag, int32_t* val) const {
    for (size_t i = 0; i < count; i++) {
        if (entries[i].tag == tag && entries[i].length == 4) {
            *val = ((int32_t)entries[i].value[0] << 24) |
                   ((int32_t)entries[i].value[1] << 16) |
                   ((int32_t)entries[i].value[2] << 8)  |
                   ((int32_t)entries[i].value[3]);
            return true;
        }
    }
    return false;
}

bool TlvBox::get_bytes(uint8_t tag, const uint8_t** data, uint16_t* len) const {
    for (size_t i = 0; i < count; i++) {
        if (entries[i].tag == tag) {
            *data = entries[i].value;
            *len = entries[i].length;
            return true;
        }
    }
    return false;
}

size_t TlvBox::serialize(uint8_t* out, size_t out_max) const {
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        // [tag:1][length:2 BE][value:N]
        if (pos + 3 + entries[i].length > out_max) return pos;
        out[pos++] = entries[i].tag;
        out[pos++] = (entries[i].length >> 8) & 0xFF;
        out[pos++] = entries[i].length & 0xFF;
        memcpy(out + pos, entries[i].value, entries[i].length);
        pos += entries[i].length;
    }
    return pos;
}

bool TlvBox::parse(const uint8_t* data, size_t len) {
    init();
    size_t i = 0;
    while (i + 3 <= len && count < TLV_MAX_ENTRIES) {
        uint8_t tag = data[i];
        uint16_t length = ((uint16_t)data[i + 1] << 8) | data[i + 2];
        i += 3;

        if (i + length > len) return false;
        if (length > TLV_MAX_VALUE_SIZE) return false;

        entries[count].tag = tag;
        entries[count].length = length;
        memcpy(entries[count].value, data + i, length);
        i += length;
        count++;
    }
    return true;
}

}  // namespace myvu
