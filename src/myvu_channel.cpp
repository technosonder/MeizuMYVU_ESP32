#include "myvu_channel.h"
#include <cstring>
#include "esp_log.h"

static const char* TAG = "myvu_chan";

namespace myvu {

// ---- Reassembler ----

void Reassembler::reset() {
    frame_count = 0;
    pkg_type = -1;
    header_len = 0;
    memset(fragment_lens, 0, sizeof(fragment_lens));
    active = false;
}

void Reassembler::start(uint16_t count, uint8_t ptype, const uint8_t* hdr, size_t hdr_len) {
    reset();
    frame_count = count;
    pkg_type = ptype;
    if (hdr && hdr_len > 0) {
        size_t n = hdr_len > MAX_PACKET_SIZE ? MAX_PACKET_SIZE : hdr_len;
        memcpy(header, hdr, n);
        header_len = n;
    }
    active = true;
}

bool Reassembler::add(uint16_t seq, const uint8_t* payload, size_t payload_len,
                      uint8_t* out, size_t* out_len) {
    if (seq < 1 || seq > MAX_FRAGMENTS) return false;
    size_t idx = seq - 1;
    size_t n = payload_len > MAX_PACKET_SIZE ? MAX_PACKET_SIZE : payload_len;
    memcpy(fragments[idx], payload, n);
    fragment_lens[idx] = n;

    if (frame_count > 0) {
        // Count how many fragments we have (1-indexed)
        uint16_t have = 0;
        for (uint16_t i = 1; i <= frame_count && i <= MAX_FRAGMENTS; i++) {
            if (fragment_lens[i - 1] > 0) have++;
        }
        if (have >= frame_count) {
            // Assemble
            size_t pos = 0;
            if (header_len > 0) {
                memcpy(out + pos, header, header_len);
                pos += header_len;
            }
            for (uint16_t i = 1; i <= frame_count && i <= MAX_FRAGMENTS; i++) {
                if (pos + fragment_lens[i - 1] > MAX_MSG_SIZE) break;
                memcpy(out + pos, fragments[i - 1], fragment_lens[i - 1]);
                pos += fragment_lens[i - 1];
            }
            *out_len = pos;
            active = false;
            return true;
        }
    }
    return false;
}

// ---- MessageChannel ----

MessageChannel::MessageChannel()
    : _dmtu(18), _inbox(nullptr), _single_ack_sem(nullptr),
      _ack_sem(nullptr), _ack_status(0) {
    memset(&_rx, 0, sizeof(_rx));
}

MessageChannel::~MessageChannel() {
    if (_inbox) vQueueDelete(_inbox);
    if (_single_ack_sem) vSemaphoreDelete(_single_ack_sem);
    if (_ack_sem) vSemaphoreDelete(_ack_sem);
}

void MessageChannel::init(WriteFn write_fn, uint16_t dmtu) {
    _write_fn = write_fn;
    _dmtu = dmtu;
    _rx.reset();

    if (!_inbox) _inbox = xQueueCreate(16, sizeof(ChannelMessage));
    if (!_single_ack_sem) _single_ack_sem = xSemaphoreCreateBinary();
    if (!_ack_sem) _ack_sem = xSemaphoreCreateBinary();
}

void MessageChannel::send_single_no_ack(const uint8_t* payload, size_t len, uint8_t pkg_type) {
    uint8_t buf[MAX_PACKET_SIZE + 16];
    size_t pkt_len = packet_single_no_ack(pkg_type, payload, len, buf, sizeof(buf));
    if (pkt_len > 0) {
        _write_fn(buf, pkt_len);
    }
}

void MessageChannel::send_fast(const uint8_t* payload, size_t len, uint8_t pkg_type) {
    uint16_t frame_count = (len + _dmtu - 1) / _dmtu;
    if (frame_count == 0) frame_count = 1;

    uint8_t buf[MAX_PACKET_SIZE + 16];

    // FAST_CTR header
    size_t pkt_len = packet_fast_ctr(frame_count, pkg_type, buf, sizeof(buf));
    if (pkt_len > 0) _write_fn(buf, pkt_len);

    // Data frames immediately, no wait
    for (uint16_t i = 0; i < frame_count; i++) {
        uint16_t seq = i + 1;
        size_t off = i * _dmtu;
        size_t chunk = len - off;
        if (chunk > _dmtu) chunk = _dmtu;

        pkt_len = packet_data(seq, payload + off, chunk, buf, sizeof(buf));
        if (pkt_len > 0) _write_fn(buf, pkt_len);
    }
}

void MessageChannel::send_mix(const uint8_t* payload, size_t len, uint8_t pkg_type) {
    // First chunk goes inline in MIX_CTR, rest as data frames
    size_t first_max = (_dmtu > 4) ? (_dmtu - 4) : 0;
    size_t first_len = len > first_max ? first_max : len;
    size_t rest_len = len - first_len;

    uint16_t frame_count = 0;
    if (rest_len > 0) {
        frame_count = (rest_len + _dmtu - 1) / _dmtu;
    }

    uint8_t buf[MAX_PACKET_SIZE + 16];

    // MIX_CTR with first chunk inline
    size_t pkt_len = packet_mix_ctr(frame_count, pkg_type, payload, first_len, buf, sizeof(buf));
    if (pkt_len > 0) _write_fn(buf, pkt_len);

    // Remaining data frames
    for (uint16_t i = 0; i < frame_count; i++) {
        uint16_t seq = i + 1;
        size_t off = first_len + i * _dmtu;
        size_t chunk = rest_len - i * _dmtu;
        if (chunk > _dmtu) chunk = _dmtu;

        pkt_len = packet_data(seq, payload + off, chunk, buf, sizeof(buf));
        if (pkt_len > 0) _write_fn(buf, pkt_len);
    }
}

uint8_t MessageChannel::send_ctr_acked(const uint8_t* payload, size_t len,
                                       uint8_t pkg_type, uint32_t timeout_ms) {
    uint16_t frame_count = (len + _dmtu - 1) / _dmtu;
    if (frame_count == 0) frame_count = 1;

    uint8_t buf[MAX_PACKET_SIZE + 16];

    // CTR header → wait for READY ACK
    size_t pkt_len = packet_ctr(frame_count, pkg_type, buf, sizeof(buf));
    if (pkt_len > 0) _write_fn(buf, pkt_len);

    _ack_status = ACK_TIMEOUT;
    if (xSemaphoreTake(_ack_sem, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return ACK_TIMEOUT;
    }
    if (_ack_status != ACK_READY) return _ack_status;

    // Send data frames
    for (uint16_t i = 0; i < frame_count; i++) {
        uint16_t seq = i + 1;
        size_t off = i * _dmtu;
        size_t chunk = len - off;
        if (chunk > _dmtu) chunk = _dmtu;

        pkt_len = packet_data(seq, payload + off, chunk, buf, sizeof(buf));
        if (pkt_len > 0) _write_fn(buf, pkt_len);
    }

    // Wait for final SUCCESS ACK
    _ack_status = ACK_TIMEOUT;
    if (xSemaphoreTake(_ack_sem, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return ACK_TIMEOUT;
    }
    return _ack_status;
}

uint8_t MessageChannel::send_single_acked(const uint8_t* payload, size_t len,
                                          uint8_t pkg_type, uint32_t timeout_ms) {
    // If it fits in one frame, use SinglePacket; otherwise fall back to CTR
    if (len > _dmtu) {
        return send_ctr_acked(payload, len, pkg_type, timeout_ms);
    }

    uint8_t buf[MAX_PACKET_SIZE + 16];
    size_t pkt_len = packet_single(pkg_type, payload, len, buf, sizeof(buf));
    if (pkt_len > 0) _write_fn(buf, pkt_len);

    _ack_status = ACK_TIMEOUT;
    if (xSemaphoreTake(_single_ack_sem, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return ACK_TIMEOUT;
    }
    return _ack_status;
}

void MessageChannel::send(const uint8_t* payload, size_t len, uint8_t pkg_type, bool ack) {
    if (ack) {
        send_single_acked(payload, len, pkg_type);
    } else if (len <= _dmtu) {
        send_single_no_ack(payload, len, pkg_type);
    } else {
        send_mix(payload, len, pkg_type);
    }
}

void MessageChannel::feed(const uint8_t* data, size_t len) {
    ParsedPacket p;
    if (!packet_parse(data, len, &p)) return;

    if (p.sn != 0) {
        // Data fragment — feed to reassembler
        uint8_t assembled[MAX_MSG_SIZE];
        size_t assembled_len = 0;
        if (_rx.add(p.sn, p.value, p.value_len, assembled, &assembled_len)) {
            deliver(_rx.pkg_type, assembled, assembled_len);
        }
        return;
    }

    switch (p.type) {
        case TYPE_SINGLE_CMD: {
            // Whole message, needs ACK
            uint8_t ack_buf[4];
            size_t ack_len = packet_single_ack(ACK_SUCCESS, ack_buf, sizeof(ack_buf));
            if (ack_len > 0) _write_fn(ack_buf, ack_len);
            deliver(p.command, p.value, p.value_len);
            break;
        }
        case TYPE_SINGLE_CMD_NO_ACK: {
            // Whole message, no ACK
            deliver(p.command, p.value, p.value_len);
            break;
        }
        case TYPE_SINGLE_ACK: {
            // Response to our single send
            handle_single_ack(p.command);  // command field carries status
            break;
        }
        case TYPE_CMD: {
            // CTR → reply READY ACK
            _rx.start(p.params[0], p.command);
            uint8_t ack_buf[4];
            size_t ack_len = packet_ack(ACK_READY, ack_buf, sizeof(ack_buf));
            if (ack_len > 0) _write_fn(ack_buf, ack_len);
            break;
        }
        case TYPE_FAST_CTR: {
            // Fast start, no ACK back
            _rx.start(p.params[0], p.command);
            break;
        }
        case TYPE_MIX_CTR: {
            // First chunk inline
            if (p.params[0] == 0) {
                // Zero frames — entire message is just the header
                deliver(p.command, p.value, p.value_len);
            } else {
                _rx.start(p.params[0], p.command, p.value, p.value_len);
            }
            break;
        }
        case TYPE_ACK: {
            // Peer ACK (READY or SUCCESS)
            handle_ack(p.command);  // command field carries status
            break;
        }
        default:
            break;
    }
}

bool MessageChannel::recv(ChannelMessage* msg, uint32_t timeout_ms) {
    if (!_inbox) return false;
    return xQueueReceive(_inbox, msg, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

bool MessageChannel::has_message() {
    if (!_inbox) return false;
    return uxQueueMessagesWaiting(_inbox) > 0;
}

void MessageChannel::deliver(uint8_t pkg_type, const uint8_t* data, size_t len) {
    if (!_inbox) return;
    ChannelMessage msg;
    msg.pkg_type = pkg_type;
    msg.len = len > MAX_MSG_SIZE ? MAX_MSG_SIZE : len;
    memcpy(msg.data, data, msg.len);
    xQueueSend(_inbox, &msg, 0);
}

void MessageChannel::handle_single_ack(uint8_t status) {
    _ack_status = status;
    xSemaphoreGive(_single_ack_sem);
}

void MessageChannel::handle_ack(uint8_t status) {
    _ack_status = status;
    xSemaphoreGive(_ack_sem);
}

}  // namespace myvu
