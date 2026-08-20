#pragma once

#include <cstdint>
#include <cstddef>
#include <functional>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "myvu_packet.h"

namespace myvu {

static const size_t MAX_MSG_SIZE = 1024;
static const size_t MAX_FRAGMENTS = 32;

// Callback type for writing to a BLE characteristic
using WriteFn = std::function<bool(const uint8_t* data, size_t len)>;

// Reassembler state for multi-fragment messages
struct Reassembler {
    uint16_t frame_count;
    int8_t pkg_type;
    uint8_t header[MAX_PACKET_SIZE];
    size_t header_len;
    uint8_t fragments[MAX_FRAGMENTS][MAX_PACKET_SIZE];
    size_t fragment_lens[MAX_FRAGMENTS];
    bool active;

    void reset();
    void start(uint16_t count, uint8_t ptype, const uint8_t* hdr = nullptr, size_t hdr_len = 0);
    // Returns true when all fragments collected; result in out/out_len
    bool add(uint16_t seq, const uint8_t* payload, size_t payload_len,
             uint8_t* out, size_t* out_len);
};

// Inbound message
struct ChannelMessage {
    uint8_t pkg_type;
    uint8_t data[MAX_MSG_SIZE];
    size_t len;
};

class MessageChannel {
public:
    MessageChannel();
    ~MessageChannel();

    // Initialize with a write function and DMTU
    void init(WriteFn write_fn, uint16_t dmtu = 18);

    // Send: SinglePacket (type 2) with ACK wait — for pairing channel
    uint8_t send_single_acked(const uint8_t* payload, size_t len,
                              uint8_t pkg_type, uint32_t timeout_ms = 6000);

    // Send: SingleNoAck (type 9) — fire and forget
    void send_single_no_ack(const uint8_t* payload, size_t len, uint8_t pkg_type);

    // Send: FastCTR (type 6) + data frames — back-to-back, no wait
    void send_fast(const uint8_t* payload, size_t len, uint8_t pkg_type);

    // Send: MixCTR (type 8) — first chunk inline + data frames
    void send_mix(const uint8_t* payload, size_t len, uint8_t pkg_type);

    // Send: CTR (type 0) multi-frame with ACK(READY) wait
    uint8_t send_ctr_acked(const uint8_t* payload, size_t len,
                           uint8_t pkg_type, uint32_t timeout_ms = 6000);

    // Convenience: pick best send method
    void send(const uint8_t* payload, size_t len, uint8_t pkg_type, bool ack = false);

    // Feed an inbound notification
    void feed(const uint8_t* data, size_t len);

    // Receive next message (blocking with timeout). Returns true on success.
    bool recv(ChannelMessage* msg, uint32_t timeout_ms = portMAX_DELAY);

    // Check if there's a message waiting
    bool has_message();

private:
    WriteFn _write_fn;
    uint16_t _dmtu;
    Reassembler _rx;

    // Queues for message delivery and ACK synchronization
    QueueHandle_t _inbox;
    SemaphoreHandle_t _single_ack_sem;
    SemaphoreHandle_t _ack_sem;
    volatile uint8_t _ack_status;

    void deliver(uint8_t pkg_type, const uint8_t* data, size_t len);

    // Internal ACK handlers called from feed()
    void handle_single_ack(uint8_t status);
    void handle_ack(uint8_t status);
};

}  // namespace myvu
