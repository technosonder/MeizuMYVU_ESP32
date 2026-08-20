#pragma once

#include <cstdint>
#include <cstddef>
#include <functional>

namespace myvu {

// Callback type for sending raw relay frames over the transport
using TransportSendFn = std::function<size_t(uint8_t* out, size_t out_max,
                                             const uint8_t* msg_body, size_t msg_body_len)>;

// App layer configuration
struct AppConfig {
    char device_name[64];
    char own_mac_hex[20];        // e.g. "AABBCCDDEEFF" (no colons)
    char category_id[8];         // "9999"
};

// Initialize the app layer
void app_init(const AppConfig* config);

// Send an action JSON through the StMessage envelope
// target_pkg/source_pkg: e.g. "com.upuphone.star.launcher"
// action_json: the action JSON string
size_t app_send_action(const char* action_json,
                       const char* target_pkg = "com.upuphone.star.launcher",
                       const char* source_pkg = "com.upuphone.star.launcher");

// Push a notification to the glasses
size_t app_push_notification(const char* title, const char* content,
                             const char* app_name = "ESP32");

// Sync time to the glasses
size_t app_sync_time();

// Build the init burst messages (returns array of message bodies)
// These must be sent sequentially with 200ms delay
struct InitBurstMessage {
    uint8_t data[768];
    size_t len;
};

// Get the number of init burst messages
int app_init_burst_count();

// Get a specific init burst message
const InitBurstMessage* app_get_init_burst(int index);

// Get the current relay sequencer output ID (for syncing with client)
int32_t app_get_relay_seq_out_id();

// Reset app state for a new connection (must be called before init burst on reconnect)
void app_reset();

}  // namespace myvu
