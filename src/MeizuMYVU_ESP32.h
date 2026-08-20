#pragma once

#include <Arduino.h>
#include <BLEDevice.h>
#include <Preferences.h>
#include "myvu_channel.h"
#include "myvu_crypto.h"
#include "myvu_relay.h"
#include "myvu_app.h"

namespace myvu {

enum MyvuState {
    STATE_DISCONNECTED,
    STATE_CONNECTED,
    STATE_NEGOTIATING,
    STATE_PAIRED,
    STATE_SESSION_ESTABLISHED,
    STATE_READY
};

struct GlassesInfo {
    char name[64];
    int battery;
    char bt_mac[20];
};

class MeizuMYVU : public BLEClientCallbacks {
public:
    MeizuMYVU();
    ~MeizuMYVU();

    // Configuration (call before connect)
    void setAppName(const char* name);
    void setDeviceName(const char* name);
    void setAutoReconnect(bool enable);

    // Connection
    bool connect(const char* mac);
    void disconnect();
    bool isConnected() const;

    // Features
    bool notify(const char* title, const char* content);
    bool notify(const char* title, const char* content, const char* appName);
    bool syncTime();

    // Status
    MyvuState getState() const { return _state; }
    const GlassesInfo& getGlassesInfo() const { return _glasses; }
    const char* getCachedMac() const { return _cached_mac.c_str(); }

    // Must be called in loop() for auto-reconnect and notification processing
    void poll();

    // BLE callbacks
    void onConnect(BLEClient* client) override;
    void onDisconnect(BLEClient* client) override;

    // Notification handlers (public for BLE callback access)
    void on_internal_notification(const uint8_t* data, size_t len);
    void on_external_notification(const uint8_t* data, size_t len);

    // Pairing (public for internal task access)
    bool pair();
    bool establish_session();

private:
    BLEClient* _ble_client;
    BLERemoteService* _service;
    BLERemoteCharacteristic* _internal_char;
    BLERemoteCharacteristic* _external_char;
    BLERemoteCharacteristic* _urgent_char;

    MessageChannel _internal_ch;
    MessageChannel _external_ch;
    RelaySequencer _relay;
    int32_t _app_msg_id;

    MyvuState _state;
    GlassesInfo _glasses;
    AppConfig _config;

    ECDHKeyPair _keypair;
    uint8_t _shared_secret[SHARED_SECRET_SIZE];
    uint8_t _iv[AES_IV_SIZE];
    int _encrypt_mode;

    char _glasses_mac_str[20];

    TimerHandle_t _heartbeat_timer;
    static void heartbeat_callback(TimerHandle_t timer);

    // Auto-reconnect
    bool _auto_reconnect;
    String _cached_mac;
    unsigned long _last_reconnect_attempt;
    static const unsigned long RECONNECT_INTERVAL_MS = 10000;
    Preferences _prefs;
    char _app_name[64];

    // Internal methods
    bool negotiate_version();
    bool exchange_keys();
    bool send_device_info();
    bool establish_ability_session();
    bool send_init_burst();
    bool ble_write_char(BLERemoteCharacteristic* ch, const uint8_t* data, size_t len);
    size_t send_relay_frame(const uint8_t* msg_body, size_t msg_body_len);
    bool do_connect(const char* mac);
    void save_mac(const String& mac);
    void load_mac();
    void try_auto_connect();
    void start_heartbeat();
    void stop_heartbeat();
};

}  // namespace myvu

// Make MeizuMYVU available at global scope
using myvu::MeizuMYVU;
