#include "MeizuMYVU_ESP32.h"
#include "myvu_uuids.h"
#include "myvu_linkproto.h"
#include "myvu_session.h"
#include "myvu_tlv.h"
#include "esp_log.h"
#include <esp_heap_caps.h>
#include <cstring>
#include <cstdio>
#include <ctime>

static const char* TAG = "myvu";

static const uint8_t HEARTBEAT_DATA[] = {0x00, 0x00, 0x09, 0x10, 0x00};

namespace myvu {

static long get_utc_offset_ms() {
    time_t now;
    time(&now);
    struct tm local_tm, utc_tm;
    localtime_r(&now, &local_tm);
    gmtime_r(&now, &utc_tm);
    long local_secs = local_tm.tm_hour * 3600L + local_tm.tm_min * 60L + local_tm.tm_sec;
    long utc_secs = utc_tm.tm_hour * 3600L + utc_tm.tm_min * 60L + utc_tm.tm_sec;
    long diff = local_secs - utc_secs;
    if (local_tm.tm_yday != utc_tm.tm_yday) {
        if ((local_tm.tm_yday > utc_tm.tm_yday) || (utc_tm.tm_yday - local_tm.tm_yday > 300))
            diff += 86400L;
        else
            diff -= 86400L;
    }
    return diff * 1000L;
}

// ---- Singleton for BLE callbacks ----
static MeizuMYVU* s_instance = nullptr;

// ---- Pairing task ----
struct PairTaskArg {
    MeizuMYVU* client;
    bool result;
};

static StackType_t* pair_task_stack = nullptr;
static StaticTask_t pair_task_buf;

static void pair_task(void* pvParam) {
    PairTaskArg* arg = (PairTaskArg*)pvParam;
    arg->result = false;

    if (!arg->client->pair()) {
        vTaskDelete(NULL);
        return;
    }

    if (!arg->client->establish_session()) {
        vTaskDelete(NULL);
        return;
    }

    arg->result = true;
    vTaskDelete(NULL);
}

// ---- Constructor / Destructor ----

MeizuMYVU::MeizuMYVU()
    : _ble_client(nullptr), _service(nullptr),
      _internal_char(nullptr), _external_char(nullptr), _urgent_char(nullptr),
      _state(STATE_DISCONNECTED),
      _encrypt_mode(AES_MODE_CBC),
      _app_msg_id(0),
      _heartbeat_timer(nullptr),
      _auto_reconnect(false),
      _last_reconnect_attempt(0) {
    memset(&_glasses, 0, sizeof(_glasses));
    memset(&_config, 0, sizeof(_config));
    memset(&_keypair, 0, sizeof(_keypair));
    memset(_shared_secret, 0, sizeof(_shared_secret));
    memset(_iv, 0, sizeof(_iv));
    memset(_glasses_mac_str, 0, sizeof(_glasses_mac_str));
    memset(_app_name, 0, sizeof(_app_name));
    strncpy(_app_name, "ESP32", sizeof(_app_name) - 1);
    _relay.init();
    strncpy(_config.device_name, "MYVU Client", sizeof(_config.device_name) - 1);
    strncpy(_config.category_id, "9999", sizeof(_config.category_id) - 1);
    load_mac();
}

MeizuMYVU::~MeizuMYVU() {
    stop_heartbeat();
    if (_ble_client) {
        if (_ble_client->isConnected()) _ble_client->disconnect();
        delete _ble_client;
    }
}

// ---- Configuration ----

void MeizuMYVU::setAppName(const char* name) {
    strncpy(_app_name, name, sizeof(_app_name) - 1);
}

void MeizuMYVU::setDeviceName(const char* name) {
    strncpy(_config.device_name, name, sizeof(_config.device_name) - 1);
}

void MeizuMYVU::setAutoReconnect(bool enable) {
    _auto_reconnect = enable;
}

// ---- Connection ----

bool MeizuMYVU::ble_write_char(BLERemoteCharacteristic* ch, const uint8_t* data, size_t len) {
    if (!ch || !_ble_client || !_ble_client->isConnected()) return false;
    return ch->writeValue((uint8_t*)data, len, false);
}

static void internal_notify_cb(BLERemoteCharacteristic* ch, uint8_t* data,
                                size_t len, bool isNotify) {
    if (s_instance) s_instance->on_internal_notification(data, len);
}

static void external_notify_cb(BLERemoteCharacteristic* ch, uint8_t* data,
                                size_t len, bool isNotify) {
    if (s_instance) s_instance->on_external_notification(data, len);
}

void MeizuMYVU::on_internal_notification(const uint8_t* data, size_t len) {
    _internal_ch.feed(data, len);
}

void MeizuMYVU::on_external_notification(const uint8_t* data, size_t len) {
    _external_ch.feed(data, len);
}

bool MeizuMYVU::do_connect(const char* mac) {
    _state = STATE_DISCONNECTED;

    if (_ble_client) {
        if (_ble_client->isConnected()) _ble_client->disconnect();
        delete _ble_client;
        _ble_client = nullptr;
    }

    // Ensure BLE stack is initialized
    static bool ble_initialized = false;
    if (!ble_initialized) {
        BLEDevice::init(_config.device_name);
        ble_initialized = true;
    }

    Serial.printf("[conn] MAC: %s\n", mac);

    // Verify NimBLE host is ready by running a short scan
    BLEScan* scan = BLEDevice::getScan();
    if (scan) {
        scan->setActiveScan(false);
        scan->setInterval(100);
        scan->setWindow(99);
        Serial.println("[conn] Verifying BLE stack ready...");
        BLEScanResults* results = scan->start(3, false);
        if (results) {
            Serial.printf("[conn] BLE ready (%d devices found)\n", results->getCount());
            scan->clearResults();
        } else {
            Serial.println("[conn] BLE scan failed, waiting...");
            delay(5000);
        }
    }

    // Retry connection with increasing delays
    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt > 0) {
            Serial.printf("[conn] Retry attempt %d...\n", attempt + 1);
            delay(3000 * attempt);
        } else {
            delay(500);
        }

        _ble_client = BLEDevice::createClient();
        _ble_client->setClientCallbacks(this);

        BLEAddress addr(mac);
        Serial.printf("[conn] Connecting to %s (attempt %d)...\n", addr.toString().c_str(), attempt + 1);

        bool connected = _ble_client->connect(addr, 0);
        if (!connected) {
            connected = _ble_client->connect(addr, 1);
        }

        if (connected) break;

        delete _ble_client;
        _ble_client = nullptr;
    }

    if (!_ble_client) {
        Serial.println("[conn] Connection failed after 3 attempts");
        return false;
    }

    delay(500);

    if (!_ble_client->isConnected()) {
        Serial.println("[conn] Connection dropped");
        return false;
    }

    _service = _ble_client->getService(SERVICE_UUID);
    if (!_service) {
        Serial.println("[conn] Service 0x0BD1 not found");
        _ble_client->disconnect();
        return false;
    }

    _internal_char = _service->getCharacteristic(AIR_INTERNAL_UUID);
    _external_char = _service->getCharacteristic(AIR_EXTERNAL_UUID);
    _urgent_char = _service->getCharacteristic(AIR_URGENT_UUID);

    if (!_internal_char || !_external_char) {
        Serial.println("[conn] Required characteristics not found");
        _ble_client->disconnect();
        return false;
    }

    uint16_t mtu = _ble_client->getMTU();
    uint16_t dmtu = (mtu >= 5) ? (mtu - 5) : 18;
    if (dmtu < 18) dmtu = 18;

    auto internal_write = [this](const uint8_t* data, size_t len) -> bool {
        return this->ble_write_char(_internal_char, data, len);
    };
    auto external_write = [this](const uint8_t* data, size_t len) -> bool {
        return this->ble_write_char(_external_char, data, len);
    };

    _internal_ch.init(internal_write, dmtu);
    _external_ch.init(external_write, dmtu);

    s_instance = this;
    if (_internal_char->canNotify()) {
        _internal_char->registerForNotify(internal_notify_cb, true, false);
    }
    if (_external_char->canNotify()) {
        _external_char->registerForNotify(external_notify_cb, true, false);
    }

    _state = STATE_CONNECTED;
    Serial.println("[conn] BLE connected");
    return true;
}

bool MeizuMYVU::connect(const char* mac) {
    String address = mac;
    address.trim();
    address.toUpperCase();

    strncpy(_glasses_mac_str, address.c_str(), sizeof(_glasses_mac_str) - 1);

    // Set own MAC
    String own_mac = BLEDevice::getAddress().toString().c_str();
    own_mac.toUpperCase();
    size_t j = 0;
    for (size_t i = 0; own_mac[i] && j < sizeof(_config.own_mac_hex) - 1; i++) {
        if (own_mac[i] != ':' && own_mac[i] != '-') {
            _config.own_mac_hex[j++] = own_mac[i];
        }
    }
    _config.own_mac_hex[j] = 0;

    if (!do_connect(_glasses_mac_str)) {
        return false;
    }

    Serial.println("[pair] Starting pairing...");

    PairTaskArg arg;
    arg.client = this;
    arg.result = false;

    if (!pair_task_stack) {
        pair_task_stack = (StackType_t*)heap_caps_malloc(16384 * sizeof(StackType_t),
                                                          MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }

    if (!pair_task_stack) {
        Serial.println("[pair] Failed to allocate PSRAM for task stack");
        disconnect();
        return false;
    }

    TaskHandle_t taskHandle = xTaskCreateStaticPinnedToCore(
        pair_task, "pair_task", 16384, &arg, 5,
        pair_task_stack, &pair_task_buf, tskNO_AFFINITY
    );

    if (!taskHandle) {
        Serial.println("[pair] Failed to create pairing task");
        disconnect();
        return false;
    }

    while (eTaskGetState(taskHandle) != eDeleted) {
        delay(10);
    }

    if (!arg.result) {
        Serial.println("[pair] Pairing/session failed");
        disconnect();
        return false;
    }

    start_heartbeat();
    save_mac(address);

    const auto& info = getGlassesInfo();
    if (strlen(info.name) > 0) {
        Serial.printf("[conn] Connected to: %s (battery: %d%%)\n", info.name, info.battery);
    }

    return true;
}

void MeizuMYVU::disconnect() {
    stop_heartbeat();
    if (_ble_client && _ble_client->isConnected()) {
        _ble_client->disconnect();
    }
    _relay.init();
    s_instance = nullptr;
    _state = STATE_DISCONNECTED;
    _auto_reconnect = false;
}

void MeizuMYVU::onConnect(BLEClient* client) {
    // Nothing needed here
}

void MeizuMYVU::onDisconnect(BLEClient* client) {
    _state = STATE_DISCONNECTED;
}

bool MeizuMYVU::isConnected() const {
    return _ble_client && _ble_client->isConnected();
}

// ---- Pairing ----

bool MeizuMYVU::pair() {
    if (_state < STATE_CONNECTED) return false;

    _state = STATE_NEGOTIATING;
    Serial.println("[pair] Starting pairing handshake");

    if (!negotiate_version()) { Serial.println("[pair] negotiate_version FAILED"); return false; }
    if (!exchange_keys()) { Serial.println("[pair] exchange_keys FAILED"); return false; }
    if (!send_device_info()) { Serial.println("[pair] send_device_info FAILED"); return false; }

    _state = STATE_PAIRED;
    Serial.println("[pair] Pairing complete");
    return true;
}

bool MeizuMYVU::negotiate_version() {
    char version_json[256];
    snprintf(version_json, sizeof(version_json),
        "{\"i\":\"%s\",\"v\":3,\"e\":5,\"m\":512,\"b\":2,\"c\":\"9999\"}",
        _config.own_mac_hex);

    size_t json_len = strlen(version_json);
    _internal_ch.send_fast((const uint8_t*)version_json, json_len, PKG_STARRY_DATA_INIT);

    ChannelMessage msg;
    if (!_internal_ch.recv(&msg, 8000)) {
        Serial.println("[pair] Version reply timeout");
        return false;
    }

    char reply_str[256];
    size_t copy_len = msg.len > sizeof(reply_str) - 1 ? sizeof(reply_str) - 1 : msg.len;
    memcpy(reply_str, msg.data, copy_len);
    reply_str[copy_len] = 0;

    _encrypt_mode = AES_MODE_CBC;
    const char* e_pos = strstr(reply_str, "\"e\":");
    if (e_pos) {
        _encrypt_mode = atoi(e_pos + 4);
    }

    return true;
}

bool MeizuMYVU::exchange_keys() {
    if (!crypto_generate_keypair(&_keypair)) {
        Serial.println("[pair] Failed to generate ECDH keypair");
        return false;
    }

    uint8_t wsk_payload[256];
    size_t wsk_len = write_switch_key(wsk_payload, sizeof(wsk_payload),
                                       _keypair.pub_spki_der, _keypair.pub_spki_len,
                                       (const uint8_t*)_config.own_mac_hex, strlen(_config.own_mac_hex));

    uint8_t own_id[8];
    {
        size_t mac_len = strlen(_config.own_mac_hex);
        for (size_t i = 0; i < mac_len / 2 && i < 8; i++) {
            char hex[3] = {_config.own_mac_hex[i*2], _config.own_mac_hex[i*2+1], 0};
            own_id[i] = (uint8_t)strtol(hex, nullptr, 16);
        }
    }

    uint8_t deal_id[8];
    deal_device_id(own_id, 6, deal_id);

    uint8_t lp_msg[512];
    size_t lp_len = link_protocol(lp_msg, sizeof(lp_msg),
                                   deal_id, 6,
                                   CMD_WRITE_SWITCH_KEY,
                                   wsk_payload, wsk_len);

    uint8_t status = _internal_ch.send_single_acked(lp_msg, lp_len, PKG_STARRY_DATA);
    if (status != ACK_SUCCESS) {
        Serial.printf("[pair] WRITE_SWITCH_KEY not acked (status=%d)\n", status);
        return false;
    }

    ChannelMessage msg;
    if (!_internal_ch.recv(&msg, 8000)) {
        Serial.println("[pair] WRITE_SWITCH_KEY reply timeout");
        return false;
    }

    LinkMessage lp_reply;
    if (!parse_link_protocol(msg.data, msg.len, &lp_reply)) {
        Serial.println("[pair] Failed to parse WRITE_SWITCH_KEY reply");
        return false;
    }

    if (lp_reply.cmd != CMD_WRITE_SWITCH_KEY) {
        Serial.printf("[pair] Unexpected reply cmd=%d\n", lp_reply.cmd);
        return false;
    }

    const uint8_t* peer_key_field = nullptr;
    size_t peer_key_field_len = 0;
    const uint8_t* enc_info = nullptr;
    size_t enc_info_len = 0;

    if (!parse_write_switch_key(lp_reply.data, lp_reply.data_len,
                                 &peer_key_field, &peer_key_field_len,
                                 &enc_info, &enc_info_len)) {
        Serial.println("[pair] Failed to parse WriteSwitchKey payload");
        return false;
    }

    if (peer_key_field_len < 16) {
        Serial.printf("[pair] Peer key field too short (%d bytes)\n", (int)peer_key_field_len);
        return false;
    }

    const uint8_t* peer_spki = peer_key_field;
    size_t peer_spki_len = peer_key_field_len - 16;

    memcpy(_iv, peer_key_field + peer_key_field_len - 16, 16);

    if (!crypto_ecdh_shared_secret(peer_spki, peer_spki_len,
                                    _keypair.priv_key, _shared_secret)) {
        Serial.println("[pair] ECDH shared secret derivation failed");
        return false;
    }

    uint8_t decrypted[256];
    size_t dec_len = crypto_aes_decrypt(enc_info, enc_info_len,
                                         decrypted, sizeof(decrypted),
                                         _shared_secret, _iv, _encrypt_mode);

    if (dec_len > 0) {
        PbMessage pb;
        if (pb_parse(decrypted, dec_len, &pb)) {
            const PbField* f5 = nullptr;
            if (pb_find_field(&pb, 5, &f5) && f5->data_len < sizeof(_glasses.name)) {
                memcpy(_glasses.name, f5->data, f5->data_len);
                _glasses.name[f5->data_len] = 0;
            }
            const PbField* f6 = nullptr;
            if (pb_find_field(&pb, 6, &f6)) {
                _glasses.battery = f6->varint_val;
            }
        }
    }

    return true;
}

bool MeizuMYVU::send_device_info() {
    uint8_t info[128];
    size_t info_len = device_info(info, sizeof(info),
                                   _config.own_mac_hex,
                                   _config.category_id,
                                   _config.device_name,
                                   100,
                                   BTSTATUS_DEFAULT);

    uint8_t inner_enc[256];
    size_t inner_enc_len = crypto_aes_encrypt(info, info_len,
                                               inner_enc, sizeof(inner_enc),
                                               _shared_secret, _iv, _encrypt_mode);
    if (inner_enc_len == 0) return false;

    uint8_t wsi[256];
    size_t wsi_len = write_switch_info(wsi, sizeof(wsi), inner_enc, inner_enc_len);

    uint8_t outer_enc[512];
    size_t outer_enc_len = crypto_aes_encrypt(wsi, wsi_len,
                                               outer_enc, sizeof(outer_enc),
                                               _shared_secret, _iv, _encrypt_mode);
    if (outer_enc_len == 0) return false;

    uint8_t own_id[8];
    size_t mac_len = strlen(_config.own_mac_hex);
    for (size_t i = 0; i < mac_len / 2 && i < 8; i++) {
        char hex[3] = {_config.own_mac_hex[i*2], _config.own_mac_hex[i*2+1], 0};
        own_id[i] = (uint8_t)strtol(hex, nullptr, 16);
    }
    uint8_t deal_id[8];
    deal_device_id(own_id, 6, deal_id);

    uint8_t lp_msg[768];
    size_t lp_len = link_protocol(lp_msg, sizeof(lp_msg),
                                   deal_id, 6,
                                   CMD_WRITE_SWITCH_INFO,
                                   outer_enc, outer_enc_len);

    uint8_t ack_status = _internal_ch.send_single_acked(lp_msg, lp_len, PKG_STARRY_DATA);
    return ack_status == ACK_SUCCESS;
}

// ---- Session ----

bool MeizuMYVU::establish_session() {
    if (_state < STATE_PAIRED) return false;

    if (!establish_ability_session()) return false;
    app_reset();
    if (!send_init_burst()) return false;

    app_sync_time();
    delay(100);

    _state = STATE_READY;
    Serial.println("[session] Established, ready");
    return true;
}

bool MeizuMYVU::establish_ability_session() {
    char device_id_hex[16];
    {
        size_t mac_len = strlen(_config.own_mac_hex);
        for (size_t i = 0; i < mac_len / 2 && i < 6; i++) {
            char hex[3] = {_config.own_mac_hex[i*2], _config.own_mac_hex[i*2+1], 0};
            uint8_t b = (uint8_t)strtol(hex, nullptr, 16);
            snprintf(device_id_hex + i * 2, 3, "%02x", b);
        }
        device_id_hex[12] = 0;
    }

    char session_str[16];
    snprintf(session_str, sizeof(session_str), "%d",
             (int)((uint8_t)_config.own_mac_hex[10] << 8 |
                   (uint8_t)_config.own_mac_hex[11]));

    uint8_t auth_msg[2048];
    size_t auth_len = session_build_ability(auth_msg, sizeof(auth_msg),
                                             device_id_hex,
                                             _config.device_name,
                                             session_str);

    _external_ch.send(auth_msg, auth_len, PKG_COMMON_DATA, false);

    ChannelMessage reply;
    if (!_external_ch.recv(&reply, 6000)) {
        // Continue anyway
    }

    uint8_t success_msg[2048];
    size_t success_len = session_build_auth_success(success_msg, sizeof(success_msg),
                                                     device_id_hex,
                                                     _config.device_name,
                                                     session_str);

    _external_ch.send(success_msg, success_len, PKG_COMMON_DATA, false);
    return true;
}

bool MeizuMYVU::send_init_burst() {
    int count = app_init_burst_count();
    int sent = 0;

    for (int i = 0; i < count; i++) {
        const InitBurstMessage* msg = app_get_init_burst(i);
        if (!msg) continue;

        _external_ch.send(msg->data, msg->len, PKG_COMMON_DATA);
        sent++;

        uint32_t wait_until = millis() + 200;
        while (millis() < wait_until) {
            poll();
            delay(10);
        }
    }

    for (int i = 0; i < 50; i++) {
        poll();
        delay(20);
    }

    int32_t seq = app_get_relay_seq_out_id();
    _relay.out_id = seq;
    return true;
}

size_t MeizuMYVU::send_relay_frame(const uint8_t* msg_body, size_t msg_body_len) {
    uint8_t frame[1536];
    size_t frame_len = relay_data_frame(&_relay, frame, sizeof(frame),
                                         msg_body, msg_body_len);
    if (frame_len > 0) {
        _external_ch.send(frame, frame_len, PKG_COMMON_DATA);
    }
    return frame_len;
}

// ---- Features ----

bool MeizuMYVU::notify(const char* title, const char* content) {
    return notify(title, content, _app_name);
}

bool MeizuMYVU::notify(const char* title, const char* content, const char* appName) {
    if (_state < STATE_READY) {
        Serial.println("[notify] Not ready");
        return false;
    }

    struct timeval tv;
    gettimeofday(&tv, NULL);
    int64_t now_ms = (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;

    char id[64];
    snprintf(id, sizeof(id), "phone-esp32-%ld", (long)tv.tv_sec);

    char action_json[1024];
    snprintf(action_json, sizeof(action_json),
        "{\"action\":\"notification\",\"data\":{\"notificationAction\":\"SHOW_NOTIFICATION\",\"data\":[{"
        "\"appName\":\"%s\","
        "\"title\":\"%s\","
        "\"content\":\"%s\","
        "\"canReply\":false,"
        "\"type\":\"MSG_TYPE_NORMAL\","
        "\"id\":\"%s\","
        "\"packageName\":\"com.esp32.client\","
        "\"crateTime\":%lld,"
        "\"extra\":\"{}\""
        "}]}}",
        appName, title, content, id, (long long)now_ms);

    uint8_t st_msg[1024];
    size_t st_len = pb_string_field(st_msg, sizeof(st_msg), 2, "com.upuphone.star.launcher");
    st_len += pb_string_field(st_msg + st_len, sizeof(st_msg) - st_len, 3, "com.upuphone.star.launcher");
    st_len += pb_string_field(st_msg + st_len, sizeof(st_msg) - st_len, 4, action_json);
    _app_msg_id++;
    st_len += pb_varint(st_msg + st_len, sizeof(st_msg) - st_len, 6, _app_msg_id);

    uint8_t frame[1536];
    size_t frame_len = relay_data_frame(&_relay, frame, sizeof(frame),
                                         st_msg, st_len);

    _external_ch.send(frame, frame_len, PKG_COMMON_DATA);
    return true;
}

bool MeizuMYVU::syncTime() {
    if (_state < STATE_READY) return false;

    struct timeval tv;
    gettimeofday(&tv, NULL);
    int64_t now_ms = (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    long tz_offset = get_utc_offset_ms();

    char action_json[256];
    snprintf(action_json, sizeof(action_json),
        "{\"action\":\"SyncOffSetTime\",\"data\":{\"syncTimeData\":\"%lld\",\"timeZoneOffSet\":%ld}}",
        (long long)now_ms, tz_offset);

    uint8_t st_msg[512];
    size_t st_len = pb_string_field(st_msg, sizeof(st_msg), 2, "com.upuphone.star.launcher");
    st_len += pb_string_field(st_msg + st_len, sizeof(st_msg) - st_len, 3, "com.upuphone.star.launcher");
    st_len += pb_string_field(st_msg + st_len, sizeof(st_msg) - st_len, 4, action_json);
    _app_msg_id++;
    st_len += pb_varint(st_msg + st_len, sizeof(st_msg) - st_len, 6, _app_msg_id);

    uint8_t frame[1024];
    size_t frame_len = relay_data_frame(&_relay, frame, sizeof(frame), st_msg, st_len);
    _external_ch.send(frame, frame_len, PKG_COMMON_DATA);
    return true;
}

// ---- Heartbeat ----

static MeizuMYVU* s_heartbeat_client = nullptr;

void MeizuMYVU::heartbeat_callback(TimerHandle_t timer) {
    if (!s_heartbeat_client) return;
    MeizuMYVU* self = s_heartbeat_client;
    if (!self->_ble_client || !self->_ble_client->isConnected()) return;
    if (self->_urgent_char) {
        self->ble_write_char(self->_urgent_char, HEARTBEAT_DATA, sizeof(HEARTBEAT_DATA));
    }
}

void MeizuMYVU::start_heartbeat() {
    if (_heartbeat_timer) return;
    s_heartbeat_client = this;
    _heartbeat_timer = xTimerCreate("myvu_hb",
                                     pdMS_TO_TICKS(3000),
                                     pdTRUE,
                                     (void*)this,
                                     heartbeat_callback);
    if (_heartbeat_timer) {
        xTimerStart(_heartbeat_timer, 0);
    }
}

void MeizuMYVU::stop_heartbeat() {
    if (_heartbeat_timer) {
        xTimerStop(_heartbeat_timer, 0);
        xTimerDelete(_heartbeat_timer, 0);
        _heartbeat_timer = nullptr;
    }
    s_heartbeat_client = nullptr;
}

// ---- Poll ----

void MeizuMYVU::poll() {
    // Handle auto-reconnect
    if (!isConnected() && _auto_reconnect && _cached_mac.length() > 0) {
        try_auto_connect();
        return;
    }

    // Check for BLE disconnection
    if (_state >= STATE_CONNECTED && !isConnected()) {
        Serial.println("[conn] BLE connection lost");
        stop_heartbeat();
        _state = STATE_DISCONNECTED;
        return;
    }

    // Process incoming messages
    ChannelMessage msg;
    if (_external_ch.recv(&msg, 0)) {
        RelayMessage rm;
        if (relay_parse_frame(msg.data, msg.len, &rm)) {
            if (rm.msg_type == MSG_SEND_SUCCESS) {
                // ACK from glasses
            } else if (rm.msg_type == MSG_SEND) {
                if (rm.need_callback) {
                    uint8_t ack_buf[64];
                    size_t ack_len = relay_ack_frame(&rm, ack_buf, sizeof(ack_buf));
                    if (ack_len > 0) {
                        _external_ch.send(ack_buf, ack_len, PKG_COMMON_DATA);
                    }
                }
            }
        }
    }

    ChannelMessage int_msg;
    if (_internal_ch.recv(&int_msg, 0)) {
        LinkMessage lp;
        if (parse_link_protocol(int_msg.data, int_msg.len, &lp)) {
            if (lp.cmd == CMD_SPP_SERVER_UUID_SYNC) {
                char uuid[64];
                if (spp_uuid_from_sync(lp.data, lp.data_len, uuid, sizeof(uuid))) {
                    Serial.printf("[spp] UUID sync: %s\n", uuid);
                }
            } else if (lp.cmd == CMD_SPP_SERVER_REQUEST_CONNECT) {
                Serial.println("[spp] Glasses request relay connect");
            }
        }
    }
}

// ---- NVS / Auto-reconnect ----

void MeizuMYVU::save_mac(const String& mac) {
    _prefs.begin("myvu", false);
    _prefs.putString("glasses_mac", mac);
    _prefs.end();
    _cached_mac = mac;
}

void MeizuMYVU::load_mac() {
    _prefs.begin("myvu", true);
    _cached_mac = _prefs.getString("glasses_mac", "");
    _prefs.end();

    if (_cached_mac.length() > 0) {
        Serial.printf("[nvs] Found cached MAC: %s\n", _cached_mac.c_str());
        _auto_reconnect = true;
    }
}

void MeizuMYVU::try_auto_connect() {
    if (isConnected() || !_auto_reconnect || _cached_mac.length() == 0) return;
    if (millis() - _last_reconnect_attempt < RECONNECT_INTERVAL_MS) return;

    _last_reconnect_attempt = millis();
    Serial.printf("[auto] Attempting reconnect to %s...\n", _cached_mac.c_str());

    strncpy(_glasses_mac_str, _cached_mac.c_str(), sizeof(_glasses_mac_str) - 1);

    // Set own MAC
    String own_mac = BLEDevice::getAddress().toString().c_str();
    own_mac.toUpperCase();
    size_t j = 0;
    for (size_t i = 0; own_mac[i] && j < sizeof(_config.own_mac_hex) - 1; i++) {
        if (own_mac[i] != ':' && own_mac[i] != '-') {
            _config.own_mac_hex[j++] = own_mac[i];
        }
    }
    _config.own_mac_hex[j] = 0;

    if (do_connect(_glasses_mac_str)) {
        Serial.println("[auto] BLE connected, pairing...");

        PairTaskArg arg;
        arg.client = this;
        arg.result = false;

        if (!pair_task_stack) {
            pair_task_stack = (StackType_t*)heap_caps_malloc(16384 * sizeof(StackType_t),
                                                              MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        }

        if (!pair_task_stack) {
            disconnect();
            return;
        }

        TaskHandle_t taskHandle = xTaskCreateStaticPinnedToCore(
            pair_task, "pair_task", 16384, &arg, 5,
            pair_task_stack, &pair_task_buf, tskNO_AFFINITY
        );

        if (!taskHandle) {
            disconnect();
            return;
        }

        while (eTaskGetState(taskHandle) != eDeleted) {
            delay(10);
        }

        if (arg.result) {
            start_heartbeat();
            _auto_reconnect = true;
            Serial.printf("[auto] Reconnected to %s\n", _glasses_mac_str);
        } else {
            disconnect();
        }
    }
}

}  // namespace myvu
