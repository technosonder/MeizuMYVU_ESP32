# MeizuMYVU_ESP32

Arduino library for connecting ESP32-S3 to Meizu MYVU AR glasses via BLE.

## Features

- BLE connection and ECDH pairing with MYVU glasses
- Push notifications to the glasses display
- Time synchronization
- Automatic reconnection (on reboot and BLE drops)
- NVS credential caching (pair once, reconnect automatically)

## Requirements

- ESP32-S3 board (tested with N16R8)
- Arduino ESP32 core 3.3.7+ (NimBLE stack)
- Meizu MYVU AR glasses

## Installation

### Arduino IDE

1. Download or clone this repository
2. Copy the `MeizuMYVU_ESP32` folder to your Arduino libraries directory
3. Restart the Arduino IDE

### Arduino CLI

```bash
arduino-cli lib install --git-url https://github.com/technosonder/MeizuMYVU_ESP32.git
```

## Quick Start

```cpp
#include <MeizuMYVU_ESP32.h>

MeizuMYVU glasses;

void setup() {
    Serial.begin(115200);

    // Enable auto-reconnect (cached in NVS after first connection)
    glasses.setAutoReconnect(true);

    // Connect to glasses (includes pairing and session handshake)
    if (glasses.connect("2C:6F:4E:01:01:DA")) {
        Serial.println("Connected!");

        // Send a notification
        glasses.notify("Hello", "Message from ESP32");

        // Sync time
        glasses.syncTime();
    }
}

void loop() {
    glasses.poll();  // Required for auto-reconnect and message processing
}
```

## API Reference

### Configuration

| Method | Description |
|--------|-------------|
| `setAppName(name)` | Set the app name shown on glasses (default: "ESP32") |
| `setDeviceName(name)` | Set BLE device name (default: "MYVU Client") |
| `setAutoReconnect(enable)` | Enable/disable auto-reconnect on disconnect |

### Connection

| Method | Description |
|--------|-------------|
| `connect(mac)` | Connect to glasses by MAC address. Returns `true` on success. |
| `disconnect()` | Disconnect from glasses |
| `isConnected()` | Returns `true` if BLE connected |

### Features

| Method | Description |
|--------|-------------|
| `notify(title, content)` | Send notification with default app name |
| `notify(title, content, appName)` | Send notification with custom app name |
| `syncTime()` | Sync current time to glasses |

### Status

| Method | Description |
|--------|-------------|
| `getState()` | Returns connection state enum |
| `getGlassesInfo()` | Returns `GlassesInfo` struct with name, battery, bt_mac |
| `getCachedMac()` | Returns cached MAC address from NVS |

### Lifecycle

| Method | Description |
|--------|-------------|
| `poll()` | Must be called in `loop()`. Handles auto-reconnect and incoming messages. |

## Examples

See the [examples](examples/) directory:

- [BasicNotification](examples/BasicNotification/) - Simple notification example

## Finding Your Glasses MAC Address

Use the Arduino Serial Monitor and the ESP32's BLE scanning to find your glasses. The MAC address is also displayed in the MYVU companion app.

## Troubleshooting

### Connection fails

- Ensure the glasses are powered on and in pairing mode
- Check the MAC address is correct (format: `XX:XX:XX:XX:XX:XX`)
- Try moving the ESP32 closer to the glasses

### Notifications not showing

- Verify `poll()` is called in your `loop()`
- Check `isConnected()` returns `true`
- Ensure the glasses are not in sleep mode

### Auto-reconnect not working

- Call `setAutoReconnect(true)` before connecting
- The first connection must succeed to cache the MAC address

## License

MIT License
