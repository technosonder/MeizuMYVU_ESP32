/*
 * MeizuMYVU_ESP32 - Basic Notification Example
 *
 * Connects to Meizu MYVU AR glasses and sends a notification.
 * The glasses MAC address should be replaced with your own.
 *
 * Required hardware: ESP32-S3 with BLE
 * Required libraries: None beyond ESP32 Arduino core
 */

#include <MeizuMYVU_ESP32.h>

// Replace with your glasses' MAC address (found via scan or the MYVU app)
const char* GLASSES_MAC = "2C:6F:4E:01:01:DA";

MeizuMYVU glasses;

void setup() {
    Serial.begin(115200);
    delay(1000);

    Serial.println("MeizuMYVU_ESP32 - Basic Notification Example");

    // Optional: set the app name shown on the glasses
    // glasses.setDeviceName("My ESP32");

    // Enable auto-reconnect (reconnects on power cycle and BLE drops)
    // The glasses MAC is cached in NVS after first successful connection
    glasses.setAutoReconnect(true);

    // Connect to glasses (includes pairing and session handshake)
    if (glasses.connect(GLASSES_MAC)) {
        Serial.println("Connected to glasses!");

        // Send a notification
        glasses.notify("Hello", "This is a test notification from ESP32!");

        // Send with custom app name
        delay(1000);
        glasses.notify("Alert", "Temperature threshold exceeded", "Sensor App");

        // Sync time to glasses
        glasses.syncTime();
    } else {
        Serial.println("Failed to connect to glasses");
    }
}

void loop() {
    // Must call poll() to handle auto-reconnect and incoming messages
    glasses.poll();

    // Your application code here
    delay(10);
}
