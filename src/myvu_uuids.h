#pragma once

#include <BLEUUID.h>

namespace myvu {

// Service UUID: 0x0BD1 (3025 decimal)
static const BLEUUID SERVICE_UUID((uint16_t)0x0BD1);

// "Air" glasses characteristics (model XGA010C / MYVU)
static const BLEUUID AIR_INTERNAL_UUID((uint16_t)0x2020);  // link/pairing channel
static const BLEUUID AIR_EXTERNAL_UUID((uint16_t)0x2021);  // app JSON channel
static const BLEUUID AIR_URGENT_UUID((uint16_t)0x2022);    // heartbeat

// Client Characteristic Configuration Descriptor
static const BLEUUID CCCD_UUID((uint16_t)0x2902);

// Heartbeat data written to urgent char every 3s (from BleRequestDispatcher)
static const uint8_t HEARTBEAT_DATA[] = {0x00, 0x00, 0x09, 0x10, 0x00};
static const size_t HEARTBEAT_DATA_LEN = 5;
static const uint32_t HEARTBEAT_INTERVAL_MS = 3000;

}  // namespace myvu
