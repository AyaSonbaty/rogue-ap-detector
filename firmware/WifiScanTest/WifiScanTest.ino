// WifiScanTest.ino
// Bring-up test 2 for the Rogue AP detector: Wi-Fi scan only (no connection, no secrets).
//
// Every 5 seconds it scans the 2.4 GHz band and prints, for every access point:
// SSID, BSSID, channel, encryption and RSSI to Serial Monitor (115200 baud).
// Use it to read the BSSID of phone 1's hotspot and to check that phone 2's
// hotspot with the same name shows up with a different BSSID.

#include <WiFi.h>

constexpr uint32_t SCAN_EVERY_MS = 5000;

const char *authModeName(uint8_t mode) {
  switch (static_cast<wifi_auth_mode_t>(mode)) {
    case WIFI_AUTH_OPEN:            return "OPEN";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA_PSK";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2_PSK";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA_WPA2_PSK";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2_ENTERPRISE";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3_PSK";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2_WPA3_PSK";
    case WIFI_AUTH_WAPI_PSK:        return "WAPI_PSK";
    case WIFI_AUTH_OWE:             return "OWE";
    default:                        return "OTHER";
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  Serial.println();
  Serial.println("Wi-Fi scan test started (ESP32 sees 2.4 GHz networks only)");
}

void loop() {
  Serial.println("Scanning...");
  const int16_t count = WiFi.scanNetworks();  // blocking scan, takes about 2-4 seconds

  if (count < 0) {
    Serial.printf("Scan failed (code %d)\n", static_cast<int>(count));
  } else if (count == 0) {
    Serial.println("No networks found");
  } else {
    Serial.printf("%d network(s) found:\n", static_cast<int>(count));
    Serial.println(" #  SSID                              BSSID              CH  ENCRYPTION       RSSI");
    for (int16_t i = 0; i < count; i++) {
      const wifi_ap_record_t *ap = static_cast<const wifi_ap_record_t *>(WiFi.getScanInfoByIndex(i));
      if (ap == nullptr) {
        continue;
      }
      Serial.printf(
        "%2d  %-32s  %02X:%02X:%02X:%02X:%02X:%02X  %2u  %-15s  %4d dBm\n", static_cast<int>(i + 1), reinterpret_cast<const char *>(ap->ssid),
        ap->bssid[0], ap->bssid[1], ap->bssid[2], ap->bssid[3], ap->bssid[4], ap->bssid[5], static_cast<unsigned>(ap->primary),
        authModeName(static_cast<uint8_t>(ap->authmode)), static_cast<int>(ap->rssi)
      );
    }
  }

  WiFi.scanDelete();
  Serial.println();
  delay(SCAN_EVERY_MS);
}
