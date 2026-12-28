// secrets.example.h
// Copy this file to "secrets.h" in the same folder and put your real values there.
// secrets.h is listed in .gitignore, so your real values never reach the repository.
#pragma once

// Trusted Wi-Fi network = phone 1 hotspot (WPA2, 2.4 GHz). The SSID is case-sensitive.
#define WIFI_SSID "MyTrustedHotspot"
#define WIFI_PASSWORD "change-me-wifi-password"

// Laptop that runs the backend, on the same hotspot: http://<laptop IPv4>:5000
// Plain http (not https) and no trailing slash.
#define BACKEND_BASE_URL "http://192.168.43.100:5000"

// Must be exactly the same value as "DeviceApi:ApiKey" in the backend user-secrets.
#define API_KEY "change-me-to-the-same-long-random-key"
