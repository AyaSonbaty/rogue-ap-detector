// RogueApDetector.ino
// Rogue Access Point (Evil Twin) detector for a classic ESP32 (ESP32-WROOM-32, 2.4 GHz).
//
// The device learns one trusted Wi-Fi network (SSID, the BSSIDs of its access points,
// encryption and channel) and stores it in NVS flash. In monitor mode it scans every
// few seconds. An access point that uses the trusted SSID with a BSSID that was not
// learned is reported as "Suspicious AP (possible Evil Twin)": a BSSID mismatch is a
// strong indicator, not proof. A different encryption or channel is added as an extra
// reason. RSSI is recorded only.
//
// Defensive only: the device scans like any phone does. It sends no deauthentication
// frames and captures no packets.
//
// The decision and the local alarm (LEDs + buzzer) run on the ESP32 itself, so they
// keep working when Wi-Fi or the backend is down. Events are sent to the backend with
// a unique eventId that is reused on every retry.
//
// Board package : esp32 by Espressif Systems 3.3.13, board "ESP32 Dev Module"
// Library       : ArduinoJson 7.4.3 by Benoit Blanchon

#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <ArduinoJson.h>
#include <esp_mac.h>
#include <esp_random.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <string.h>

#if __has_include("secrets.h")
#include "secrets.h"
#else
#error "secrets.h not found: copy secrets.example.h to secrets.h in the same folder and fill in your values."
#endif

#if !defined(WIFI_SSID) || !defined(WIFI_PASSWORD) || !defined(BACKEND_BASE_URL) || !defined(API_KEY)
#error "secrets.h must define WIFI_SSID, WIFI_PASSWORD, BACKEND_BASE_URL and API_KEY."
#endif

static_assert(sizeof(WIFI_SSID) > 1 && sizeof(WIFI_SSID) <= 33, "WIFI_SSID must be 1 to 32 characters long.");
static_assert(sizeof(WIFI_PASSWORD) >= 9 && sizeof(WIFI_PASSWORD) <= 64, "WIFI_PASSWORD must be 8 to 63 characters long (WPA2).");
static_assert(sizeof(API_KEY) >= 17, "API_KEY must be at least 16 characters long.");

// ---------------------------------------------------------------------------
// Pins (all on the left header, present on the DOIT DevKit V1 and the DevKitC)
// ---------------------------------------------------------------------------
constexpr uint8_t PIN_LED_RED = 25;
constexpr uint8_t PIN_LED_YELLOW = 26;
constexpr uint8_t PIN_LED_GREEN = 27;
constexpr uint8_t PIN_BUZZER = 33;  // drives the NPN transistor base through 1 kOhm
constexpr uint8_t PIN_BUTTON = 32;  // push button to GND, internal pull-up

// ---------------------------------------------------------------------------
// Timing and limits
// ---------------------------------------------------------------------------
constexpr uint32_t SCAN_PERIOD_MS = 4000;          // a monitor scan starts every 4 s
constexpr uint32_t SCAN_GAP_MS = 1000;             // radio stays free at least 1 s after a scan (HTTP runs here)
constexpr uint32_t SCAN_MAX_MS_PER_CHANNEL = 300;  // active scan dwell time per channel
constexpr uint32_t SCAN_TIMEOUT_MS = 15000;        // a scan that never finishes is abandoned
constexpr uint32_t LEARN_SCAN_GAP_MS = 300;        // pause between the learn scans
constexpr uint32_t LEARN_TIMEOUT_MS = 60000;       // learning gives up after 60 s
constexpr uint8_t LEARN_SCAN_COUNT = 3;
constexpr uint8_t CLEAN_SCANS_TO_CLEAR = 2;        // ALERT -> SAFE only after 2 clean scans in a row

constexpr uint32_t WIFI_ATTEMPT_MS = 10000;  // one connection attempt may take up to 10 s
constexpr uint32_t WIFI_RETRY_MS = 10000;    // pause after a failed attempt (scans keep running)

constexpr uint32_t HEARTBEAT_PERIOD_MS = 10000;
constexpr uint32_t EVENT_RETRY_MS = 5000;
constexpr int32_t HTTP_CONNECT_TIMEOUT_MS = 1500;
constexpr uint16_t HTTP_RESPONSE_TIMEOUT_MS = 2500;

constexpr uint32_t BLINK_HALF_PERIOD_MS = 500;  // slow blink: 0.5 s on, 0.5 s off
constexpr uint32_t BUTTON_DEBOUNCE_MS = 50;

constexpr uint8_t MAX_LEARNED_APS = 8;
constexpr uint8_t MAX_PENDING_EVENTS = 8;
constexpr uint8_t MAX_REASONS = 3;
constexpr size_t REASON_LEN = 96;

constexpr uint32_t PROFILE_MAGIC = 0x52415044;  // "RAPD"
constexpr uint16_t PROFILE_VERSION = 1;
const char *const NVS_NAMESPACE = "rogueap";
const char *const NVS_KEY_PROFILE = "profile";

constexpr int HTTP_BAD_URL = -100;  // HTTPClient could not parse BACKEND_BASE_URL

// ---------------------------------------------------------------------------
// Types (declared before any function)
// ---------------------------------------------------------------------------
enum class DeviceState : uint8_t { NotLearned, Learning, Safe, TrustedNotSeen, Alert };
enum class LinkState : uint8_t { Idle, Connecting, Connected };

struct LearnedAp {
  uint8_t bssid[6];
  uint8_t channel;
  uint8_t authMode;  // wifi_auth_mode_t stored as one byte
};

struct TrustedProfile {
  uint32_t magic;
  uint16_t version;
  uint8_t count;
  char ssid[33];
  LearnedAp aps[MAX_LEARNED_APS];
};

struct Sighting {
  uint8_t bssid[6];
  uint8_t channel;
  uint8_t authMode;
  int8_t rssi;
};

struct PendingEvent {
  char eventId[37];   // UUID v4, reused on every retry
  char state[8];      // "ALERT" or "CLEARED"
  char bssid[18];     // "AA:BB:CC:DD:EE:FF"
  char encryption[20];
  uint8_t channel;
  int8_t rssi;
  uint8_t reasonCount;
  char reasons[MAX_REASONS][REASON_LEN];
};

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------
DeviceState currentState = DeviceState::NotLearned;
TrustedProfile trustedProfile = {};
bool hasProfile = false;
char deviceId[20] = {0};

// Learning
TrustedProfile learnBuffer = {};
uint8_t learnScansDone = 0;
uint32_t learnStartedAt = 0;

// Monitoring
uint8_t cleanScanCount = 0;
Sighting alertSuspect = {};  // the AP that raised the current ALERT (reused in the CLEARED event)

// Scanning
bool scanRunning = false;
bool scanForLearning = false;
uint32_t scanStartedAt = 0;
uint32_t lastScanStartedAt = 0;
uint32_t lastScanFinishedAt = 0;

// Wi-Fi link
LinkState wifiLink = LinkState::Idle;
uint32_t linkAttemptStartedAt = 0;
uint32_t nextLinkAttemptAt = 0;
uint8_t pinIndex = 0;

// Reporting
PendingEvent pendingEvents[MAX_PENDING_EVENTS];
uint8_t pendingHead = 0;
uint8_t pendingCount = 0;
uint32_t nextEventAttemptAt = 0;
bool heartbeatDue = true;
uint32_t lastHeartbeatAt = 0;

// Button
int buttonLastRaw = HIGH;
int buttonStable = HIGH;
uint32_t buttonChangedAt = 0;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
const char *stateName(DeviceState state) {
  switch (state) {
    case DeviceState::NotLearned:     return "NOT_LEARNED";
    case DeviceState::Learning:       return "LEARNING";
    case DeviceState::Safe:           return "SAFE";
    case DeviceState::TrustedNotSeen: return "TRUSTED_NOT_SEEN";
    case DeviceState::Alert:          return "ALERT";
  }
  return "UNKNOWN";
}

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

void formatBssid(const uint8_t *bssid, char *out, size_t outLen) {
  snprintf(out, outLen, "%02X:%02X:%02X:%02X:%02X:%02X", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
}

void makeEventId(char *out, size_t outLen) {
  uint8_t b[16];
  esp_fill_random(b, sizeof(b));
  b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);  // UUID version 4
  b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);  // RFC 4122 variant
  snprintf(
    out, outLen, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
    b[11], b[12], b[13], b[14], b[15]
  );
}

bool sameBssid(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

bool isTrustedSsid(const wifi_ap_record_t *ap) {
  // Exact, case-sensitive comparison of the SSID bytes.
  return strncmp(reinterpret_cast<const char *>(ap->ssid), WIFI_SSID, sizeof(ap->ssid)) == 0;
}

bool isLearnedBssid(const uint8_t *bssid) {
  if (!hasProfile) {
    return false;
  }
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    if (sameBssid(trustedProfile.aps[i].bssid, bssid)) {
      return true;
    }
  }
  return false;
}

bool profileHasAuthMode(uint8_t authMode) {
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    if (trustedProfile.aps[i].authMode == authMode) {
      return true;
    }
  }
  return false;
}

bool profileHasChannel(uint8_t channel) {
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    if (trustedProfile.aps[i].channel == channel) {
      return true;
    }
  }
  return false;
}

// Writes the distinct learned encryption types, for example "WPA2_PSK" or "WPA2_PSK/WPA3_PSK".
void listLearnedAuthModes(char *out, size_t outLen) {
  out[0] = '\0';
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    bool alreadyListed = false;
    for (uint8_t j = 0; j < i; j++) {
      if (trustedProfile.aps[j].authMode == trustedProfile.aps[i].authMode) {
        alreadyListed = true;
        break;
      }
    }
    const size_t used = strlen(out);
    if (!alreadyListed && used + 1 < outLen) {
      snprintf(out + used, outLen - used, "%s%s", used > 0 ? "/" : "", authModeName(trustedProfile.aps[i].authMode));
    }
  }
}

// Writes the distinct learned channels, for example "6" or "1/6".
void listLearnedChannels(char *out, size_t outLen) {
  out[0] = '\0';
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    bool alreadyListed = false;
    for (uint8_t j = 0; j < i; j++) {
      if (trustedProfile.aps[j].channel == trustedProfile.aps[i].channel) {
        alreadyListed = true;
        break;
      }
    }
    const size_t used = strlen(out);
    if (!alreadyListed && used + 1 < outLen) {
      snprintf(out + used, outLen - used, "%s%u", used > 0 ? "/" : "", static_cast<unsigned>(trustedProfile.aps[i].channel));
    }
  }
}

void printProfile() {
  Serial.printf("[PROFILE] Trusted SSID \"%s\" with %u learned BSSID(s):\n", trustedProfile.ssid, static_cast<unsigned>(trustedProfile.count));
  for (uint8_t i = 0; i < trustedProfile.count; i++) {
    char bssidText[18];
    formatBssid(trustedProfile.aps[i].bssid, bssidText, sizeof(bssidText));
    Serial.printf(
      "[PROFILE]   %s  channel %u  %s\n", bssidText, static_cast<unsigned>(trustedProfile.aps[i].channel), authModeName(trustedProfile.aps[i].authMode)
    );
  }
}

// ---------------------------------------------------------------------------
// Trusted profile in NVS flash
// ---------------------------------------------------------------------------
bool loadProfile() {
  Preferences prefs;
  if (!prefs.begin(NVS_NAMESPACE, false)) {
    Serial.println("[PROFILE] Could not open NVS");
    return false;
  }
  bool ok = false;
  if (prefs.isKey(NVS_KEY_PROFILE) && prefs.getBytesLength(NVS_KEY_PROFILE) == sizeof(TrustedProfile)) {
    TrustedProfile loaded = {};
    if (prefs.getBytes(NVS_KEY_PROFILE, &loaded, sizeof(loaded)) == sizeof(loaded)) {
      loaded.ssid[sizeof(loaded.ssid) - 1] = '\0';
      const bool valid = loaded.magic == PROFILE_MAGIC && loaded.version == PROFILE_VERSION && loaded.count >= 1 && loaded.count <= MAX_LEARNED_APS;
      if (valid && strcmp(loaded.ssid, WIFI_SSID) == 0) {
        trustedProfile = loaded;
        ok = true;
      } else if (valid) {
        Serial.printf("[PROFILE] Stored profile is for \"%s\", not \"%s\": ignored\n", loaded.ssid, WIFI_SSID);
      }
    }
  }
  prefs.end();
  return ok;
}

bool saveProfile(const TrustedProfile &profile) {
  Preferences prefs;
  if (!prefs.begin(NVS_NAMESPACE, false)) {
    return false;
  }
  const size_t written = prefs.putBytes(NVS_KEY_PROFILE, &profile, sizeof(profile));
  prefs.end();
  return written == sizeof(profile);
}

// ---------------------------------------------------------------------------
// LEDs, buzzer and state
// ---------------------------------------------------------------------------
void setOutputs(bool red, bool yellow, bool green, bool buzzer) {
  digitalWrite(PIN_LED_RED, red ? HIGH : LOW);
  digitalWrite(PIN_LED_YELLOW, yellow ? HIGH : LOW);
  digitalWrite(PIN_LED_GREEN, green ? HIGH : LOW);
  digitalWrite(PIN_BUZZER, buzzer ? HIGH : LOW);
}

void updateIndicators(uint32_t now) {
  const bool blinkOn = ((now / BLINK_HALF_PERIOD_MS) % 2U) == 0U;
  switch (currentState) {
    case DeviceState::NotLearned:     setOutputs(false, blinkOn, false, false); break;  // yellow, slow blink
    case DeviceState::Learning:       setOutputs(false, true, false, false); break;     // yellow, solid
    case DeviceState::Safe:           setOutputs(false, false, true, false); break;     // green, solid
    case DeviceState::TrustedNotSeen: setOutputs(false, false, blinkOn, false); break;  // green, slow blink
    case DeviceState::Alert:          setOutputs(true, false, false, true); break;      // red, solid + buzzer
  }
}

void setState(DeviceState next) {
  if (next == currentState) {
    return;
  }
  Serial.printf("[STATE] %s -> %s\n", stateName(currentState), stateName(next));
  currentState = next;
  heartbeatDue = true;  // report the new state right away
  updateIndicators(millis());
}

// ---------------------------------------------------------------------------
// Event queue (ALERT / CLEARED), kept until the backend confirms it
// ---------------------------------------------------------------------------
void queueEvent(const PendingEvent &event) {
  if (pendingCount == MAX_PENDING_EVENTS) {
    Serial.printf("[EVENT] Queue full, dropping oldest %s %s\n", pendingEvents[pendingHead].state, pendingEvents[pendingHead].eventId);
    pendingHead = static_cast<uint8_t>((pendingHead + 1) % MAX_PENDING_EVENTS);
    pendingCount--;
  }
  const uint8_t slot = static_cast<uint8_t>((pendingHead + pendingCount) % MAX_PENDING_EVENTS);
  pendingEvents[slot] = event;
  pendingCount++;
  nextEventAttemptAt = millis();
  Serial.printf("[EVENT] Queued %s %s\n", event.state, event.eventId);
}

void dropHeadEvent() {
  if (pendingCount == 0) {
    return;
  }
  pendingHead = static_cast<uint8_t>((pendingHead + 1) % MAX_PENDING_EVENTS);
  pendingCount--;
}

void fillEvent(PendingEvent &event, const char *eventState, const Sighting &suspect) {
  memset(&event, 0, sizeof(event));
  makeEventId(event.eventId, sizeof(event.eventId));
  snprintf(event.state, sizeof(event.state), "%s", eventState);
  formatBssid(suspect.bssid, event.bssid, sizeof(event.bssid));
  snprintf(event.encryption, sizeof(event.encryption), "%s", authModeName(suspect.authMode));
  event.channel = suspect.channel;
  event.rssi = suspect.rssi;
}

void addReason(PendingEvent &event, const char *text) {
  if (event.reasonCount >= MAX_REASONS) {
    return;
  }
  snprintf(event.reasons[event.reasonCount], REASON_LEN, "%s", text);
  event.reasonCount++;
}

void buildAlertEvent(PendingEvent &event, const Sighting &suspect) {
  fillEvent(event, "ALERT", suspect);
  addReason(event, "UNKNOWN_BSSID");

  if (!profileHasAuthMode(suspect.authMode)) {
    char learned[40];
    listLearnedAuthModes(learned, sizeof(learned));
    char text[REASON_LEN];
    snprintf(text, sizeof(text), "ENCRYPTION_MISMATCH: seen %s, learned %s", authModeName(suspect.authMode), learned);
    addReason(event, text);
  }
  if (!profileHasChannel(suspect.channel)) {
    char learned[40];
    listLearnedChannels(learned, sizeof(learned));
    char text[REASON_LEN];
    snprintf(text, sizeof(text), "CHANNEL_MISMATCH: seen %u, learned %s", static_cast<unsigned>(suspect.channel), learned);
    addReason(event, text);
  }
}

// ---------------------------------------------------------------------------
// HTTP reporting
// ---------------------------------------------------------------------------
String describeHttpCode(int code) {
  if (code == HTTP_BAD_URL) {
    return "invalid BACKEND_BASE_URL";
  }
  if (code < 0) {
    return HTTPClient::errorToString(code);
  }
  return "HTTP " + String(code);
}

bool isRetryable(int code) {
  // Network errors, a wrong API key (can be fixed on the backend) and server errors are retried.
  // Other 4xx answers mean the payload itself was refused, so retrying would never succeed.
  return code < 0 || code == 401 || code == 403 || code == 408 || code == 429 || code >= 500;
}

int postJson(const char *path, const String &body) {
  WiFiClient client;
  HTTPClient http;
  const String url = String(BACKEND_BASE_URL) + path;
  if (!http.begin(client, url)) {
    return HTTP_BAD_URL;
  }
  http.setReuse(false);
  http.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
  http.setTimeout(HTTP_RESPONSE_TIMEOUT_MS);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-Api-Key", API_KEY);
  const int code = http.POST(body);
  http.end();
  return code;
}

void sendHeadEvent(uint32_t now) {
  const PendingEvent &event = pendingEvents[pendingHead];

  JsonDocument doc;
  doc["eventId"] = event.eventId;
  doc["deviceId"] = deviceId;
  doc["state"] = event.state;
  doc["ssid"] = WIFI_SSID;
  doc["suspectBssid"] = event.bssid;
  doc["encryption"] = event.encryption;
  doc["channel"] = static_cast<int>(event.channel);
  doc["rssi"] = static_cast<int>(event.rssi);
  JsonArray reasons = doc["reasons"].to<JsonArray>();
  for (uint8_t i = 0; i < event.reasonCount; i++) {
    reasons.add(event.reasons[i]);
  }
  String body;
  serializeJson(doc, body);

  const int code = postJson("/api/alerts", body);
  if (code >= 200 && code < 300) {
    Serial.printf("[HTTP] %s %s delivered (HTTP %d)\n", event.state, event.eventId, code);
    dropHeadEvent();
    nextEventAttemptAt = now;
  } else if (isRetryable(code)) {
    Serial.printf(
      "[HTTP] %s %s not delivered (%s), retry in %lu s with the same eventId\n", event.state, event.eventId, describeHttpCode(code).c_str(),
      static_cast<unsigned long>(EVENT_RETRY_MS / 1000)
    );
    nextEventAttemptAt = millis() + EVENT_RETRY_MS;
  } else {
    Serial.printf("[HTTP] %s %s refused by the backend (%s), dropped\n", event.state, event.eventId, describeHttpCode(code).c_str());
    dropHeadEvent();
  }
}

void sendHeartbeat(uint32_t now) {
  heartbeatDue = false;
  lastHeartbeatAt = now;

  JsonDocument doc;
  doc["deviceId"] = deviceId;
  doc["state"] = stateName(currentState);
  doc["trustedSsid"] = WIFI_SSID;
  doc["uptimeSeconds"] = static_cast<uint32_t>(esp_timer_get_time() / 1000000LL);
  String body;
  serializeJson(doc, body);

  const int code = postJson("/api/heartbeat", body);
  Serial.printf("[HTTP] Heartbeat %s -> %s\n", stateName(currentState), describeHttpCode(code).c_str());
}

void serviceNetwork(uint32_t now) {
  // HTTP only when connected and never during a scan (a scan takes the radio off-channel).
  if (wifiLink != LinkState::Connected || scanRunning || currentState == DeviceState::Learning) {
    return;
  }
  if (pendingCount > 0 && static_cast<int32_t>(now - nextEventAttemptAt) >= 0) {
    sendHeadEvent(now);
    return;  // at most one request per loop, so scans and the button stay responsive
  }
  if (heartbeatDue || now - lastHeartbeatAt >= HEARTBEAT_PERIOD_MS) {
    sendHeartbeat(now);
  }
}

// ---------------------------------------------------------------------------
// Wi-Fi connection (pinned to a learned BSSID once a profile exists)
// ---------------------------------------------------------------------------
void startLinkAttempt(uint32_t now) {
  if (hasProfile) {
    const LearnedAp &ap = trustedProfile.aps[pinIndex % trustedProfile.count];
    pinIndex++;
    char bssidText[18];
    formatBssid(ap.bssid, bssidText, sizeof(bssidText));
    Serial.printf("[WIFI] Connecting to \"%s\", pinned to learned BSSID %s\n", WIFI_SSID, bssidText);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD, 0, ap.bssid, true);
  } else {
    Serial.printf("[WIFI] Connecting to \"%s\" (not learned yet: any BSSID, WPA2 or better)\n", WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  }
  wifiLink = LinkState::Connecting;
  linkAttemptStartedAt = now;
}

void serviceWifi(uint32_t now) {
  const bool connected = (WiFi.status() == WL_CONNECTED);
  switch (wifiLink) {
    case LinkState::Connected:
      if (!connected) {
        Serial.println("[WIFI] Connection lost");
        wifiLink = LinkState::Idle;
        nextLinkAttemptAt = now;  // try again as soon as the radio is free
      }
      break;

    case LinkState::Connecting:
      if (connected) {
        wifiLink = LinkState::Connected;
        Serial.printf(
          "[WIFI] Connected: IP %s, BSSID %s, channel %ld\n", WiFi.localIP().toString().c_str(), WiFi.BSSIDstr().c_str(), static_cast<long>(WiFi.channel())
        );
        heartbeatDue = true;
      } else if (now - linkAttemptStartedAt >= WIFI_ATTEMPT_MS) {
        Serial.printf("[WIFI] Not connected, next attempt in %lu s (scanning continues meanwhile)\n", static_cast<unsigned long>(WIFI_RETRY_MS / 1000));
        WiFi.disconnect();  // stops the attempt so the radio is free for scans
        wifiLink = LinkState::Idle;
        nextLinkAttemptAt = now + WIFI_RETRY_MS;
      }
      break;

    case LinkState::Idle:
      if (!scanRunning && currentState != DeviceState::Learning && static_cast<int32_t>(now - nextLinkAttemptAt) >= 0) {
        startLinkAttempt(now);
      }
      break;
  }
}

// ---------------------------------------------------------------------------
// Learn mode
// ---------------------------------------------------------------------------
void startLearning(uint32_t now) {
  memset(&learnBuffer, 0, sizeof(learnBuffer));
  learnBuffer.magic = PROFILE_MAGIC;
  learnBuffer.version = PROFILE_VERSION;
  snprintf(learnBuffer.ssid, sizeof(learnBuffer.ssid), "%s", WIFI_SSID);
  learnScansDone = 0;
  learnStartedAt = now;
  Serial.printf("[LEARN] Learning \"%s\" with %u scans. Only the real hotspot must be on now.\n", WIFI_SSID, static_cast<unsigned>(LEARN_SCAN_COUNT));
  setState(DeviceState::Learning);
}

void finishLearning() {
  const DeviceState fallback = hasProfile ? DeviceState::TrustedNotSeen : DeviceState::NotLearned;
  if (learnBuffer.count == 0) {
    Serial.printf("[LEARN] Failed: \"%s\" was not seen in any learn scan. Old profile kept.\n", WIFI_SSID);
    setState(fallback);
    return;
  }
  if (!saveProfile(learnBuffer)) {
    Serial.println("[LEARN] Failed: could not write the profile to flash. Old profile kept.");
    setState(fallback);
    return;
  }

  trustedProfile = learnBuffer;
  hasProfile = true;
  cleanScanCount = 0;
  Serial.println("[LEARN] Profile saved (old profile replaced)");
  printProfile();
  setState(DeviceState::Safe);

  // From now on the connection must use a learned BSSID.
  if (wifiLink == LinkState::Connected) {
    uint8_t current[6] = {0};
    WiFi.BSSID(current);
    if (!isLearnedBssid(current)) {
      Serial.println("[WIFI] Connected access point is not in the new profile, reconnecting to a learned BSSID");
      WiFi.disconnect();
      wifiLink = LinkState::Idle;
      nextLinkAttemptAt = millis();
    }
  }
}

void handleLearnResults(int16_t count) {
  uint8_t matches = 0;
  for (int16_t i = 0; i < count; i++) {
    const wifi_ap_record_t *ap = static_cast<const wifi_ap_record_t *>(WiFi.getScanInfoByIndex(i));
    if (ap == nullptr || !isTrustedSsid(ap)) {
      continue;
    }
    matches++;
    bool known = false;
    for (uint8_t j = 0; j < learnBuffer.count; j++) {
      if (sameBssid(learnBuffer.aps[j].bssid, ap->bssid)) {
        known = true;
        break;
      }
    }
    if (!known && learnBuffer.count < MAX_LEARNED_APS) {
      LearnedAp &entry = learnBuffer.aps[learnBuffer.count];
      memcpy(entry.bssid, ap->bssid, sizeof(entry.bssid));
      entry.channel = ap->primary;
      entry.authMode = static_cast<uint8_t>(ap->authmode);
      learnBuffer.count++;
    }
  }
  learnScansDone++;
  Serial.printf(
    "[LEARN] Scan %u/%u: %u access point(s) named \"%s\", %u BSSID(s) collected\n", static_cast<unsigned>(learnScansDone),
    static_cast<unsigned>(LEARN_SCAN_COUNT), static_cast<unsigned>(matches), WIFI_SSID, static_cast<unsigned>(learnBuffer.count)
  );
  if (learnScansDone >= LEARN_SCAN_COUNT) {
    finishLearning();
  }
}

// ---------------------------------------------------------------------------
// Monitor mode
// ---------------------------------------------------------------------------
void handleMonitorResults(int16_t count) {
  bool trustedSeen = false;
  uint8_t suspectCount = 0;
  Sighting strongest = {};

  for (int16_t i = 0; i < count; i++) {
    const wifi_ap_record_t *ap = static_cast<const wifi_ap_record_t *>(WiFi.getScanInfoByIndex(i));
    if (ap == nullptr || !isTrustedSsid(ap)) {
      continue;
    }
    if (isLearnedBssid(ap->bssid)) {
      trustedSeen = true;
      continue;
    }
    // Same SSID, BSSID never learned: suspicious. Keep the strongest one for the report.
    if (suspectCount == 0 || ap->rssi > strongest.rssi) {
      memcpy(strongest.bssid, ap->bssid, sizeof(strongest.bssid));
      strongest.channel = ap->primary;
      strongest.authMode = static_cast<uint8_t>(ap->authmode);
      strongest.rssi = ap->rssi;
    }
    suspectCount++;
  }

  if (suspectCount > 0) {
    char bssidText[18];
    formatBssid(strongest.bssid, bssidText, sizeof(bssidText));
    Serial.printf(
      "[SCAN] Suspicious AP (possible Evil Twin): %u unknown BSSID(s), strongest %s channel %u %s %d dBm\n", static_cast<unsigned>(suspectCount), bssidText,
      static_cast<unsigned>(strongest.channel), authModeName(strongest.authMode), static_cast<int>(strongest.rssi)
    );
    cleanScanCount = 0;
    if (currentState != DeviceState::Alert) {
      PendingEvent event;
      buildAlertEvent(event, strongest);
      for (uint8_t i = 0; i < event.reasonCount; i++) {
        Serial.printf("[SCAN]   reason: %s\n", event.reasons[i]);
      }
      alertSuspect = strongest;
      setState(DeviceState::Alert);
      queueEvent(event);
    }
    return;
  }

  if (currentState == DeviceState::Alert) {
    cleanScanCount++;
    Serial.printf("[SCAN] Clean scan %u/%u while in ALERT\n", static_cast<unsigned>(cleanScanCount), static_cast<unsigned>(CLEAN_SCANS_TO_CLEAR));
    if (cleanScanCount < CLEAN_SCANS_TO_CLEAR) {
      return;
    }
    PendingEvent event;
    fillEvent(event, "CLEARED", alertSuspect);
    char text[REASON_LEN];
    snprintf(text, sizeof(text), "NOT_SEEN_IN_%u_CONSECUTIVE_SCANS", static_cast<unsigned>(CLEAN_SCANS_TO_CLEAR));
    addReason(event, text);
    cleanScanCount = 0;
    setState(trustedSeen ? DeviceState::Safe : DeviceState::TrustedNotSeen);
    queueEvent(event);
    return;
  }

  Serial.printf("[SCAN] %s, no suspicious AP\n", trustedSeen ? "Trusted AP seen" : "Trusted AP NOT seen");
  setState(trustedSeen ? DeviceState::Safe : DeviceState::TrustedNotSeen);
}

void serviceScan(uint32_t now) {
  if (scanRunning) {
    const int16_t result = WiFi.scanComplete();
    if (result == WIFI_SCAN_RUNNING) {
      if (now - scanStartedAt >= SCAN_TIMEOUT_MS) {
        Serial.println("[SCAN] Scan did not finish, abandoning it");
        esp_wifi_scan_stop();
        WiFi.scanDelete();
        scanRunning = false;
        lastScanFinishedAt = now;
      }
      return;
    }
    scanRunning = false;
    lastScanFinishedAt = now;
    if (result < 0) {
      Serial.printf("[SCAN] Scan failed (%d), will retry\n", static_cast<int>(result));
      WiFi.scanDelete();
      return;
    }
    if (scanForLearning) {
      if (currentState == DeviceState::Learning) {
        handleLearnResults(result);
      }
    } else if (currentState != DeviceState::Learning && currentState != DeviceState::NotLearned) {
      handleMonitorResults(result);
    }
    WiFi.scanDelete();
    return;
  }

  if (currentState == DeviceState::Learning && now - learnStartedAt >= LEARN_TIMEOUT_MS) {
    Serial.println("[LEARN] Timed out");
    finishLearning();
    return;
  }
  if (currentState == DeviceState::NotLearned) {
    return;  // nothing to compare against yet
  }
  if (wifiLink == LinkState::Connecting) {
    return;  // the radio is busy joining the access point
  }

  const bool learning = (currentState == DeviceState::Learning);
  if (learning) {
    if (now - lastScanFinishedAt < LEARN_SCAN_GAP_MS) {
      return;
    }
  } else if (now - lastScanStartedAt < SCAN_PERIOD_MS || now - lastScanFinishedAt < SCAN_GAP_MS) {
    return;
  }

  // Asynchronous active scan of all channels, results filtered to the trusted SSID.
  const int16_t started = WiFi.scanNetworks(true, false, false, SCAN_MAX_MS_PER_CHANNEL, 0, WIFI_SSID, nullptr);
  lastScanStartedAt = now;
  if (started == WIFI_SCAN_RUNNING) {
    scanRunning = true;
    scanForLearning = learning;
    scanStartedAt = now;
  } else {
    lastScanFinishedAt = now;
    Serial.printf("[SCAN] Could not start a scan (%d), will retry\n", static_cast<int>(started));
  }
}

// ---------------------------------------------------------------------------
// Learn button (debounced, active LOW)
// ---------------------------------------------------------------------------
bool buttonPressed(uint32_t now) {
  const int raw = digitalRead(PIN_BUTTON);
  if (raw != buttonLastRaw) {
    buttonLastRaw = raw;
    buttonChangedAt = now;
    return false;
  }
  if (raw != buttonStable && now - buttonChangedAt >= BUTTON_DEBOUNCE_MS) {
    buttonStable = raw;
    return raw == LOW;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Arduino entry points
// ---------------------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_LED_YELLOW, OUTPUT);
  pinMode(PIN_LED_GREEN, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  setOutputs(false, false, false, false);
  pinMode(PIN_BUTTON, INPUT_PULLUP);
  delay(300);

  Serial.println();
  Serial.println("[BOOT] Rogue AP (Evil Twin) detector starting");
  if (strncmp(BACKEND_BASE_URL, "http://", 7) != 0) {
    Serial.println("[BOOT] WARNING: BACKEND_BASE_URL must start with http:// - reporting will fail");
  }

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(false);  // reconnection is handled in serviceWifi()
  WiFi.setSleep(false);
  WiFi.setMinSecurity(WIFI_AUTH_WPA2_PSK);  // never join an open or WEP network

  uint8_t mac[6] = {0};
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(deviceId, sizeof(deviceId), "esp32-%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

  Serial.printf("[BOOT] Device ID: %s\n", deviceId);
  Serial.printf("[BOOT] Trusted SSID: \"%s\"\n", WIFI_SSID);
  Serial.printf("[BOOT] Backend: %s\n", BACKEND_BASE_URL);

  hasProfile = loadProfile();
  if (hasProfile) {
    printProfile();
    currentState = DeviceState::TrustedNotSeen;  // nothing verified until the first scan
  } else {
    Serial.println("[PROFILE] No trusted profile stored: press the button to learn");
    currentState = DeviceState::NotLearned;
  }
  Serial.printf("[STATE] %s\n", stateName(currentState));
  updateIndicators(millis());
}

void loop() {
  const uint32_t now = millis();

  if (buttonPressed(now)) {
    if (currentState == DeviceState::Learning) {
      Serial.println("[BUTTON] Already learning");
    } else {
      Serial.println("[BUTTON] Learn requested");
      startLearning(now);
    }
  }

  serviceWifi(now);
  serviceScan(millis());
  updateIndicators(millis());
  serviceNetwork(millis());
  delay(10);
}
