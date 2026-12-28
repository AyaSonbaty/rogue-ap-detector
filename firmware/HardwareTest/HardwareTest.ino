// HardwareTest.ino
// Bring-up test 1 for the Rogue AP detector: LEDs, buzzer and Learn button.
//
// What you should see:
//   - The red, yellow and green LEDs light one after another (0.5 s each).
//   - While you hold the button, the buzzer sounds and Serial Monitor
//     (115200 baud) prints "Button: PRESSED"; on release it prints "Button: RELEASED".
//
// Uses the same pins as the full firmware.

constexpr uint8_t PIN_LED_RED = 25;
constexpr uint8_t PIN_LED_YELLOW = 26;
constexpr uint8_t PIN_LED_GREEN = 27;
constexpr uint8_t PIN_BUZZER = 33;  // drives the NPN transistor base through 1 kOhm
constexpr uint8_t PIN_BUTTON = 32;  // push button to GND, internal pull-up

constexpr uint32_t STEP_MS = 500;
constexpr uint32_t DEBOUNCE_MS = 50;
constexpr size_t LED_COUNT = 3;

const uint8_t LED_PINS[LED_COUNT] = {PIN_LED_RED, PIN_LED_YELLOW, PIN_LED_GREEN};
const char *const LED_NAMES[LED_COUNT] = {"RED (GPIO25)", "YELLOW (GPIO26)", "GREEN (GPIO27)"};

size_t currentLed = 0;
uint32_t lastStepAt = 0;
int lastRawButton = HIGH;
int stableButton = HIGH;
uint32_t buttonChangedAt = 0;

void showLed(size_t index) {
  for (size_t i = 0; i < LED_COUNT; i++) {
    digitalWrite(LED_PINS[i], i == index ? HIGH : LOW);
  }
  Serial.printf("LED on: %s\n", LED_NAMES[index]);
}

void setup() {
  Serial.begin(115200);
  for (size_t i = 0; i < LED_COUNT; i++) {
    pinMode(LED_PINS[i], OUTPUT);
    digitalWrite(LED_PINS[i], LOW);
  }
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_BUZZER, LOW);
  pinMode(PIN_BUTTON, INPUT_PULLUP);
  delay(300);

  Serial.println();
  Serial.println("Hardware test started");
  Serial.println("Hold the button: the buzzer must sound and \"Button: PRESSED\" must appear.");
  showLed(currentLed);
  lastStepAt = millis();
}

void loop() {
  const uint32_t now = millis();

  if (now - lastStepAt >= STEP_MS) {
    lastStepAt = now;
    currentLed = (currentLed + 1) % LED_COUNT;
    showLed(currentLed);
  }

  const int raw = digitalRead(PIN_BUTTON);
  if (raw != lastRawButton) {
    lastRawButton = raw;
    buttonChangedAt = now;
  } else if (raw != stableButton && now - buttonChangedAt >= DEBOUNCE_MS) {
    stableButton = raw;
    const bool pressed = (stableButton == LOW);
    digitalWrite(PIN_BUZZER, pressed ? HIGH : LOW);
    Serial.println(pressed ? "Button: PRESSED (buzzer ON)" : "Button: RELEASED (buzzer OFF)");
  }

  delay(5);
}
