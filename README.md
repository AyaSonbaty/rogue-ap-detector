# Rogue AP (Evil Twin) Detector

An ESP32 device that learns a trusted Wi-Fi network and raises an alarm when another access point appears with the same name. Alerts are shown on the device (LED and buzzer), on a live web dashboard, and in Telegram.

## How it works

1. Press the button. The ESP32 learns the trusted network (SSID, BSSID, encryption and channel).
2. It scans the 2.4 GHz band every few seconds.
3. If the same SSID appears with an unknown BSSID, the red LED and the buzzer turn on.
4. The event is sent to the ASP.NET Core API, stored in SQL Server, shown on the dashboard and sent to Telegram.
5. The alarm clears after two clean scans.

![Architecture](docs/images/architecture.png)

## Built with

- **Device:** ESP32 DevKit V1, Arduino C++, ArduinoJson
- **Backend:** ASP.NET Core Minimal API (.NET 10), EF Core, SQL Server LocalDB
- **Dashboard:** HTML, CSS, JavaScript

## Project structure

```
firmware/
  RogueApDetector/    main firmware
  HardwareTest/       LED, button and buzzer test
  WifiScanTest/       Wi-Fi scan test
backend/
  RogueApDetector.Api/    API, database, Telegram and dashboard (wwwroot)
docs/images/          pictures used in this file
```

## Wiring

| ESP32 pin | Connection |
|---|---|
| GPIO25 | 220 Ω → red LED → GND |
| GPIO26 | 220 Ω → yellow LED → GND |
| GPIO27 | 220 Ω → green LED → GND |
| GPIO32 | Button → GND |
| GPIO33 | 1 kΩ → 2N2222 base (buzzer) |
| VIN (5 V) | Buzzer +; buzzer − → 2N2222 collector |
| GND | LEDs, button and 2N2222 emitter |

On our breadboard the buzzer resistor is connected to GPIO25, because the red LED and the buzzer always turn on together.

![Circuit](docs/images/circuit.png)

## Run it

You need the .NET 10 SDK, SQL Server Express LocalDB, and Arduino IDE with **esp32 by Espressif 3.3.13** and **ArduinoJson 7.4.3**. The laptop and the ESP32 must be on the same 2.4 GHz WPA2 network.

**1. Backend**

```powershell
cd backend/RogueApDetector.Api
dotnet user-secrets set "DeviceApi:ApiKey" "<a random key, 16+ characters>"
dotnet run --urls "http://0.0.0.0:5000"
```

Open http://localhost:5000. The database is created on the first run. Allow TCP port 5000 in Windows Firewall for private networks.

Telegram is optional. Set these before starting the backend:

```powershell
dotnet user-secrets set "Telegram:BotToken" "<bot token>"
dotnet user-secrets set "Telegram:ChatId" "<chat id>"
```

**2. Firmware**

1. In `firmware/RogueApDetector`, copy `secrets.example.h` to `secrets.h`.
2. Fill in the Wi-Fi name and password, the laptop address and the same API key.
3. Select **ESP32 Dev Module** and upload `RogueApDetector.ino`.
4. With only the real access point on, press the button and wait for the green LED.

## LED states

| LED | Meaning |
|---|---|
| Yellow, blinking | No network learned yet |
| Yellow | Learning |
| Green | Safe |
| Green, blinking | Trusted network not visible |
| Red + buzzer | Suspicious AP (possible Evil Twin) |

## API

| Method | Endpoint | API key |
|---|---|---|
| POST | `/api/alerts` | Yes |
| POST | `/api/heartbeat` | Yes |
| GET | `/api/alerts/latest` | No |
| GET | `/api/devices/status` | No |

## Screenshots

![Dashboard](docs/images/dashboard.png)

![Telegram alert](docs/images/telegram.png)

## Limitations

- An attacker who also copies the BSSID is not detected.
- Only the 2.4 GHz band is monitored.
- The local link uses HTTP without TLS, so use it on a trusted network only.

The project is defensive: it only scans and never blocks or attacks other networks.

## Team

- [Aya Tamer Gad Elsonbaty](https://github.com/AyaSonbaty)
- [Alaa Ahmed Elsonbaty](https://github.com/Eng-Alaa-Ahmed)

IoT course project, Faculty of Computers and Artificial Intelligence, Damietta University.
