# ESP32 Mobile Device Forensic Access Control Monitor

A proof-of-concept access-state monitor built with an ESP32 and an RC522 RFID
reader. Every card scan and access-state change is recorded as a timestamped
audit event. A Python tool adds host UTC time, links the rows with a SHA-256
hash chain, seals the file, verifies integrity and produces a forensic analysis.

**Author:** Hosang Akhil K  |  **Subject:** Mobile Network Forensics

## How it works

```
RFID card / button -> RC522 -> ESP32 (state logic + audit lines)
    -> USB serial -> Python logger (UTC time + hash chain) -> evidence.csv + seal
    -> verify.py / analyze
```

1. The ESP32 reads card UIDs and a push button and keeps a LOCKED / UNLOCKED state.
2. An authorized card toggles the state; an unknown card is logged as DENIED.
3. Each event is sent as one line: `EVT,seq,uptime_ms,event,uid,result,state`.
4. The PC tool adds a timestamp and a hash for each row, and a seal for the file.

## Hardware

- ESP32 DevKit (30-pin), RC522 RFID reader (13.56 MHz), 2 RFID cards
- Push button, breadboard, male-to-male jumper wires, micro-USB data cable

| RC522 | ESP32 |
|---|---|
| SDA | GPIO 5 |
| SCK | GPIO 18 |
| MOSI | GPIO 23 |
| MISO | GPIO 19 |
| RST | GPIO 22 |
| GND | GND |
| 3.3V | 3V3 (never 5V) |
| IRQ | not used |
| Button | GPIO 4 and GND |

The onboard LED (GPIO 2) is ON while the state is UNLOCKED.

## Repository contents

| Path | Description |
|---|---|
| `uid_reader/uid_reader.ino` | Prints a card's UID. Run this first. |
| `access_monitor/access_monitor.ino` | Main firmware |
| `forensic_monitor.py` | Log, verify and analyze tool |
| `output/` | Real evidence from the test session |
| `output/evidence.csv` | Timestamped, hash-chained audit events |
| `output/evidence.csv.sha256` | Whole-file seal |
| `output/analysis.txt` | Output of the analyze command |
| `output/screenshots/` | Photos and screenshots of the build and tests |

## Setup

1. Install the Arduino IDE, the **esp32 by Espressif Systems** board package and
   the **MFRC522** library (GithubCommunity). Select board **ESP32 Dev Module**.
2. Install the Silicon Labs **CP210x** driver if Windows does not show a COM port.
3. Upload `uid_reader.ino`, open the Serial Monitor at 115200 baud and tap a card
   to read its UID.
4. Put the authorized UID in `AUTH_UIDS` in `access_monitor.ino` and upload it.
5. Install the Python helper: `pip install pyserial`

## Usage

```
python forensic_monitor.py ports
python forensic_monitor.py log COM7 evidence.csv      # Ctrl+C stops and seals
python forensic_monitor.py verify evidence.csv
python forensic_monitor.py analyze evidence.csv
```

Close the Arduino Serial Monitor before running the logger, because only one
program can use the port.

## Sample results

The recorded session has 11 events over about 22 seconds:

- The authorized card caused 3 state changes (unlock, lock, unlock).
- An unauthorized card was denied 3 times.
- The device event counter has no gaps and no reboot after the first boot.
- Device uptime and PC clock agree within 6 ms.
- No button events were recorded in this session.
- `verify` reports the evidence as intact. Changing one word in a copy of the
  file is reported as BROKEN.

## Limitations

- The log is tamper-evident, not tamper-proof. Someone controlling the PC could
  rebuild and re-seal a new file.
- A card UID is not secret and can be cloned.
- The PC clock is trusted. There is no encryption or digital signature.
- The button simulates a physical-interface sensor.
- This is a coursework proof-of-concept and does not connect to a real phone.

## Future work

HMAC or digital signatures on the ESP32, a real-time clock, logging over Wi-Fi
with Wireshark analysis, and a reed switch as a real tamper sensor.
