/*
  Mobile Device Forensic Access Control Monitor
  Board : ESP32 Dev Module (standard ESP32)
  Parts : RC522 RFID reader, 1 push button, onboard LED

  What it does:
    - Detects RFID card taps (authorized / denied)
    - Detects a physical-interface switch (button) being pressed/released
    - Tracks the access state (LOCKED / UNLOCKED)
    - Prints one audit line per event over USB serial:
        EVT,seq,uptime_ms,event,uid,result,state
*/

#include <SPI.h>
#include <MFRC522.h>

// ---------- Pin assignments (standard ESP32) ----------
#define SS_PIN    5     // RC522 SDA
#define RST_PIN   22    // RC522 RST
#define SCK_PIN   18    // RC522 SCK
#define MISO_PIN  19    // RC522 MISO
#define MOSI_PIN  23    // RC522 MOSI
#define BTN_PIN   4     // push button (other leg to GND)
#define LED_PIN   2     // onboard LED = ON when UNLOCKED

MFRC522 rfid(SS_PIN, RST_PIN);

// ---------- Authorized cards ----------
// Replace AA:BB:CC:DD with the UID of YOUR authorized card (uppercase, colons).
// To authorize two cards:  { "AA:BB:CC:DD", "11:22:33:44" }
const char* AUTH_UIDS[] = { "03:B1:11:07" };
const int N_AUTH = sizeof(AUTH_UIDS) / sizeof(AUTH_UIDS[0]);

// ---------- State variables ----------
bool unlocked = false;           // current access state
unsigned long seq = 0;           // event counter (detects deleted events)
String lastUid = "";             // last card seen (for de-bouncing)
unsigned long lastReadMs = 0;    // when that card was seen
int lastBtn = HIGH;              // last stable button level (HIGH = not pressed)
unsigned long lastBtnMs = 0;     // when the button last changed

// Print one audit event. Format: EVT,seq,uptime_ms,event,uid,result,state
void logEvent(const char* eventName, const String& uid, const char* result) {
  seq++;
  Serial.printf("EVT,%lu,%lu,%s,%s,%s,%s\n",
                seq, millis(), eventName, uid.c_str(), result,
                unlocked ? "UNLOCKED" : "LOCKED");
}

// Is this UID in the authorized list?
bool isAuthorized(const String& uid) {
  for (int i = 0; i < N_AUTH; i++) {
    if (uid.equalsIgnoreCase(AUTH_UIDS[i])) return true;
  }
  return false;
}

void setup() {
  Serial.begin(115200);
  delay(1500);                         // give the PC time to open the port

  pinMode(BTN_PIN, INPUT_PULLUP);      // button reads LOW when pressed
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  SPI.begin(SCK_PIN, MISO_PIN, MOSI_PIN, SS_PIN);
  rfid.PCD_Init();
  delay(50);

  logEvent("SYSTEM_BOOT", "-", "OK");

  // A working RC522 returns 0x91 or 0x92. 0x00 or 0xFF means wiring problem.
  byte version = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  if (version == 0x00 || version == 0xFF) {
    logEvent("READER_FAULT", "-", "RC522_NOT_FOUND");
  } else {
    logEvent("READER_READY", "-", "OK");
  }
}

void loop() {
  // ----- 1. Physical interface switch (with 50 ms debounce) -----
  int btn = digitalRead(BTN_PIN);
  if (btn != lastBtn && (millis() - lastBtnMs) > 50) {
    lastBtnMs = millis();
    lastBtn = btn;
    if (btn == LOW) logEvent("PHYSICAL_INTERFACE", "-", "SWITCH_ACTIVATED");
    else            logEvent("PHYSICAL_INTERFACE", "-", "SWITCH_RELEASED");
  }

  // ----- 2. RFID card access -----
  if (!rfid.PICC_IsNewCardPresent()) return;
  if (!rfid.PICC_ReadCardSerial())   return;

  // Turn the card's raw bytes into text like "3A:7F:12:9C"
  String uid = "";
  for (byte i = 0; i < rfid.uid.size; i++) {
    if (i > 0) uid += ":";
    if (rfid.uid.uidByte[i] < 0x10) uid += "0";
    uid += String(rfid.uid.uidByte[i], HEX);
  }
  uid.toUpperCase();

  // Ignore the same card read again within 1.5 s (one tap = one event)
  if (uid == lastUid && (millis() - lastReadMs) < 1500) {
    rfid.PICC_HaltA();
    rfid.PCD_StopCrypto1();
    return;
  }
  lastUid = uid;
  lastReadMs = millis();

  if (isAuthorized(uid)) {
    unlocked = !unlocked;                          // toggle access state
    digitalWrite(LED_PIN, unlocked ? HIGH : LOW);
    logEvent("CARD_SCAN", uid, "AUTHORIZED");
    logEvent("STATE_CHANGE", uid, unlocked ? "TO_UNLOCKED" : "TO_LOCKED");
  } else {
    logEvent("CARD_SCAN", uid, "DENIED");
  }

  rfid.PICC_HaltA();        // tell the card to stop talking
  rfid.PCD_StopCrypto1();   // reset the reader for the next card
}
