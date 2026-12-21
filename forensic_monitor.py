#!/usr/bin/env python3
"""
Mobile Device Forensic Access Control Monitor - PC side tool.

Three jobs:
  log     : read audit events from the ESP32 over USB serial, add a host UTC
            timestamp, chain each row to the previous one with SHA-256, save CSV.
  verify  : re-check the hash chain + the file seal (integrity / tamper check).
  analyze : print a forensic summary and timeline of the evidence file.

Usage:
  python forensic_monitor.py ports
  python forensic_monitor.py log     COM5 evidence.csv
  python forensic_monitor.py verify  evidence.csv
  python forensic_monitor.py analyze evidence.csv
"""
import csv
import datetime
import hashlib
import sys
from collections import Counter

# Columns of the evidence file (the last column, "hash", is added separately).
FIELDS = ["idx", "host_utc", "dev_seq", "uptime_ms",
          "event", "uid", "result", "state"]
GENESIS = "0" * 64          # the "previous hash" used for the very first row


def chain(prev_hash, values):
    """Hash of (previous hash + this row's fields). Changing ANY earlier row
    changes every hash after it, which is what makes tampering detectable."""
    text = prev_hash + "|".join(str(v) for v in values)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def file_sha256(path):
    """SHA-256 of the whole file (the 'seal')."""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# --------------------------------------------------------------------------
# LOG
# --------------------------------------------------------------------------
def list_ports():
    try:
        from serial.tools import list_ports as lp
    except ImportError:
        sys.exit("pyserial missing. Run: pip install pyserial")
    ports = list(lp.comports())
    if not ports:
        print("No serial ports found. Check the USB cable (must be a DATA cable) "
              "and the driver.")
    for p in ports:
        print(f"{p.device}  -  {p.description}")


def log(port, out_path):
    try:
        import serial
    except ImportError:
        sys.exit("pyserial missing. Run: pip install pyserial")

    try:
        ser = serial.Serial(port, 115200, timeout=1)
    except serial.SerialException as e:
        sys.exit(f"Cannot open {port}: {e}\n"
                 "Is the Arduino Serial Monitor still open? Close it and retry.")

    prev, idx = GENESIS, 0
    print(f"Logging from {port} -> {out_path}")
    print("Press Ctrl+C to stop and seal the file.\n")
    try:
        with open(out_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(FIELDS + ["hash"])
            while True:
                raw = ser.readline()
                if not raw:
                    continue
                line = raw.decode("utf-8", errors="ignore").strip()
                if not line.startswith("EVT,"):
                    continue                      # ignore anything that is not an audit event
                parts = line.split(",")[1:]
                if len(parts) != 6:
                    continue                      # damaged line, skip it
                idx += 1
                stamp = datetime.datetime.now(datetime.timezone.utc) \
                    .isoformat(timespec="milliseconds")
                values = [idx, stamp] + parts
                prev = chain(prev, values)
                writer.writerow(values + [prev])
                f.flush()                          # write to disk immediately
                print(f"#{idx:<3} {stamp}  {parts[2]:<20} uid={parts[3]:<12} "
                      f"{parts[4]:<18} state={parts[5]}")
    except KeyboardInterrupt:
        pass
    except serial.SerialException as e:
        print(f"\nSerial connection lost: {e}")
    finally:
        ser.close()

    seal = file_sha256(out_path)
    with open(out_path + ".sha256", "w") as f:
        f.write(seal)
    print(f"\nStopped. {idx} events saved.")
    print(f"File sealed. SHA-256 = {seal}")


# --------------------------------------------------------------------------
# VERIFY
# --------------------------------------------------------------------------
def verify(path):
    prev = GENESIS
    ok = True
    rows = 0
    with open(path, newline="") as f:
        for n, row in enumerate(csv.DictReader(f), start=1):
            rows += 1
            if str(row["idx"]) != str(n):
                print(f"PROBLEM: row {n} has idx={row['idx']} "
                      f"(a row was removed, added or reordered)")
                ok = False
                break
            prev = chain(prev, [row[k] for k in FIELDS])
            if prev != row["hash"]:
                print(f"PROBLEM: hash mismatch at row idx={row['idx']} "
                      f"(this row, or one before it, was modified)")
                ok = False
                break
    try:
        with open(path + ".sha256") as f:
            sealed = f.read().strip()
        match = sealed == file_sha256(path)
        print(f"Whole-file seal matches : {match}")
        ok = ok and match
    except FileNotFoundError:
        print("Whole-file seal         : .sha256 file not found")
        ok = False
    print(f"Rows checked            : {rows}")
    print(f"RESULT                  : {'VALID - evidence intact' if ok else 'BROKEN - evidence was tampered with'}")
    return ok


# --------------------------------------------------------------------------
# ANALYZE
# --------------------------------------------------------------------------
def analyze(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        print("No events in file.")
        return

    print("=" * 70)
    print("FORENSIC ANALYSIS REPORT")
    print("=" * 70)
    print(f"Evidence file   : {path}")
    print(f"Total events    : {len(rows)}")
    print(f"First event     : {rows[0]['host_utc']}")
    print(f"Last event      : {rows[-1]['host_utc']}")

    print("\nEvents by type:")
    for k, v in Counter(r["event"] for r in rows).most_common():
        print(f"  {k:<20} {v}")

    print("\nEvents by result:")
    for k, v in Counter(r["result"] for r in rows).most_common():
        print(f"  {k:<20} {v}")

    denied = [r for r in rows if r["result"] == "DENIED"]
    print(f"\nDenied access attempts: {len(denied)}")
    for uid, n in Counter(r["uid"] for r in denied).most_common():
        flag = "  <-- repeated attempts, possible brute-force/cloned card" if n >= 3 else ""
        print(f"  card {uid}: {n} attempt(s){flag}")

    changes = [r for r in rows if r["event"] == "STATE_CHANGE"]
    print(f"\nAccess-state changes: {len(changes)}")
    for r in changes:
        print(f"  {r['host_utc']}  {r['result']}  (card {r['uid']})")

    switch = [r for r in rows if r["event"] == "PHYSICAL_INTERFACE"]
    print(f"\nPhysical-interface events: {len(switch)}")

    faults = [r for r in rows if r["event"] == "READER_FAULT"]
    if faults:
        print(f"\nWARNING: {len(faults)} reader fault event(s) - the RFID reader "
              f"was not responding.")

    # Completeness check using the device's own counter.
    print("\nCompleteness check (device sequence numbers):")
    seqs = [int(r["dev_seq"]) for r in rows]
    problems = 0
    for a, b in zip(seqs, seqs[1:]):
        if b == 1:
            print(f"  Device rebooted (counter restarted) after seq {a}")
        elif b != a + 1:
            print(f"  GAP: seq {a} -> {b} ({b - a - 1} event(s) missing)")
            problems += 1
    if problems == 0:
        print("  No missing events.")

    print("\nTimeline:")
    print(f"  {'host_utc':<31}{'event':<21}{'uid':<13}{'result':<19}state")
    for r in rows:
        print(f"  {r['host_utc']:<31}{r['event']:<21}{r['uid']:<13}"
              f"{r['result']:<19}{r['state']}")


# --------------------------------------------------------------------------
if __name__ == "__main__":
    usage = __doc__
    if len(sys.argv) < 2:
        sys.exit(usage)
    cmd = sys.argv[1].lower()
    if cmd == "ports":
        list_ports()
    elif cmd == "log" and len(sys.argv) == 4:
        log(sys.argv[2], sys.argv[3])
    elif cmd == "verify" and len(sys.argv) == 3:
        sys.exit(0 if verify(sys.argv[2]) else 1)
    elif cmd == "analyze" and len(sys.argv) == 3:
        analyze(sys.argv[2])
    else:
        sys.exit(usage)
