"""
Phase 4 measurement runner (measurement tool only - it does not change the system).

Sends the 'U' command to the ESP32 over USB serial, records the full serial log of each update,
alternates AES-GCM and Ascon so that drift (Wi-Fi, temperature) hits both equally, and writes:
    logs/p4_<cipher>_run<N>.txt     raw serial log of every run (keep these as evidence)
    phase4_results.csv              every timing of every run
    phase4_table.md                 mean and standard deviation per cipher (D4.2)

Before starting:  close the Arduino Serial Monitor (only one program can use the COM port),
start the server once:
    python pqota_secure_server.py --firmware v4_firmware.bin --version 5 --cipher aes
(the board must be running version 4 and have accepted version 4; every run installs the same
image again, the board then drops the unconfirmed version, so the same update can repeat).

    pip install pyserial
    python phase4_runner.py --port COM3 --runs 5
"""
import argparse, csv, re, statistics, sys, time, urllib.request
from pathlib import Path

FIELDS = [  # label printed by the sketch -> column name
    ("ML-KEM-512 key generation", "kem_keygen_ms"),
    ("Handshake HTTP", "handshake_http_ms"),
    ("ML-DSA-44 verify (handshake)", "verify_handshake_ms"),
    ("ML-KEM-512 decapsulation", "kem_decaps_ms"),
    ("HKDF-SHA-256", "hkdf_ms"),
    ("Manifest + signature download", "manifest_dl_ms"),
    ("ML-DSA-44 verify (manifest)", "verify_manifest_ms"),
    ("Firmware network wait/read", "fw_network_ms"),
    ("Firmware decrypt (sum)", "decrypt_ms"),
    ("SHA-256 (sum)", "sha256_ms"),
    ("Flash write (sum)", "flash_ms"),
    ("Finalize (tag+hash+Update.end)", "finalize_ms"),
    ("TOTAL OTA duration", "total_ms"),
]


def parse(log: str) -> dict:
    """Extract timings, heap numbers and the result from one serial log."""
    d = {}
    for label, col in FIELDS:
        m = re.search(re.escape(label) + r"[^:\n]*:\s*([0-9.]+)", log)
        if m:
            d[col] = float(m.group(1))
    m = re.search(r"\[MEM\] start: free heap (\d+) B \| min free heap (\d+) B", log)
    if m:
        d["heap_free_start_B"], d["heap_min_at_start_B"] = int(m.group(1)), int(m.group(2))
    m = re.search(r"\[MEM\] end: free heap (\d+) B \| min free heap (\d+) B", log)
    if m:
        d["heap_free_end_B"], d["heap_min_B"] = int(m.group(1)), int(m.group(2))
    m = re.search(r"OTA RESULT: (SUCCESS|REJECTED)[^\n]*", log)
    d["result"] = m.group(0).strip() if m else "NO RESULT"
    m = re.search(r"Cipher \(signed\): \d = ([^\n]+)", log)
    d["cipher_seen"] = m.group(1).strip() if m else ""
    return d


def set_cipher(server, cipher, version):
    url = f"{server}/control?cipher={cipher}&ver={version}&mode=none"
    urllib.request.urlopen(url, timeout=5).read()


def one_run(ser, timeout_s=90):
    ser.reset_input_buffer()
    ser.write(b"U\n")
    buf, t0, done = "", time.time(), False
    while time.time() - t0 < timeout_s:
        chunk = ser.read(4096).decode("utf-8", "replace")
        if chunk:
            buf += chunk
            print(chunk, end="", flush=True)
        if not done and "OTA RESULT:" in buf:
            done = True
        # success -> the board reboots; wait for the new prompt before the next run
        if done and "Type U + Enter" in buf.split("OTA RESULT:")[-1]:
            break
        if done and "REJECTED" in buf.split("OTA RESULT:")[-1] and "######" in buf.split("OTA RESULT:")[-1]:
            break
    return buf


def main():
    import serial  # pip install pyserial
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True, help="e.g. COM3")
    ap.add_argument("--runs", type=int, default=5, help="runs PER cipher")
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--version", type=int, default=5, help="version offered by the server (> accepted version)")
    a = ap.parse_args()

    Path("logs").mkdir(exist_ok=True)
    ser = serial.Serial()
    ser.port, ser.baudrate, ser.timeout = a.port, 115200, 1
    ser.dtr = ser.rts = False          # do not reset the board when the port opens
    ser.open()
    time.sleep(2)
    ser.reset_input_buffer()

    rows = []
    order = [(c, n) for n in range(1, a.runs + 1) for c in ("aes", "ascon")]
    for cipher, n in order:
        print(f"\n\n######## run {n}/{a.runs}  cipher={cipher} ########")
        set_cipher(a.server, cipher, a.version)
        log = one_run(ser)
        Path(f"logs/p4_{cipher}_run{n}.txt").write_text(log, encoding="utf-8")
        row = parse(log)
        row.update(cipher=cipher, run=n)
        rows.append(row)
        if not row["result"].startswith("OTA RESULT: SUCCESS"):
            print("\nRun did not succeed - stopping. Check the log in logs/ and the server window.")
            break
        time.sleep(3)

    cols = ["cipher", "run", "result", "cipher_seen"] + [c for _, c in FIELDS] + \
           ["heap_free_start_B", "heap_min_B", "heap_free_end_B"]
    with open("phase4_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    write_table(rows)
    print("\nDone. See phase4_results.csv and phase4_table.md")


def write_table(rows):
    def stat(cipher, col):
        v = [r[col] for r in rows if r["cipher"] == cipher and r["result"].startswith("OTA RESULT: SUCCESS") and col in r]
        if not v:
            return "n/a"
        sd = statistics.stdev(v) if len(v) > 1 else 0.0
        return f"{statistics.mean(v):,.1f} ± {sd:,.1f}"
    def comb(cipher, cols):
        vals = []
        for r in rows:
            if r["cipher"] == cipher and r["result"].startswith("OTA RESULT: SUCCESS") and all(c in r for c in cols):
                vals.append(sum(r[c] for c in cols))
        if not vals:
            return "n/a"
        sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
        return f"{statistics.mean(vals):,.1f} ± {sd:,.1f}"
    n = {c: sum(1 for r in rows if r["cipher"] == c and r["result"].startswith("OTA RESULT: SUCCESS")) for c in ("aes", "ascon")}
    lines = [f"Runs used: AES-GCM n={n['aes']}, Ascon n={n['ascon']} (mean ± standard deviation).", "",
             "| Measurement | AES-256-GCM | Ascon-AEAD128 |", "|---|---|---|"]
    items = [
        ("Key exchange, ML-KEM compute (keygen + decaps), ms", lambda c: comb(c, ["kem_keygen_ms", "kem_decaps_ms"])),
        ("Handshake round trip incl. server work, ms", lambda c: stat(c, "handshake_http_ms")),
        ("Signature verification (handshake + manifest), ms", lambda c: comb(c, ["verify_handshake_ms", "verify_manifest_ms"])),
        ("Decryption of the image, ms", lambda c: stat(c, "decrypt_ms")),
        ("Total update time, ms", lambda c: stat(c, "total_ms")),
        ("Free heap at start of update, B", lambda c: stat(c, "heap_free_start_B")),
        ("Lowest free heap during update, B", lambda c: stat(c, "heap_min_B")),
    ]
    for name, fn in items:
        lines.append(f"| {name} | {fn('aes')} | {fn('ascon')} |")
    lines += ["", "Compiled binary size: fill in from the Arduino compile output (one binary contains both ciphers)."]
    Path("phase4_table.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))


if __name__ == "__main__":
    main()
