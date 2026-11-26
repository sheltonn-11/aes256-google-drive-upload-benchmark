#!/usr/bin/env python3
"""
Benchmark: effect of client-side AES-256-GCM encryption on Google Drive upload time.

Design (per round, per file size):
  * ENCRYPTED-vs-PLAIN pair: ONE random plaintext is generated. The plain condition uploads
    those bytes; the encrypted condition encrypts the same bytes, then uploads the ciphertext.
    Order alternates between rounds. Identical API calls and chunk size for both uploads.
  * PLAIN-vs-PLAIN control pair (noise floor): two independent random files of the same size,
    both uploaded unencrypted. Shows how much two identical procedures differ by chance.
Timers (time.perf_counter) wrap ONLY the encrypt call and ONLY the upload loop.
File generation, concatenation, verification and deletion happen outside the timers.

Usage:
  python benchmark.py --local-only --sizes 1 10 --reps 3 --out pilot_local.csv   # no network
  python benchmark.py --sizes 1 10 --reps 2 --out pilot.csv                       # pilot upload
  python benchmark.py --out results.csv                                           # full run
"""
import argparse, csv, datetime, io, os, platform, sys, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCOPES = ["https://www.googleapis.com/auth/drive.file"]
CHUNK = 8 * 1024 * 1024  # same resumable-upload chunk size for every upload
MB = 1024 * 1024
FIELDS = ["timestamp", "round", "size_mb", "pair_type", "pair_id", "position",
          "condition", "plaintext_bytes", "uploaded_bytes",
          "t_encrypt_s", "t_upload_s", "t_total_s"]


def get_service():
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow
    from google.auth.transport.requests import Request
    from googleapiclient.discovery import build
    creds = None
    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file("token.json", SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file("credentials.json", SCOPES)
            creds = flow.run_local_server(port=0)
        with open("token.json", "w") as f:
            f.write(creds.to_json())
    return build("drive", "v3", credentials=creds)


def timed_encrypt(key, data):
    nonce = os.urandom(12)
    aes = AESGCM(key)
    t0 = time.perf_counter()
    ct = aes.encrypt(nonce, data, None)
    t = time.perf_counter() - t0
    return t, nonce + ct  # concatenation is outside the timer


def timed_upload(service, data, name):
    from googleapiclient.http import MediaIoBaseUpload
    media = MediaIoBaseUpload(io.BytesIO(data), mimetype="application/octet-stream",
                              chunksize=CHUNK, resumable=True)
    request = service.files().create(body={"name": name}, media_body=media, fields="id")
    t0 = time.perf_counter()
    response = None
    while response is None:
        _, response = request.next_chunk()
    t = time.perf_counter() - t0
    return t, response["id"]


def run_condition(service, condition, data, key, local_only, name, verify):
    t_enc, payload = 0.0, data
    if condition == "encrypted":
        t_enc, payload = timed_encrypt(key, data)
        if verify:  # round-trip check, outside timers: proves the encryption is real
            assert AESGCM(key).decrypt(payload[:12], payload[12:], None) == data, "decrypt mismatch"
    t_up, file_id = 0.0, None
    if not local_only:
        t_up, file_id = timed_upload(service, payload, name)
        service.files().delete(fileId=file_id).execute()  # outside timers; skips trash
    return {"condition": condition, "plaintext_bytes": len(data), "uploaded_bytes": len(payload),
            "t_encrypt_s": round(t_enc, 6), "t_upload_s": round(t_up, 6),
            "t_total_s": round(t_enc + t_up, 6)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[1, 10, 100, 500])
    ap.add_argument("--reps", type=int, default=10, help="encrypted-vs-plain pairs per size")
    ap.add_argument("--control-sizes", type=int, nargs="*", default=[1, 10, 100])
    ap.add_argument("--control-reps", type=int, default=5, help="plain-vs-plain pairs per control size")
    ap.add_argument("--out", default="results.csv")
    ap.add_argument("--local-only", action="store_true", help="measure encryption only, no upload")
    a = ap.parse_args()

    service = None if a.local_only else get_service()
    key = AESGCM.generate_key(bit_length=256)
    new_file = not os.path.exists(a.out)
    out = open(a.out, "a", newline="")
    w = csv.DictWriter(out, fieldnames=FIELDS)
    if new_file:
        w.writeheader()
    print(f"Python {platform.python_version()} | {platform.platform()} | {platform.processor()}")

    def log(rnd, size, ptype, pid, pos, row):
        row.update({"timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
                    "round": rnd, "size_mb": size, "pair_type": ptype, "pair_id": pid, "position": pos})
        w.writerow(row); out.flush()
        print(f"r{rnd} {size}MB {ptype} {row['condition']:>9} enc={row['t_encrypt_s']:.3f}s "
              f"up={row['t_upload_s']:.3f}s total={row['t_total_s']:.3f}s")

    if not a.local_only:  # warm-up upload, discarded
        print("Warm-up (discarded)...")
        run_condition(service, "plain", os.urandom(MB), key, False, "warmup", False)

    for rnd in range(a.reps):          # rounds outermost: every size is revisited throughout the session
        for size in a.sizes:
            data = os.urandom(size * MB)   # ONE plaintext shared by both conditions of this pair
            order = ["plain", "encrypted"] if rnd % 2 == 0 else ["encrypted", "plain"]
            pid = f"enc_{size}_{rnd}"
            for pos, cond in enumerate(order, 1):
                row = run_condition(service, cond, data, key, a.local_only,
                                    f"{pid}_{cond}", verify=(rnd == 0))
                log(rnd, size, "enc_vs_plain", pid, pos, row)
            del data
            if (not a.local_only) and size in a.control_sizes and rnd < a.control_reps:
                pid = f"ctl_{size}_{rnd}"
                for pos in (1, 2):   # two independent random files of equal size, both plain
                    d = os.urandom(size * MB)
                    row = run_condition(service, "plain", d, key, False, f"{pid}_{pos}", False)
                    log(rnd, size, "plain_vs_plain", pid, pos, row)
    out.close()
    print("Done. Raw results in", a.out)


if __name__ == "__main__":
    main()
