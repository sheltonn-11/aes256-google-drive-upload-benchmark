# AES-256-GCM and Google Drive Upload-Time Study

This repository contains the experiment code, raw measurements, session notes, and a small analysis script for the research project. The submitted course manuscript is a separate single PDF; the CSV files and code are provided here as supporting materials.

## Research question

How does encrypting files with AES-256 on the client device before upload change the total time needed to upload them to Google Drive, and how does this effect vary with file size?

## Repository contents

- `benchmark.py` runs the paired AES-GCM and Google Drive upload measurements.
- `requirements.txt` lists the Python packages used by the benchmark.
- `data/results_session1.csv` and `data/results_session2.csv` contain the main raw measurements.
- `data/pilot_500m.csv` and `data/pilot_local_test.csv` are pilot measurements and are not included in the main results.
- `session_notes.txt` records the device, network, test conditions, and deviations.
- `analysis/summarize.py` computes paired timing summaries and plain-versus-plain control variation from the raw CSVs.

## Experimental setup and timing

The test sizes are 1, 10, 100, and 500 MiB. The benchmark uses 1,048,576 bytes per size unit. Each encrypted/plain pair uses the same random plaintext. AES-256-GCM produces a 12-byte nonce and 16-byte authentication tag, so the encrypted upload is 28 bytes larger.

`t_encrypt_s` measures the `AESGCM.encrypt()` call. It excludes nonce generation, cipher-object setup, and concatenating the nonce with the ciphertext. `t_upload_s` measures the Drive API upload loop until the API returns a response. `t_total_s` is upload time for plain files and encryption time plus upload time for encrypted files.

Session 1 contains four encrypted/plain pairs per size and four plain/plain controls at 1, 10, and 100 MiB. Session 2 contains six of each. There are no 500 MiB plain/plain controls. The paired difference is calculated as encrypted total time minus plain upload time; positive values mean the encrypted workflow took longer in that pair.

## Reproducing the experiment

Use Python 3.14 or a compatible Python installation, then install the listed dependencies:

```text
python -m pip install -r requirements.txt
```

The benchmark connects through Google OAuth and the Google Drive API. It requests the `drive.file` scope. You must configure Google OAuth locally before running it. The script permanently deletes each uploaded test file after timing it. Completed runs are saved to a CSV; choose a new output filename for every run because the script appends to existing files.

Example commands (these upload test files to the authorized Drive account):

```text
python benchmark.py --sizes 1 10 100 500 --reps 4 --control-sizes 1 10 100 --control-reps 5 --out results_session1.csv
python benchmark.py --sizes 1 10 100 500 --reps 6 --control-sizes 1 10 100 --control-reps 6 --out results_session2.csv
```

The first command produces four control pairs per control size because control runs occur inside the four main repetition rounds. The second produces six control pairs per control size.

To regenerate the aggregate timing summary from the repository's raw data:

```text
python analysis/summarize.py data/results_session1.csv data/results_session2.csv
```

## Data and Code Availability

The benchmark script, raw measurements, requirements, session notes, and analysis script are available in this repository.

## Security and privacy

Google OAuth files such as `credentials.json` and `token.json` are intentionally excluded. Never commit credentials, access tokens, or refresh tokens to this repository.
