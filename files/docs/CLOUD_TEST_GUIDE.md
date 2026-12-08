# Real-cloud test: original LSDedup vs LSDedup+

Goal: measure both schemes against a REAL cloud object store (real network, real cloud disks),
as the base paper did on Alibaba Cloud.  Only a free storage bucket is needed; you can run the
script from your own laptop (the laptop to cloud link is the real network).

## 1. Get a free bucket (pick ONE)
* **Alibaba Cloud OSS** (same cloud as the base paper). Create an account, complete identity
  verification, activate OSS, and claim the OSS new-user free trial (500 GB Standard storage for one
  month for individuals, per Alibaba's page when I checked). A payment method must stay on the account.
* **Oracle Cloud Always Free** (20 GB object storage, 10 TB outbound per month, per Oracle's page).
* Any other S3-compatible service also works (AWS S3 free tier, Cloudflare R2, ...).

In the console: create a **bucket** (private), and create an **access key** (key id + secret) with
read/write permission on that bucket. Find the service's **S3-compatible endpoint URL** and
**region** in the console documentation (the format differs per provider, so copy it from there).

## 2. Run
```
pip install -r requirements.txt
set CLOUD_LABEL=alibaba-oss          (Windows; on Linux/Mac use export)
set CLOUD_ENDPOINT=<S3-compatible endpoint URL>
set CLOUD_BUCKET=<your bucket>
set CLOUD_KEY=<access key id>
set CLOUD_SECRET=<access key secret>
set CLOUD_REGION=<region>
python src/evaluation/cloud_bench.py
```
Optional: `CLOUD_SIZES_MB=0.25,1,4` and `CLOUD_REPS=3` for a quicker run. Use
`CLOUD_ADDRESSING=virtual` if the provider rejects path-style addressing.
Result: `results/evaluation/plus/plus_cloud.csv` (one block of rows per run; it appends).
Delete the access key afterwards. The script deletes the objects it creates.

## 3. What the columns mean
* `request_latency_ms`: median one-way request time for a tiny object (network quality).
* `time_to_shared_ms`: SCIni + SCSub + LCIni uploads, (LSDedup+: owner download and validation), SC deletes.
* `validation_ms`: the extra LSDedup+ step. `download_ms`: later user downloads the shared file.
* `bytes_uploaded` / `bytes_downloaded`: network volume. LSDedup+ downloads one extra copy of
  the file per validating owner, a communication cost the local benchmark could not show.

Run it on two networks or two clouds if you can (for example your laptop and a free VM) and report both.
