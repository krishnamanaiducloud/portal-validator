# Local readiness tests

Run from the repository root under Linux or WSL. Use a local Docker daemon with cgroup v2, Python, Bash, curl and Playwright installed. Build the reviewed production image with `docker build -t portal-validator:readiness-prod .`. The fixture uses the same hardened image with a small HTTP handler. No third-party website receives benchmark traffic.

## Isolated 500-host benchmark and endurance run

Use a root shell on a dedicated Linux Docker host. The scripts require a local production image, an available `/var/tmp/pv-release-20261225/load` directory name, the system CA bundle and ISRG Root X1 PEM. They pin the local image ID and copy the harness files before starting. The lab publishes no ports. Both containers share a private internal network with no external gateway. The test driver runs inside the validator container and talks to the real ASGI app over loopback. The unmodified app uses its default local API policy. This lab is unsuitable for testing an authenticated deployment.

```bash
lab=tests/readiness_lab
out=/var/tmp/pv-release-20261225/load/evidence
python -m pytest -q "$lab/test_load.py"
bash "$lab/load.sh" up portal-validator:readiness-prod
bash "$lab/load.sh" verify
bash "$lab/load.sh" status
# Once verify/state.json reaches PASSED
python "$lab/assess.py" "$out/verify"
```

`verify` runs 100 scans at each of 1, 5, 10, 25 and 50 concurrent clients. The independent table in `exercise.py` specifies outcomes and first-hop statuses for 20 scenarios. Each repeats on 25 distinct virtual hostnames served by one controlled origin. A smaller `smoke` run checks one batch per level, 91 scans in total. Run only one workload at a time. Each run directory can be created once per deployment.

Both short modes also run a separate mixed-page control outside the timing matrix. Two accessible views and three blocked children must give 2/5 coverage, two healthy pages and zero failures. The driver records live transitions in `mixed-progress.json`. On the single-page cases it compares each sampled progress response, terminal job counters, page outcomes and coverage against the expected page verdict. A missing or failed assertion can affect application health even when its document rendered. The driver also checks the legacy healthy and failed route counts. HTTP failures before discovery count in page totals even when no route was inventoried.

Clients include jobs waiting for capacity. **Four scans may occupy browser slots simultaneously.** The launcher samples admission and wait counts every 50 ms without altering the limiter. During batches the driver samples that state, browser processes, zombies, tasks, CPU, cgroup memory, service RSS and open file descriptors approximately every 200 ms. Peaks are sampled lower bounds. Cgroup values include the driver and browser processes. CPU uses 100% per core. A transient exiting child is counted separately from a zombie remaining at a drain. Each batch must drain before the next. The server has three CPUs, 2 GiB memory, no additional swap and 900 tasks. The fixture has one CPU and 256 MiB. No other deployment is restarted or used as a target.

For the optional long run, use an always-on host and the exact candidate you intend to measure. The following starts a detached **96-hour paced workload**. It cycles through all five levels every phase. The first 24 hours submit one burst per minute. The following 72 hours submit one burst per three minutes. Each phase covers 1,440 bursts and 26,208 scans. This measures repeated demand with idle recovery between bursts. It does not establish sustained throughput at constant concurrency.

```bash
bash "$lab/load.sh" campaign
bash "$lab/load.sh" status
# Only after the complete uninterrupted run
python "$lab/assess.py" "$out/campaign"
```

Check the UTC heartbeat in `state.json`. A stopped process can leave a stale RUNNING record. A heartbeat gap over 15 seconds, a wall clock jump relative to the monotonic clock, missed windows, stalled service telemetry, an OOM kill or workers remaining after the drain invalidates the run. There is no catch-up or resume. Preserve evidence, tear down the lab and start a fresh run after an interruption. Run `assess.py` to reject stale, incomplete and inconsistent evidence. Compare idle RSS and file descriptors after the 100-job registry is warm. A clean drain alone cannot rule out memory leaks.

The detached runner automatically writes `$out/campaign/assessment.json`. Its initial verdict is `INCOMPLETE`. Only a full run reconciled by `assess.py` yields `PASSED` and a final report. A handled interruption records `INTERRUPTED`, and failed checks record `FAILED`. A hard kill or VM loss can leave `INCOMPLETE` with a stale `state.json`. Treat any missing or non-passing verdict as unverified.

The campaign retains one aggregate JSON line per burst, an atomic state file, the image ID and harness checksums. Only the bounded verification and smoke tests save per-case observations. Container logs rotate at two files of 2 MiB per container. Use `bash "$lab/load.sh" down` after the run to remove just the labeled containers and network. This interrupts an active test and preserves its files under `/var/tmp/pv-release-20261225/load-<UTC timestamp>`.

## Accuracy and capacity

The internal network resolves 120 virtual hosts to one controlled process. Each workload uses 20 predetermined cases with two host variations per case. The scenarios cover server and client rendering, JSON-backed views, redirected sessions, unauthorized access, rate limiting, challenge headers, hard and soft errors, a missing marker, incorrect JSON, a slow response, a missing API observation and an HTML login wall. A separate [ModSecurity lab](../waf_lab/README.md) covers real WAF enforcement and verified TLS.

```bash
set -euo pipefail
image=portal-validator:readiness-prod
bash tests/readiness_lab/sites.sh up "$image"
work=$(mktemp -d)
mkdir -p "$work/public"
cp -L /etc/ssl/certs/ISRG_Root_X1.pem "$work/public/ISRG_Root_X1.crt"
docker run -d --name pv-readiness-bench --pull=never --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=750m --shm-size=768m --cap-drop ALL \
  --security-opt no-new-privileges --memory=4g --pids-limit=1024 --cpus=4 \
  -e MAX_CONCURRENT_SCANS=4 -p 127.0.0.1:18294:8080 \
  -v /etc/ssl/certs/ca-certificates.crt:/etc/portal-validator/certs/ca-bundle.crt:ro \
  -v "$work/public":/etc/portal-validator/zscaler:ro "$image"
docker network connect pv-readiness-sites pv-readiness-bench
curl -fsS --retry 15 --retry-delay 1 --retry-all-errors http://127.0.0.1:18294/healthz
python tests/readiness_lab/exercise.py --out "$work/results"
cat "$work/results/metrics.json"
```

The harness checks first-hop HTTP status and the final expected state on all cases. A false positive is a non-failure reported as a failure. A false negative is a missed failure, including an inconclusive result for an expected failure. It counts false success and restricted-access coverage mistakes separately. A page can render even when an expected API was never observed. This is why page coverage and assertion coverage have separate denominators.

Time covers submission, queueing, execution, polling and report retrieval. The sampling process reads the validator container's CPU, memory and task counters every 250 ms. Each line in `utilization-*.txt` contains monotonic seconds, cumulative CPU microseconds, memory bytes and current task count. CPU 100% equals one fully occupied core. Sampling and the HTTP fixture are local. Results do not establish production capacity.

## History and UI integration

Run a separate validator named `pv-ready-monitor` on loopback port 18295 with the same public trust mounts. Mount `tests/readiness_lab/monitors.json` read-only at `/monitors.json`, export `SYNTHETIC_MONITORS_FILE=/monitors.json` and `SYNTHETIC_HISTORY_DB=/history/state.db` in that container, and provide a fresh writable private directory at `/history` owned by UID 10001. Connect it to `pv-readiness-sites`. Run the following against this disposable deployment only. The test deliberately restarts the named monitor container.

```bash
MONITOR_EVIDENCE="$work/history.json" python tests/readiness_lab/live_monitor.py
```

The live test changes the local fixture through seven scheduled observations. It checks consecutive failure and recovery thresholds, independent coverage incidents and persistence across a restart. The interval is 15 seconds, plus the time for each scan.

The additional dashboard test expects the WAF validator at port 18293, the live monitor above, and a directory containing the Windows journey test exports. Run `UI_EVIDENCE_DIR="$work" JOURNEY_EVIDENCE="$journeys" python tests/readiness_lab/dashboard.py`.

## Cleanup

Stop and remove the disposable validator containers you created before using `bash tests/readiness_lab/sites.sh down`. That command verifies the lab labels before removing the fixture and its internal network. Follow the WAF guide to remove that lab and its disposable keys. Keep the reports private.
