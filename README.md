# Saturatr trace collection and multipath replay

This repository contains the original Saturatr C++ measurement tools and a Python workflow for collecting bidirectional UDP traces, converting them to Mahimahi packet opportunities, and constructing reproducible multipath replay scenarios. The workflow is an extension of the original `sender/` and `infer/` tools, not a replacement for their underlying algorithms.

**Start here:** open [`docs/configurator.html`](docs/configurator.html) in a browser after downloading it. It runs locally, builds copyable shell commands, and includes downloadable copies of the companion Python scripts. It does not contact a server, execute shell commands, or store passwords. Opt-in browser-only settings storage can remember noncredential settings including addresses and paths. See [`docs/guide-zh.md`](docs/guide-zh.md) for the Chinese guide.

## Install

On both Linux hosts, clone this repository as `~/saturatr`, install the prerequisites, and build the original sender. On Ubuntu:

```sh
sudo apt install build-essential python3 python3-matplotlib iproute2 iputils-ping openssh-client rsync sshpass
cd ~/saturatr
make -C sender saturatr
mkdir -p logs results
```

The client also needs a working Mahimahi installation (`mm-link`) and the separately installed, compatible `mpshell` for multipath replay. Neither is bundled here; `24M.down` must already exist in the chosen Mahimahi trace directory. Configure network forwarding, firewall and server access according to your testbed; permit UDP 9001/9002 at the server and the client-side traffic on 9003/9004. SSH credentials should be supplied interactively or by normal SSH keys. Do not use a real password as a command argument or commit any credentials. The tested workflow assumes the server executable is exactly `$HOME/saturatr/sender/saturatr`.

## Collect a trace

Start a fresh no-argument server in a separate server terminal, as the normal user. The workflow expects exactly one server process owned by that user, with an empty newly created log.

```sh
cd ~/saturatr/logs
../sender/saturatr
```

On the client, substitute your own server IPv4 and SSH user. For a single Wi-Fi connection:

```sh
python3 ~/saturatr/scripts/saturatr_wifi.py run --server SERVER_IPV4 --dev wlp2s0 -- \
  --user SSH_USER --ssh-password --duration 1800 --ping-count 1000 --ping-interval 0.2 \
  --ping-settle 5 --drain-seconds 5 --ssh-timeout 90 --ssh-retries 3 --download-timeout 14400
```

The preflight installs a destination-specific route in `main` and a priority-100 rule; it does not change the default route. It checks the selected interface, route and TCP/22 handshake. Keep the Wi-Fi network unchanged until server stop, Ping and verified download are complete. Use `--key-auth` before `--` for SSH key auth, and omit `--ssh-password` after `--`. Manual single/dual-interface mode is available using `saturatr_workflow.py run --server ... --user ... --local-ip ... --dev ... [--test-ip ... --test-dev ...]` with equivalent options. Manually configure the appropriate routes first. The workflow stops the identified remote server, transfers the log with rsync and verifies SHA-256, then processes and optionally replays the result. A new server is needed for each capture.

**Network cleanup is manual in this release.** After all capture/remote-stop/download operations finish, inspect `ip -4 rule show` and `ip -4 route show table main SERVER_IPV4/32`. Only if they are known to have been created for this capture, remove the rule first, then the Wi-Fi host route:

```sh
sudo ip -4 rule del pref 100 to SERVER_IPV4/32 lookup main
sudo ip -4 route del SERVER_IPV4/32 dev wlp2s0 table main
ip -4 route get SERVER_IPV4
```

If the host route already disappeared after switching networks, do not attempt to recreate it merely to delete it. Preserve preexisting rules/routes and VPN configuration. The current Wi-Fi helper replaces an existing target host route; do not run it if that route is independently managed. Automatic ownership-aware rollback is not implemented. See the Chinese guide for recovery caveats.

## Recover, process and inspect

```sh
python3 ~/saturatr/scripts/saturatr_workflow.py resume ~/saturatr/results/RUN --ssh-password
python3 ~/saturatr/scripts/saturatr_workflow.py process ~/saturatr/results/SESSION --replay
python3 ~/saturatr/scripts/saturatr_workflow.py validate ~/saturatr/results/SESSION
python3 ~/saturatr/scripts/saturatr_workflow.py plot ~/saturatr/results/SESSION
python3 ~/saturatr/scripts/saturatr_workflow.py replay ~/saturatr/results/SESSION
```

Do not resume while a capture is still running. If the original network has changed and post-capture Ping was not yet performed, add `--ping-count 0` to resume rather than mixing RTT from a different network. The default payload is 1400 bytes, IPv4 packet size 1428 bytes. MM opportunity timestamps are calibrated to 1500 bytes; duplicate timestamps are valid. Independent raw origins are not a cross-host clock synchronization. Output includes raw logs, `capture.json`, `ping.json` / `ping.log`, processed traces, reports and bandwidth plots. ICMP is a separate post-capture measurement, not UDP packet loss or concurrent RTT.

For a small review archive:

```sh
python3 ~/saturatr/scripts/saturatr_trace_export_light.py --results ~/saturatr/results --output ~/trace-review.tar.gz
```

Use `saturatr_trace_export.py` for statistics only (or explicit `--include-mm` for full MM timestamps). Keep raw captures local. Review metadata before sharing.

## Build multipath configurations

```sh
python3 ~/saturatr/scripts/saturatr_trace_mpshell.py \
  --fast-session 1796028125 --fast-session 1796043337 \
  --slow-session 1796176470 --slow-session 1796179117 \
  --source-direction both --seed 42 --rtt-stat p10 \
  --downlink ~/mahimahi/traces/24M.down --probe-target 10.0.0.1 --require-icmp
```

Replace the session IDs and probe target for a new testbed. The historical four session IDs are the defaults for reproducibility; they are not shipped as data. `--source-direction both` permits either measured direction as an emulated **uplink**; use `uplink` to restrict source direction. The reverse link is always a fixed trace, not the measured reverse direction. The 180-second nonoverlapping slices use 1-second candidate detection, default low threshold 2 Mbps, reference window ±5 s, ratio 25%, minimum reference 5 Mbps and anchor length ≤3 s. Eligible faults are extended to 5–15 s and capped at 0.5–2 Mbps, subject to the original opportunities. Existing longer faults are preserved. Seeded deletion retains original time distribution; the final opportunity is moved to the period boundary to preserve replay duration. Pair selection prefers complementary faults and defaults to zero overlap, including ±1-second relative shift; inspect the actual counts because a requested number of pairs is not guaranteed. `--no-inject` skips fault extension. The output is a **derived/synthetic** scenario, not a raw measurement.

P10 ICMP RTT / 2 (rounded to integer milliseconds) estimates symmetric fixed one-way delay. Fast–slow pairs also receive a separate synthetic high-heterogeneity profile (default 50 ms minimum one-way gap, equivalent to 100 ms fixed RTT difference). CoDel parameters are packets=500, target=5, interval=100. Retiming reuses the original derived traces:

```sh
python3 ~/saturatr/scripts/saturatr_trace_mpshell.py --retime-from /absolute/run --rtt-stat p10 --require-icmp --probe-target 10.0.0.1
```

## Validate and locate results

```sh
python3 ~/saturatr/scripts/saturatr_trace_mpshell.py --validate-only /absolute/run --runtime-only --only-config fast-slow-01-high-heterogeneity --probe-target 10.0.0.1 --require-icmp
python3 ~/saturatr/scripts/saturatr_trace_mpshell.py --validate-only /absolute/run --runtime-only --probe-target 10.0.0.1 --require-icmp
```

Use a **normal user**, not sudo, for mpshell. The default interactive PTY runs a probe, checks `ingress0`/`ingress1`, source-bound routes, ICMP to a real reachable external target and both exit statuses. The peer addresses need not answer ICMP. `--runtime-only` skips static rechecks; omit it for full static+runtime validation. `--skip-mpshell` performs generation/static checks without runtime; `--verbose` prints individual paths. `--continue-on-failure` is optional after diagnosing failures. The default probe target is specific to the tested network; set `--probe-target` explicitly for your own host.

Run directories under `~/mahimahi/traces/saturatr-derived/` contain `manifest.json`, `pairs.csv`, `rtt-summary.csv`, `rtt-cdf.png`, `static-validation.json`, `mpshell-validation.json`, `traces/`, and `configs/*/config.json` with `uplink-throughput-1s.png` and `comparison-1s.png`. The latter depict opportunity bandwidth, not application goodput. Retimed configs reference earlier traces via absolute paths; retain their source directory.

## Validation status and limitations

On 2026-12-02, the V3.4 capture workflow and V2.6 replay workflow were used on the original Linux testbed. The supplied audit shows 8 source traces, 74 candidate segments, 20 configurations, and 20/20 successful strict topology/route/ICMP runtime checks (zero partial/failures). This evidence is for the historical versions and dataset, not a full saturation replay benchmark. The repository consolidation adds path/session options and removes a hardcoded server address; these changes require deployment regression testing. Full 180-second saturated throughput matching, cross-direction time alignment and underlying capacity identification are not established by the smoke tests. See [`docs/validation.md`](docs/validation.md).

## Maintenance

`sender/` and `infer/` are retained. Canonical scripts are in `scripts/`; experimental historical files and large results stay local. See `examples/mpshell-config.json` for the schema (placeholder paths must be replaced). Rebuild the standalone configurator after script edits using `python3 scripts/build_configurator.py` from the repository root. Run `python3 -m unittest discover -s tests` for offline checks. `saturatr_repo_audit.py --repo ~/saturatr --run /absolute/run --output ~/audit.tar.gz` creates a source-only review bundle; omit `--run` for source only. Inspect before publication.
