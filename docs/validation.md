# Validation evidence

The local audit supplied on 2026-12-02 recorded repository baseline `599fe9f1faca141d599cc07e738ef0d7e282cb86` and the following historical checks:

- Static: PASS; 8 sources, 74 segments, 20 configs.
- Runtime: 20/20 PASS, 0 partial, 0 fail. Each audited record has returncode 0, timeout false, topology_ok/route_ok/icmp_ok true and require_icmp true.
- One manually inspected high-heterogeneity case used ingress0/ingress1 and real external target 10.0.0.1; bound ICMP reached the target 10/10 on each path. Observed minimum RTTs were 25.286 and 124.503 ms, a 99.217 ms difference, close to the configured fixed RTT gap of 100 ms.

This is historical evidence for V2.6, not a fresh runtime test of the consolidated package. The new options, canonical filenames and HTML require regression checks. No raw captures, IP-bearing capture metadata, or machine-specific absolute paths are published here. Smoke tests are not full saturated throughput tests. The historical noninteractive mpshell command mode returned 1 even for `/bin/true`; interactive PTY is the default. Virtual peer ping failures are not evidence that an emulated path cannot forward packets. Use a real reachable target and ordinary user permissions.
