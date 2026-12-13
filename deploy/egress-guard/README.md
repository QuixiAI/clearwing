# Clearwing Host Egress-Guard Overlay

Opt-in Linux host firewall overlay (`dnsmasq` + `ipset` + `iptables` `DOCKER-USER`) for enforcing fail-closed egress scope on Docker-based Clearwing workers.

## Security Model

1. **Fail-Closed Bootstrap**: `entrypoint.sh` installs a blanket `DROP` rule at the top of `DOCKER-USER` for `WORKER_SUBNET` *before* constructing `ipset` tables, `dnsmasq` config, or allowlist rules. If any setup step fails, the blanket `DROP` stays in place. It is removed only after all rules and `dnsmasq` are verified healthy.
2. **Hardcoded Resolver Interception (Port-53 DNAT)**: UDP and TCP port-53 traffic from `WORKER_SUBNET` to any resolver other than `DNSMASQ_IP` is transparently DNATed to `DNSMASQ_IP:53`. Non-allowlisted domains return `NXDOMAIN`; allowlisted domains dynamically populate the `clearwing_allow_v4` `ipset`.
3. **Gateway Filtering (`EGRESS_FILTER_GATEWAY=1`)**: Setting `EGRESS_FILTER_GATEWAY=1` additionally drops worker traffic destined to the Docker bridge gateway, link-local (`169.254.0.0/16`), loopback, and RFC1918 private ranges (except DNS to `DNSMASQ_IP:53`).
4. **Atomic Scope Export (`export-scope.sh`)**: Exports authorized targets from a SQLite database via a temporary file in the destination directory followed by an atomic `mv -f`. Refuses to overwrite the allowlist with an empty file unless `--allow-empty` is explicitly supplied.

## Usage

### 1. Export Scope from SQLite

```bash
./export-scope.sh \
  --db /var/lib/clearwing/clearwing.db \
  --out ./scope/scope.txt
```

To intentionally clear all targets:

```bash
./export-scope.sh \
  --db /var/lib/clearwing/clearwing.db \
  --out ./scope/scope.txt \
  --allow-empty
```

### 2. Start the Overlay

```bash
EGRESS_FILTER_GATEWAY=1 \
WORKER_SUBNET=172.30.0.0/24 \
DNSMASQ_IP=172.30.0.1 \
docker compose -f docker-compose.egress.yml up -d --build
```
