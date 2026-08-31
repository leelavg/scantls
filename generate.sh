#!/usr/bin/env bash
set -euo pipefail

# Default configuration
NAMESPACE="${NAMESPACE:-scantls-system}"
TARGET_NAMESPACE="${TARGET_NAMESPACE:-openshift-ingress}"
SCAN_INTERVAL="${SCAN_INTERVAL:-0}"
TIMEOUT="${TIMEOUT:-5}"
EXCLUDE_NAMESPACES="${EXCLUDE_NAMESPACES:-}"
SKIP_PORTS="${SKIP_PORTS:-22,53}"
IMAGE="${IMAGE:-quay.io/leelavg/scantls:latest}"

# TLS Configuration
TLS_VERSIONS="${TLS_VERSIONS:-tls1.3}"
TLS12_CIPHERS="${TLS12_CIPHERS:-ECDHE-RSA-AES128-GCM-SHA256,ECDHE-RSA-AES256-GCM-SHA384}"
TLS12_GROUPS="${TLS12_GROUPS:-secp256r1,X25519}"
TLS13_CIPHERS="${TLS13_CIPHERS:-TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384}"
TLS13_GROUPS="${TLS13_GROUPS:-secp256r1,X25519,X25519MLKEM768}"

# Source user config if exists
if [[ -f config.env ]]; then
  source config.env
fi

# Generate resources.yaml
cat >resources.yaml <<'OUTER_EOF'
#, Namespace for scantls resources
---
apiVersion: v1
kind: Namespace
metadata:
  name: @NAMESPACE@
#, ConfigMap containing TLS scanning script
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: scantls-scripts
  namespace: @NAMESPACE@
data:
  scan-tls.sh: |
    #!/bin/bash
    set -euo pipefail

    # Configuration from environment
    TARGET_NAMESPACE="${TARGET_NAMESPACE:-openshift-ingress}"
    SCAN_INTERVAL="${SCAN_INTERVAL:-0}"
    TIMEOUT="${TIMEOUT:-5}"
    EXCLUDE_NAMESPACES="${EXCLUDE_NAMESPACES:-}"
    SKIP_PORTS="${SKIP_PORTS:-22,53}"
    TLS_VERSIONS="${TLS_VERSIONS:-tls1.3}"
    TLS12_CIPHERS="${TLS12_CIPHERS:-}"
    TLS12_GROUPS="${TLS12_GROUPS:-}"
    TLS13_CIPHERS="${TLS13_CIPHERS:-}"
    TLS13_GROUPS="${TLS13_GROUPS:-}"

    NODE_NAME=$(hostname)

    # Parse comma-separated config into arrays
    IFS=',' read -ra TLS_VERSIONS_ARRAY <<< "$TLS_VERSIONS"
    IFS=',' read -ra TLS12_CIPHERS_ARRAY <<< "$TLS12_CIPHERS"
    IFS=',' read -ra TLS12_GROUPS_ARRAY <<< "$TLS12_GROUPS"
    IFS=',' read -ra TLS13_CIPHERS_ARRAY <<< "$TLS13_CIPHERS"
    IFS=',' read -ra TLS13_GROUPS_ARRAY <<< "$TLS13_GROUPS"
    IFS=',' read -ra SKIP_PORTS_ARRAY <<< "$SKIP_PORTS"

    CSV_HEADER="pod_namespace,pod_name,pod_ip,container_name,port,process,status,tlsversions,tls12ciphers,tls12groups,tls13ciphers,tls13groups,reason"

    # Run crictl on the host through the init (PID 1) namespaces
    crictl() {
        nsenter -t 1 -m -u -n -i /usr/bin/crictl "$@"
    }

    # openssl s_client flag for a TLS version (empty for unknown versions)
    tls_flag() {
        case "$1" in
            tls1.2) echo "-tls1_2" ;;
            tls1.3) echo "-tls1_3" ;;
        esac
    }

    # List target namespaces, one per line
    get_target_namespaces() {
        if [[ "$TARGET_NAMESPACE" != ".all" ]]; then
            # Support both space- and comma-separated namespaces
            echo "$TARGET_NAMESPACE" | tr ' ,' '\n' | grep -v '^$'
            return
        fi

        local all_ns
        all_ns=$(crictl pods -o json 2>/dev/null | jq -r '.items[].metadata.namespace' | sort -u)
        if [[ -z "$EXCLUDE_NAMESPACES" ]]; then
            echo "$all_ns"
        else
            echo "$all_ns" | grep -vxF -f <(echo "$EXCLUDE_NAMESPACES" | tr ',' '\n' | grep -v '^$')
        fi
    }

    # crictl accessors
    get_pods_in_namespace() {
        crictl pods --namespace "$1" -o json 2>/dev/null | jq -r '.items[].id'
    }
    get_pod_info() {
        crictl inspectp -o json "$1" 2>/dev/null
    }
    get_containers_for_pod() {
        crictl ps --pod "$1" -o json 2>/dev/null | jq -r '.containers[].id'
    }
    get_container_netns() {
        crictl inspect -o json "$1" 2>/dev/null | \
            jq -r '.info.runtimeSpec.linux.namespaces[] | select(.type=="network") | .path'
    }

    # List "port:process" for each LISTEN socket in the network namespace.
    # For host network pods, container_pid scopes the result to that container.
    get_listening_ports() {
        local netns="$1" container_pid="$2"
        [[ -z "$netns" ]] && return

        local ss_output
        ss_output=$(nsenter -t 1 -m -u -n -i nsenter --net="$netns" ss -tlnp 2>/dev/null | grep LISTEN) || return
        if [[ -n "$container_pid" ]]; then
            ss_output=$(echo "$ss_output" | grep "pid=$container_pid," || true)
        fi
        [[ -z "$ss_output" ]] && return

        echo "$ss_output" | awk '{
            split($4, addr, ":");
            port = addr[length(addr)];
            if (match($0, /users:\(\("([^"]+)"/, proc)) { process = proc[1] } else { process = "unknown" }
            print port ":" process;
        }' | sort -u
    }

    # --- TLS probes: each succeeds (exit 0) when the feature is supported ---

    test_tls_handshake() {
        local netns="$1" ip="$2" port="$3"
        timeout 2 nsenter -t 1 -m -u -n -i nsenter --net="$netns" \
            openssl s_client -connect "$ip:$port" </dev/null 2>&1 | grep -q "^CONNECTED"
    }

    test_tls_version() {
        local netns="$1" ip="$2" port="$3" version="$4"
        echo "      Testing $version" >&2
        local flag; flag=$(tls_flag "$version")
        timeout "$TIMEOUT" nsenter -t 1 -m -u -n -i nsenter --net="$netns" \
            openssl s_client -connect "$ip:$port" $flag </dev/null 2>&1 | grep -q "^New, TLSv"
    }

    test_tls12_cipher() {
        local netns="$1" ip="$2" port="$3" cipher="$4"
        echo "        Testing cipher: $cipher" >&2
        timeout "$TIMEOUT" nsenter -t 1 -m -u -n -i nsenter --net="$netns" \
            openssl s_client -connect "$ip:$port" -tls1_2 -cipher "$cipher" </dev/null 2>&1 | grep -q "Cipher is"
    }

    test_tls13_cipher() {
        local netns="$1" ip="$2" port="$3" cipher="$4"
        echo "        Testing cipher: $cipher" >&2
        timeout "$TIMEOUT" nsenter -t 1 -m -u -n -i nsenter --net="$netns" \
            openssl s_client -connect "$ip:$port" -tls1_3 -ciphersuites "$cipher" </dev/null 2>&1 | grep -q "Cipher is"
    }

    test_group() {
        local netns="$1" ip="$2" port="$3" version="$4" group="$5"
        echo "        Testing group: $group" >&2
        local flag; flag=$(tls_flag "$version")
        timeout "$TIMEOUT" nsenter -t 1 -m -u -n -i nsenter --net="$netns" \
            openssl s_client -connect "$ip:$port" $flag -groups "$group" </dev/null 2>&1 | grep -qE "(Server|Peer) Temp Key|Negotiated.*: [^<]"
    }

    # Uniform (netns ip port item) wrappers so collect_supported can drive any probe
    test_tls12_group() { test_group "$1" "$2" "$3" tls1.2 "$4"; }
    test_tls13_group() { test_group "$1" "$2" "$3" tls1.3 "$4"; }

    # Echo the space-joined subset of items ($5..) for which test_fn succeeds.
    # test_fn is invoked as: test_fn <netns> <ip> <port> <item>
    collect_supported() {
        local test_fn="$1" netns="$2" ip="$3" port="$4"; shift 4
        local supported=() item
        for item in "$@"; do
            [[ -z "$item" ]] && continue
            if "$test_fn" "$netns" "$ip" "$port" "$item"; then
                supported+=("$item")
            fi
        done
        echo "${supported[*]}"
    }

    # Emit one CSV row from its 13 field arguments
    emit_row() {
        local IFS=,
        echo "$*"
    }

    # Probe a single endpoint and emit its CSV row
    scan_endpoint() {
        local pod_namespace="$1" pod_name="$2" pod_ip="$3" container_name="$4"
        local netns="$5" port="$6" process="$7"
        local status tlsversions="" tls12ciphers="" tls12groups="" tls13ciphers="" tls13groups="" reason=""

        # Skip explicitly excluded ports
        for skip_port in "${SKIP_PORTS_ARRAY[@]}"; do
            if [[ "$port" == "$skip_port" ]]; then
                echo "      Skipped: Port $port in SKIP_PORTS list" >&2
                emit_row "$pod_namespace" "$pod_name" "$pod_ip" "$container_name" "$port" "$process" \
                    SKIPPED NA NA NA NA NA "Port in SKIP_PORTS list"
                return
            fi
        done

        # A port that doesn't complete a handshake isn't serving TLS
        if ! test_tls_handshake "$netns" "$pod_ip" "$port"; then
            echo "      No TLS detected on port $port" >&2
            emit_row "$pod_namespace" "$pod_name" "$pod_ip" "$container_name" "$port" "$process" \
                NO_TLS NA NA NA NA NA "No TLS handshake"
            return
        fi

        status="OK"
        local supported_versions=() version
        for version in "${TLS_VERSIONS_ARRAY[@]}"; do
            [[ -z "$version" ]] && continue
            test_tls_version "$netns" "$pod_ip" "$port" "$version" || continue
            supported_versions+=("$version")
            case "$version" in
                tls1.2)
                    tls12ciphers=$(collect_supported test_tls12_cipher "$netns" "$pod_ip" "$port" "${TLS12_CIPHERS_ARRAY[@]}")
                    tls12groups=$(collect_supported test_tls12_group "$netns" "$pod_ip" "$port" "${TLS12_GROUPS_ARRAY[@]}")
                    ;;
                tls1.3)
                    tls13ciphers=$(collect_supported test_tls13_cipher "$netns" "$pod_ip" "$port" "${TLS13_CIPHERS_ARRAY[@]}")
                    tls13groups=$(collect_supported test_tls13_group "$netns" "$pod_ip" "$port" "${TLS13_GROUPS_ARRAY[@]}")
                    ;;
            esac
        done

        tlsversions="${supported_versions[*]}"
        [[ ${#supported_versions[@]} -gt 0 ]] && reason="Supports: ${supported_versions[*]}"

        # Empty columns are reported as NA
        local var
        for var in tlsversions tls12ciphers tls12groups tls13ciphers tls13groups reason; do
            [[ -n "${!var}" ]] || printf -v "$var" NA
        done

        emit_row "$pod_namespace" "$pod_name" "$pod_ip" "$container_name" "$port" "$process" \
            "$status" "$tlsversions" "$tls12ciphers" "$tls12groups" "$tls13ciphers" "$tls13groups" "$reason"
    }

    # Scan every target endpoint once, writing results to a timestamped CSV
    main() {
        local start_time timestamp result_file
        start_time=$(date +%s)
        timestamp=$(date -u +"%Y%m%d-%H%M%S")
        result_file="/tmp/scantls-results-${timestamp}.csv"

        echo "Starting TLS scan on node: $NODE_NAME" >&2
        echo "Start time: $(date -u +"%Y-%m-%d %H:%M:%S UTC")" >&2
        echo "Target namespace: $TARGET_NAMESPACE" >&2
        echo "TLS versions: $TLS_VERSIONS" >&2
        echo "Writing results to: ${result_file}" >&2

        echo "$CSV_HEADER" > "${result_file}"

        for ns in $(get_target_namespaces); do
            echo "Scanning namespace: $ns" >&2
            for pod_id in $(get_pods_in_namespace "$ns"); do
                local pod_info
                pod_info=$(get_pod_info "$pod_id")
                [[ -z "$pod_info" ]] && continue

                local pod_name pod_namespace pod_ip
                pod_name=$(echo "$pod_info" | jq -r '.status.metadata.name')
                pod_namespace=$(echo "$pod_info" | jq -r '.status.metadata.namespace')
                pod_ip=$(echo "$pod_info" | jq -r '.status.network.ip // empty')

                # Host network pods have no pod IP; the node IP is used below
                echo "  Scanning pod: $pod_name (IP: ${pod_ip:-<host-network>})" >&2

                for container_id in $(get_containers_for_pod "$pod_id"); do
                    local netns container_name container_pid=""
                    netns=$(get_container_netns "$container_id")
                    container_name=$(crictl inspect -o json "$container_id" 2>/dev/null | jq -r '.status.metadata.name')

                    # Host network pods share the node netns; scope ports by container PID
                    if [[ -z "$netns" ]]; then
                        echo "    Host network pod detected, filtering by container PID" >&2
                        netns="/proc/1/ns/net"
                        container_pid=$(crictl inspect -o json "$container_id" 2>/dev/null | jq -r '.info.pid')
                        local node_ip
                        node_ip=$(hostname -I | awk '{print $1}')
                        [[ -n "$node_ip" ]] && pod_ip="$node_ip"
                    fi

                    for port_info in $(get_listening_ports "$netns" "$container_pid"); do
                        IFS=':' read -r port process <<< "$port_info"
                        echo "    Testing port: $port ($process)" >&2
                        scan_endpoint "$pod_namespace" "$pod_name" "$pod_ip" "$container_name" "$netns" "$port" "$process" >> "${result_file}"
                    done
                done
            done
        done

        local end_time duration row_count
        end_time=$(date +%s)
        duration=$((end_time - start_time))
        row_count=$(($(wc -l < "${result_file}") - 1))
        echo "Scan complete" >&2
        echo "End time: $(date -u +"%Y-%m-%d %H:%M:%S UTC")" >&2
        echo "Duration: ${duration}s ($(date -u -d @${duration} +"%H:%M:%S"))" >&2
        echo "Total rows: ${row_count}" >&2
        echo "Result file: ${result_file}" >&2
        echo "" >&2
        echo "=== CSV Results ===" >&2
        cat "${result_file}"
        echo "" >&2
        echo "=== End of Results ===" >&2
    }

    # One-shot when SCAN_INTERVAL is 0, otherwise loop forever
    if [[ "$SCAN_INTERVAL" -eq 0 ]]; then
        main
        echo "Scan complete. Sleeping indefinitely to preserve logs..." >&2
        sleep infinity
    else
        while true; do
            main
            echo "Sleeping for $SCAN_INTERVAL seconds..." >&2
            sleep "$SCAN_INTERVAL"
        done
    fi
#, ServiceAccount for scantls pods
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: scantls
  namespace: @NAMESPACE@
#, SecurityContextConstraints for privileged scanning
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: scantls-scc
allowHostDirVolumePlugin: true
allowHostPID: true
allowPrivilegedContainer: true
allowedCapabilities:
  - SYS_ADMIN
  - NET_ADMIN
runAsUser:
  type: RunAsAny
seLinuxContext:
  type: RunAsAny
fsGroup:
  type: RunAsAny
users:
  - system:serviceaccount:@NAMESPACE@:scantls
#, DaemonSet for TLS scanning on each node
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: scantls
  namespace: @NAMESPACE@
spec:
  selector:
    matchLabels:
      app: scantls
  template:
    metadata:
      labels:
        app: scantls
    spec:
      serviceAccountName: scantls
      hostPID: true
      tolerations:
      - operator: Exists
      containers:
      - name: scanner
        image: @IMAGE@
        command: ["/bin/bash"]
        args: ["/scripts/scan-tls.sh"]
        env:
        - name: TARGET_NAMESPACE
          value: "@TARGET_NAMESPACE@"
        - name: SCAN_INTERVAL
          value: "@SCAN_INTERVAL@"
        - name: TIMEOUT
          value: "@TIMEOUT@"
        - name: EXCLUDE_NAMESPACES
          value: "@EXCLUDE_NAMESPACES@"
        - name: SKIP_PORTS
          value: "@SKIP_PORTS@"
        - name: TLS_VERSIONS
          value: "@TLS_VERSIONS@"
        - name: TLS12_CIPHERS
          value: "@TLS12_CIPHERS@"
        - name: TLS12_GROUPS
          value: "@TLS12_GROUPS@"
        - name: TLS13_CIPHERS
          value: "@TLS13_CIPHERS@"
        - name: TLS13_GROUPS
          value: "@TLS13_GROUPS@"
        securityContext:
          privileged: true
        volumeMounts:
        - name: crio-sock
          mountPath: /var/run/crio/crio.sock
          readOnly: true
        - name: netns
          mountPath: /var/run/netns
          mountPropagation: HostToContainer
        - name: proc
          mountPath: /host/proc
          readOnly: true
        - name: scripts
          mountPath: /scripts
          readOnly: true
      volumes:
      - name: crio-sock
        hostPath:
          path: /var/run/crio/crio.sock
          type: Socket
      - name: netns
        hostPath:
          path: /var/run/netns
          type: DirectoryOrCreate
      - name: proc
        hostPath:
          path: /proc
          type: Directory
      - name: scripts
        configMap:
          name: scantls-scripts
          defaultMode: 0755
OUTER_EOF

# Substitute all variables in one sed command
# Use a backup suffix for portability (BSD/macOS sed requires an arg after -i;
# GNU sed accepts it too), then remove the backup.
sed -i.bak \
  -e "s|@NAMESPACE@|${NAMESPACE}|g" \
  -e "s|@IMAGE@|${IMAGE}|g" \
  -e "s|@TARGET_NAMESPACE@|${TARGET_NAMESPACE}|g" \
  -e "s|@SCAN_INTERVAL@|${SCAN_INTERVAL}|g" \
  -e "s|@TIMEOUT@|${TIMEOUT}|g" \
  -e "s|@EXCLUDE_NAMESPACES@|${EXCLUDE_NAMESPACES}|g" \
  -e "s|@SKIP_PORTS@|${SKIP_PORTS}|g" \
  -e "s|@TLS_VERSIONS@|${TLS_VERSIONS}|g" \
  -e "s|@TLS12_CIPHERS@|${TLS12_CIPHERS}|g" \
  -e "s|@TLS12_GROUPS@|${TLS12_GROUPS}|g" \
  -e "s|@TLS13_CIPHERS@|${TLS13_CIPHERS}|g" \
  -e "s|@TLS13_GROUPS@|${TLS13_GROUPS}|g" \
  resources.yaml
rm -f resources.yaml.bak

echo "Generated resources.yaml successfully"
echo "Deploy with: oc apply --server-side -f resources.yaml"
