#!/bin/sh
# NTC-01: bounded, read-only Linux interface counter observation.
LC_ALL=C
export LC_ALL
PATH=${PATH:-/usr/bin:/bin}
export PATH

fail() {
    printf '{"schema_version":"ntc-01/v1","status":"error","error":"%s"}\n' "$1"
    exit 2
}

json_escape() {
    octets=$(printf %s "$1" | od -An -v -tu1) || return 1
    printf '%s\n' "$octets" | awk -v expected="${#1}" '
        { for (i = 1; i <= NF; i++) {
            if ($i !~ /^[0-9]+$/) bad = 1
            code[++count] = $i + 0
            if (code[count] < 32 || code[count] > 126) bad = 1
        } }
        END {
            if (bad || count != expected) exit 1
            for (i = 1; i <= count; i++) {
                n = code[i]
                if (n == 34 || n == 92) printf "\\%c", n
                else printf "%c", n
            }
        }'
}

valid_argument() {
    case "$2" in interface) limit=15 ;; endpoint) limit=64 ;; *) limit=256 ;; esac
    [ "${#1}" -gt 0 ] && [ "${#1}" -le "$limit" ] || return 1
    octets=$(printf %s "$1" | od -An -v -tu1) || return 1
    printf '%s\n' "$octets" | awk -v kind="$2" -v limit="$limit" '
        { for (i = 1; i <= NF; i++) {
            if ($i !~ /^[0-9]+$/) bad = 1
            n = $i + 0
            count++
            if (kind == "interface") {
                if (n < 45 || n > 122 || sprintf("%c", n) !~ /^[A-Za-z0-9_.:-]$/) bad = 1
            } else if (n < 32 || n > 126) bad = 1
        } }
        END {
            if (bad || count < 1 || count > limit) exit 1
        }'
}

read_small() {
    read_value=
    read_state=missing
    # -f follows legitimate sysfs symlinks but refuses FIFO/device fixtures.
    if [ ! -f "$1" ]; then
        [ -r "$1" ] && read_state=failed
        return
    fi
    if [ ! -r "$1" ]; then read_state=failed; return; fi
    if ! octets=$(od -An -v -tu1 -N 65 "$1" 2>/dev/null); then
        read_state=failed
        return
    fi
    if read_value=$(printf '%s\n' "$octets" | awk '
        { for (i = 1; i <= NF; i++) {
            if ($i !~ /^[0-9]+$/) bad = 1
            code[++count] = $i + 0
            if (code[count] < 0 || code[count] > 255) bad = 1
        } }
        END {
            if (bad) exit 1
            for (i = 1; i <= count; i++) {
                n = code[i]
                if (n == 10 && i == count) continue
                if (n < 32 || n > 126) exit 1
            }
            for (i = 1; i <= count; i++) {
                n = code[i]
                if (n == 10 && i == count) continue
                printf "%c", n
            }
        }'); then
        read_state=present
    else
        read_value=
        read_state=invalid
    fi
}

valid_uint64() {
    [ -n "$1" ] || return 1
    printf %s "$1" | awk '
        NR == 1 && /^[0-9]+$/ {
            if (length($0) > 20 || (length($0) > 1 && substr($0,1,1) == "0")) next
            max = "18446744073709551615"
            good = 1
            if (length($0) == 20) {
                for (i = 1; i <= 20; i++) {
                    a = index("0123456789", substr($0,i,1))
                    b = index("0123456789", substr(max,i,1))
                    if (a < b) break
                    if (a > b) { good = 0; break }
                }
            }
        }
        END { if (NR != 1 || !good) exit 1 }'
}

counter() {
    read_small "$1"
    case "$read_state" in
        missing|failed|invalid)
            counter_result="{\"state\":\"$read_state\",\"value\":null}"
            incomplete=1 ;;
        present)
            if valid_uint64 "$read_value"; then
                counter_result="{\"state\":\"ok\",\"value\":\"$read_value\"}"
            else
                counter_result='{"state":"invalid","value":null}'
                incomplete=1
            fi ;;
    esac
}

valid_boot() {
    printf %s "$1" | awk '
        NR == 1 {
            if (length($0) != 36) next
            good = 1
            for (i = 1; i <= 36; i++) {
                c = substr($0, i, 1)
                if (i == 9 || i == 14 || i == 19 || i == 24) {
                    if (c != "-") good = 0
                } else if (c !~ /^[0-9a-f]$/) good = 0
            }
        }
        END { if (NR != 1 || !good) exit 1 }'
}

valid_time() {
    printf %s "$1" | awk '
        NR == 1 {
            if (length($0) != 20) next
            good = 1
            for (i = 1; i <= 20; i++) {
                c = substr($0, i, 1)
                if (i == 5 || i == 8) { if (c != "-") good = 0 }
                else if (i == 11) { if (c != "T") good = 0 }
                else if (i == 14 || i == 17) { if (c != ":") good = 0 }
                else if (i == 20) { if (c != "Z") good = 0 }
                else if (c !~ /^[0-9]$/) good = 0
            }
        }
        END { if (NR != 1 || !good) exit 1 }'
}

timestamp() {
    clock_value=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; rc=$?; printf '.'; exit "$rc") || return 1
    clock_value=${clock_value%.}
    newline='
'
    case "$clock_value" in *"$newline") clock_value=${clock_value%"$newline"} ;; *) return 1 ;; esac
    case "$clock_value" in *"$newline"*) return 1 ;; esac
    valid_time "$clock_value" || return 1
    printf %s "$clock_value"
}

[ "$#" -gt 0 ] || fail invalid_arguments
[ "$#" -le 16 ] || fail too_many_arguments
endpoint=
interfaces=
count=0
sys_root=/sys
proc_root=/proc
while [ "$#" -gt 0 ]; do
    option=$1
    shift
    case "$option" in
        --endpoint-id)
            [ "$#" -gt 0 ] || fail invalid_arguments
            endpoint=$1
            shift
            ;;
        --interface)
            [ "$#" -gt 0 ] || fail invalid_arguments
            iface=$1
            shift
            valid_argument "$iface" interface || fail invalid_interface
            [ "$iface" != . ] && [ "$iface" != .. ] || fail invalid_interface
            case " $interfaces " in *" $iface "*) fail duplicate_interface ;; esac
            count=$((count + 1))
            [ "$count" -le 4 ] || fail too_many_interfaces
            interfaces="$interfaces $iface"
            ;;
        --sys-root|--proc-root)
            [ "$#" -gt 0 ] || fail invalid_arguments
            root=$1
            shift
            case "$root" in /*) ;; *) fail invalid_root ;; esac
            valid_argument "$root" root || fail invalid_root
            if [ "$option" = --sys-root ]; then sys_root=$root; else proc_root=$root; fi
            ;;
        *) fail invalid_arguments ;;
    esac
done
[ "$count" -gt 0 ] || fail missing_interface
valid_argument "$endpoint" endpoint || fail missing_or_invalid_endpoint_identity

read_small "$proc_root/sys/kernel/random/boot_id"
[ "$read_state" != failed ] || fail boot_read_failed
[ "$read_state" = present ] && valid_boot "$read_value" || fail missing_or_invalid_boot_identity
boot_before=$read_value
started=$(timestamp) || fail missing_timestamp

records=
incomplete=0
for iface in $interfaces; do
    base=$sys_root/class/net/$iface
    read_small "$base/ifindex"
    before_index=$read_value
    before_index_state=$read_state
    read_small "$base/iflink"
    before_link=$read_value
    before_link_state=$read_state
    record="{\"interface\":\"$iface\",\"identity\":{"
    counter "$base/statistics/rx_packets"
    counters="\"rx_packets\":$counter_result"
    for field in tx_packets rx_bytes tx_bytes rx_dropped tx_dropped rx_errors tx_errors; do
        counter "$base/statistics/$field"
        counters="$counters,\"$field\":$counter_result"
    done
    read_small "$base/operstate"
    state_observation=$read_state
    case "$read_state:$read_value" in
        present:up|present:down|present:unknown|present:dormant|present:lowerlayerdown|present:notpresent|present:testing)
            state_result="\"$read_value\""
            state_observation=ok ;;
        present:*) state_result=null; state_observation=invalid; incomplete=1 ;;
        *) state_result=null; incomplete=1 ;;
    esac
    read_small "$base/ifindex"
    after_index=$read_value
    after_index_state=$read_state
    read_small "$base/iflink"
    after_link=$read_value
    after_link_state=$read_state
    identity_state=stable
    identity_reason=null
    if [ "$before_index_state" = failed ] || [ "$after_index_state" = failed ] ||
       [ "$before_link_state" = failed ] || [ "$after_link_state" = failed ]; then
        identity_reason=failed
    elif [ "$before_index_state" = invalid ] || [ "$after_index_state" = invalid ] ||
         [ "$before_link_state" = invalid ] || [ "$after_link_state" = invalid ]; then
        identity_reason=invalid
    elif [ "$before_index_state" = missing ] || [ "$after_index_state" = missing ] ||
         [ "$before_link_state" = missing ] || [ "$after_link_state" = missing ]; then
        identity_reason=missing
    elif ! valid_uint64 "$before_index" || ! valid_uint64 "$after_index" ||
         ! valid_uint64 "$before_link" || ! valid_uint64 "$after_link"; then
        identity_reason=invalid
    elif [ "$before_index" != "$after_index" ] || [ "$before_link" != "$after_link" ]; then
        identity_reason=changed
    fi
    if [ "$identity_reason" != null ]; then identity_state=ambiguous; incomplete=1; fi
    if [ "$identity_state" = stable ]; then
        record="$record\"state\":\"stable\",\"reason\":null,\"ifindex\":\"$after_index\",\"iflink\":\"$after_link\"}"
    else
        record="$record\"state\":\"ambiguous\",\"reason\":\"$identity_reason\",\"ifindex\":null,\"iflink\":null}"
    fi
    record="$record,\"operstate\":$state_result,\"operstate_state\":\"$state_observation\",\"counters\":{$counters}}"
    if [ -n "$records" ]; then records="$records,$record"; else records=$record; fi
done
read_small "$proc_root/sys/kernel/random/boot_id"
[ "$read_state" != failed ] || fail boot_read_failed
[ "$read_state" = present ] && valid_boot "$read_value" || fail missing_or_invalid_boot_identity
[ "$read_value" = "$boot_before" ] || fail boot_changed_during_collection
finished=$(timestamp) || fail missing_timestamp
status=ok
[ "$incomplete" -eq 0 ] || status=partial
escaped_endpoint=$(json_escape "$endpoint") || fail serialization_failed
printf '{"schema_version":"ntc-01/v1","status":"%s","endpoint_id":"%s","boot_id":"%s","started_at":"%s","finished_at":"%s","interfaces":[%s]}\n' \
    "$status" "$escaped_endpoint" "$boot_before" "$started" "$finished" "$records"
