#!/bin/sh
# tundravm boot probe (plan 5.2 item 7): what this profile's declarations promise, checked
# from inside the guest. One "tundravm-probe: <check> ok|fail|skip <detail>" line per check.
set -u
passed=0
failed=0
check=
say() { echo "tundravm-probe: $*"; }
ok() { passed=$((passed + 1)); say "$check ok $*"; }
fail() { failed=$((failed + 1)); say "$check fail $*"; }
skip() { say "$check skip $*"; }
probe_series() {
    sink=$1
    keep=$2
    shift 2
    if ! command -v promtool >/dev/null 2>&1; then
        skip "no promtool in the image to ask the sink $sink"
        return
    fi
    waited=0
    while :; do
        names=$(promtool query labels "$sink" __name__ 2>/dev/null) || names=
        missing=
        for name in "$@"; do
            printf '%s\n' "$names" | grep -qxF "$name" || missing="$missing $name"
        done
        [ -z "$missing" ] && break
        if [ "$waited" -ge 90 ]; then
            fail "the sink at $sink holds no$missing after 90s: a rule whose expression selects nothing records nothing; journalctl -u image-metrics -u metrics-export says why"
            return
        fi
        sleep 1
        waited=$((waited + 1))
    done
    dropped=$(printf '%s\n' "$names" | grep -Evx "$keep" | tr '\n' ' ')
    if [ -n "$dropped" ]; then
        fail "the sink at $sink holds series the keep-list drops: $dropped"
        return
    fi
    instances=$(promtool query labels "$sink" instance 2>/dev/null | grep . | tr '\n' ' ')
    key=$(cat /run/tundravm/instance-key.pub 2>/dev/null || true)
    if [ "$instances" != "$key " ]; then
        fail "the sink at $sink labels its series instance=${instances:-none}, not this boot's instance key $key: metrics-export reads it from /run/tundravm/instance-key.env; journalctl -u metrics-export"
        return
    fi
    ok "the sink at $sink holds only what export= keeps, instance=$key: $(printf '%s\n' "$names" | grep . | tr '\n' ' ')"
}
probe_cmdline() {
    line=" $(cat /proc/cmdline) "
    missing=
    for parameter in "$@"; do
        case $line in *" $parameter "*) ;; *) missing="$missing $parameter" ;; esac
    done
    if [ -z "$missing" ]; then
        ok "$*"
    else
        fail "missing:$missing: the kernel did not boot the UKI's own command line; boot the UKI without a loader that replaces it (cat /proc/cmdline)"
    fi
}
probe_dns() {
    name=$1
    if ! command -v getent >/dev/null 2>&1; then
        skip "no getent in the image to resolve with"
        return
    fi
    if protocols=$(resolvectl status --no-pager 2>/dev/null | sed -n 's/^ *Protocols: //p' | head -n 1) &&
        [ -n "$protocols" ]; then
        case " $protocols " in
            *" +DNSOverTLS "*) ;;
            *) fail "resolvectl status says $protocols, not +DNSOverTLS: systemd-resolved does not read TeeBase's resolved.conf.d; journalctl -u systemd-resolved"; return ;;
        esac
    fi
    waited=0
    until answer=$(getent ahostsv4 "$name" 2>&1); do
        if [ "$waited" -ge 30 ]; then
            fail "$name does not resolve after 30s: systemd-resolved reaches its resolvers on 853/tcp only (DNSOverTLS=yes), so the output chain must accept it; journalctl -u systemd-resolved"
            return
        fi
        sleep 1
        waited=$((waited + 1))
    done
    address=$(echo "$answer" | head -n 1 | cut -d ' ' -f 1)
    peer=
    for table in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$table" ] || continue
        while read -r _ _ remote state _; do
            [ "${remote##*:}" = 0355 ] && [ "$state" != 0A ] || continue
            peer=${remote%:*}
            if [ "${#peer}" -eq 8 ]; then
                set -- $(echo "$peer" | sed 's/\(..\)\(..\)\(..\)\(..\)/0x\4 0x\3 0x\2 0x\1/')
                peer=$(printf '%d.%d.%d.%d' "$@")
            fi
            break 2
        done <"$table"
    done
    if [ -z "$peer" ]; then
        fail "$name resolved to $address, but nothing is connected to port 853: the answer did not come over TLS; journalctl -u systemd-resolved"
    else
        ok "DNSOverTLS=yes${protocols:+ ($protocols)}: $name is $address, resolved over TLS to $peer:853"
    fi
}
probe_rootfs() {
    layout=$1
    size=${2:-}
    mount=
    while read -r line; do
        set -- $line
        [ "$5" = / ] && mount=${line#* - }
    done </proc/self/mountinfo
    set -- $mount
    fstype=${1:-}
    options=${3:-}
    if [ "$layout" = verity ]; then
        device=
        for dm in /sys/block/dm-*; do
            [ -e "$dm/dm/name" ] && [ "$(cat "$dm/dm/name")" = root ] || continue
            device="${dm##*/} uuid=$(cat "$dm/dm/uuid") ro=$(cat "$dm/ro")"
        done
        case $device in
            *" uuid=CRYPT-VERITY-"*" ro=1") ;;
            "") fail "no device-mapper device named root: the initrd did not open the verity root; journalctl -b -u systemd-veritysetup@root.service"; return ;;
            *) fail "the root device is $device, not a read-only dm-verity target"; return ;;
        esac
        case $fstype,$options, in
            overlay,*,lowerdir=/sysroot,*) ;;
            *) fail "/ is $fstype ($options), not the overlay systemd.volatile=overlay stacks on /sysroot"; return ;;
        esac
        if touch /usr/bin/.tundravm-probe 2>/dev/null; then
            rm -f /usr/bin/.tundravm-probe
            ok "overlay on the erofs root under dm-verity (${device%% *}, read-only); a write under /usr/bin lands in the overlay"
        else
            fail "a write under /usr/bin is refused: the overlay's upper layer is not writable"
        fi
        return
    fi
    case $fstype in
        rootfs|tmpfs) ;;
        *) fail "/ is $fstype, not the initrd's tmpfs: the OS is not in the UKI's initrd"; return ;;
    esac
    if [ -z "$size" ]; then
        ok "$fstype"
    else
        case ,$options, in
            *,size=${size}k,*) ok "$fstype, size=${size}k" ;;
            *) fail "/ is $fstype ($options), not capped at size=${size}k: systemd-remount-fs did not apply /etc/fstab's RootFS.initramfs(max_size=); journalctl -u systemd-remount-fs.service" ;;
        esac
    fi
}
probe_service() {
    state=$(systemctl show -P ActiveState "$1")
    waited=0
    while [ "$state" = activating ] && [ "$waited" -lt 30 ]; do
        sleep 1
        waited=$((waited + 1))
        state=$(systemctl show -P ActiveState "$1")
    done
    result=$(systemctl show -P Result "$1")
    if [ "$state" = active ]; then
        ok active
    elif [ "$state" = inactive ] && [ "$result" = success ] &&
        [ "$(systemctl show -P ExecMainExitTimestampMonotonic "$1")" != 0 ]; then
        ok "exited 0"
    elif [ "$state" = inactive ] && [ "$result" = success ]; then
        fail "never started: a unit it requires failed; systemctl list-dependencies $1"
    elif systemctl status --no-pager -n 20 "$1" 2>&1 | grep -Eq 'CAPABILIT|EPERM|Operation not permitted'; then
        fail "$state ($result): a denied capability; grant it with Hardening.preset(..., capabilities=[...]); journalctl -u $1 says which"
    else
        fail "$state ($result): journalctl -u $1 says why"
    fi
}
probe_endpoint() {
    if ! command -v curl >/dev/null 2>&1; then
        skip "no curl in the image to ask the endpoint"
        return
    fi
    nonce=$(tr -d '-' </proc/sys/kernel/random/uuid)
    waited=0
    while :; do
        said=$(curl -ksS --max-time 10 "https://127.0.0.1:$1/evidence?nonce=$nonce" 2>&1) || true
        case $said in
            *"\"nonce\":\"$nonce\""*22757365725f64617461223a2241414141434756755a48427661573530*) ok "listening, evidence answers nonce $nonce, caller endpoint"; return ;;
            *"\"nonce\":\"$nonce\""*) fail "evidence for nonce $nonce on :$1 is not quoted for caller endpoint: journalctl -u tdxs says who asked"; return ;;
        esac
        [ "$waited" -ge 30 ] && break
        sleep 1
        waited=$((waited + 1))
    done
    fail "no evidence for nonce $nonce on :$1: journalctl -u $2 -u tdxs; ${said:-no answer}"
}
probe_active() {
    state=$(systemctl show -P ActiveState "$1")
    if [ "$state" = active ]; then ok active; else fail "$state: $2"; fi
}
probe_port() {
    hex=$(printf '%04X' "$2")
    want=0A
    [ "$1" = udp ] && want=07
    waited=0
    while :; do
        for table in /proc/net/"$1" /proc/net/"$1"6; do
            [ -r "$table" ] || continue
            while read -r _ local _ state _; do
                if [ "$state" = "$want" ] && [ "${local##*:}" = "$hex" ]; then
                    ok listening
                    return
                fi
            done <"$table"
        done
        [ "$waited" -ge 30 ] && break
        sleep 1
        waited=$((waited + 1))
    done
    fail "nothing listens on $2/$1 after 30s: the service must bind every port expose= names, or drop it from expose="
}
probe_volume() {
    if ! command -v findmnt >/dev/null 2>&1; then
        skip "no findmnt in the image (util-linux)"
        return
    fi
    mount=$1
    encrypted=$2
    held=$3
    owned=${4:-}
    owner=
    if [ -n "$owned" ]; then
        owner=", owner none"
        waited=0
        until findmnt -n --mountpoint "$mount" >/dev/null 2>&1 || [ "$waited" -ge 30 ]; do
            sleep 1
            waited=$((waited + 1))
        done
        if [ -r "$owned" ]; then
            read -r _ _ fingerprint _ <"$owned" || true
            owner=", owner ${fingerprint:-none}"
        fi
        if [ -r "$owned.mismatch" ]; then
            fail "$(cat "$owned.mismatch"): the host rewrote its header, so it stays closed; keep the disk and attach it to an instance you attested"
            return
        fi
    fi
    set -- $(findmnt -n -o FSTYPE,SOURCE --mountpoint "$mount" 2>/dev/null)
    if [ $# -lt 2 ] && [ "$held" = operator ]; then
        skip "locked until \`tundravm secrets unlock INSTANCE ${owned##*/}\`$owner"
    elif [ $# -lt 2 ] && [ "$held" = broker ]; then
        skip "locked until its broker releases the key"
    elif [ $# -lt 2 ]; then
        fail "nothing is mounted at $mount: unlock it (tundravm secrets unlock INSTANCE VOLUME) or read journalctl -u runtime-init.service"
    elif [ "$1" != ext4 ]; then
        fail "$mount is $1 on $2, not ext4: disk-setup formats ext4, so this is not the volume"
    elif [ "$encrypted" = no ]; then
        ok "ext4 on $2"
    else
        device=$(readlink -f "$2")
        uuid=$(cat "/sys/class/block/${device##*/}/dm/uuid" 2>/dev/null || true)
        case $uuid in
            CRYPT-*) ok "ext4 on $2, dm-crypt$owner" ;;
            *) fail "$mount is on $2, not a dm-crypt device: an encrypted volume mounts from its LUKS mapping; journalctl -u runtime-init.service" ;;
        esac
    fi
}
probe_locked() {
    command -v findmnt >/dev/null 2>&1 || return 1
    findmnt -n --mountpoint "$1" >/dev/null 2>&1 && return 1
    case $3 in
        operator) skip "locked: it starts once \`tundravm secrets unlock INSTANCE $2\` opens $1" ;;
        *) skip "locked: it starts once the broker releases the key of $2" ;;
    esac
}
probe_egress() {
    if ! command -v bash >/dev/null 2>&1; then
        skip "no bash to send a datagram with"
        return
    fi
    if said=$(bash -c 'printf x >"/dev/udp/$0/$1"' "$1" "$2" 2>&1); then
        fail "a datagram to $1:$2/udp left the guest: the output chain does not drop it; systemctl status nftables.service, and check Network(egress=Egress(...))"
        return
    fi
    case $said in
        *"not permitted"*) ok "refused by the output chain (Operation not permitted)" ;;
        *) skip "a datagram to $1:$2/udp failed before the firewall ($(echo "$said" | tail -n 1)): no route, so the deny is untested" ;;
    esac
}
probe_hostset() {
    if ! command -v nft >/dev/null 2>&1; then
        skip "no nft in the image"
        return
    fi
    waited=0
    while :; do
        held=
        for set in "$2" "$3"; do
            elements=$(nft list set inet filter "$set" 2>/dev/null | tr -d '\n\t' | tr -s ' ' |
                sed -n 's/.*elements = { *\([^}]*[^ }]\) *}.*/\1/p')
            [ -z "$elements" ] || held="$held${held:+, }$elements"
        done
        if [ -n "$held" ]; then
            ok "$1 holds $held"
            return
        fi
        if [ "$waited" -ge 90 ]; then
            fail "$1 resolved to nothing after 90s, so its rules accept no address: egress-resolve fills $2 and $3 through systemd-resolved; journalctl -u egress-resolve.service"
            return
        fi
        sleep 1
        waited=$((waited + 1))
    done
}
probe_time() {
    if ! command -v chronyc >/dev/null 2>&1; then
        skip "no chronyc in the image"
        return
    fi
    waited=0
    while :; do
        sources=$(chronyc -N sources 2>/dev/null)
        for name in "$@"; do
            line=$(echo "$sources" | grep -E "^\^[*+] +$name " | head -n 1)
            if [ -n "$line" ]; then
                ok "$(echo "$line" | tr -s ' ')"
                return
            fi
        done
        if [ "$waited" -ge 90 ]; then
            seen=$(for name in "$@"; do echo "$sources" | grep -E "^.. +$name "; done | tr -s ' ' | paste -sd ';' -)
            fail "no NTS source selected after 90s (${seen:-chronyc lists none of $*}): chrony's key exchange (TCP 4460) and NTP (UDP 123 as _chrony) must pass the output chain; chronyc -N authdata"
            return
        fi
        sleep 1
        waited=$((waited + 1))
    done
}
probe_metadata() {
    if ! command -v setpriv >/dev/null 2>&1 || ! command -v bash >/dev/null 2>&1; then
        skip "no setpriv or bash to send a datagram as $1"
        return
    fi
    group=$2
    [ "$group" = - ] && group=$(id -g "$1" 2>/dev/null)
    if [ -z "$group" ]; then
        fail "no user $1 in the image: the service runs as a user lowering declares; journalctl -u nftables.service"
        return
    fi
    if said=$(setpriv --reuid "$1" --regid "$group" --clear-groups bash -c 'printf x >"/dev/udp/$0/80"' "$3" 2>&1); then
        verdict=sent
    else
        case $said in *"not permitted"*) verdict=refused ;; *) verdict=failed ;; esac
    fi
    case $4/$verdict in
        no/refused) ok "refused for $1:$group (Operation not permitted): it declares no Egress(metadata=True)" ;;
        no/sent) fail "a datagram from $1:$group to $3 left the guest: the output chain must drop the metadata server for a service that does not declare it; systemctl status nftables.service" ;;
        yes/sent) ok "a datagram from $1:$group to $3 left the guest: its egress names the metadata server" ;;
        yes/refused) fail "refused for $1:$group, whose egress names $3: the ruleset lacks its rule, or the user or group differs; nft list chain inet filter output" ;;
        *) skip "a datagram to $3 failed before the firewall ($(echo "$said" | tail -n 1)): no route, so the rule is untested" ;;
    esac
}
probe_upload() {
    hex=$(printf '%04X' "$4")
    waited=0
    while :; do
        state=$(systemctl show -P ActiveState "$1")
        if [ "$state" = active ] && grep -q '^LAST_CURSOR=' "$3" 2>/dev/null; then
            ok "active, uploaded to $2 (its cursor is in $3)"
            return
        fi
        sockets=" "
        for fd in /proc/"$(systemctl show -P MainPID "$1")"/fd/*; do
            link=$(readlink "$fd" 2>/dev/null) || continue
            case $link in socket:\[*\]) link=${link#socket:[} sockets="$sockets${link%]} " ;; esac
        done
        for table in /proc/net/tcp /proc/net/tcp6; do
            [ "$state" = active ] && [ -r "$table" ] || continue
            while read -r _ _ remote st _ _ _ _ _ inode _; do
                case $sockets in *" $inode "*) ;; *) continue ;; esac
                if [ "$st" = 01 ] && [ "${remote##*:}" = "$hex" ]; then
                    ok "active, streaming to $2 (its connection to port $4 is open)"
                    return
                fi
            done <"$table"
        done
        [ "$waited" -ge 30 ] && break
        sleep 1
        waited=$((waited + 1))
    done
    sub=$(systemctl show -P SubState "$1")
    said=$(journalctl -b -q -o cat -u "$1" 2>/dev/null | grep -F "Upload to $2" | tail -n 1)
    case $state/$sub in
        active/*) fail "active, but not connected to port $4 after 30s and nothing uploaded: systemd-journal-upload reads no journal${said:+ ($said)}; journalctl -u $1 says why" ;;
        */auto-restart*)
            if [ -n "$said" ]; then
                ok "retrying every 5s: $said"
            else
                fail "restarting without trying $2: systemd-journal-upload refuses its arguments; journalctl -u $1 says why"
            fi
            ;;
        *) fail "$state ($sub): an exporter retries an unreachable sink, it does not stop; journalctl -u $1 says why" ;;
    esac
}
probe_agent() {
    if command -v promtool >/dev/null 2>&1; then
        if ! said=$(promtool check config ${3:-} --syntax-only "$2" 2>&1); then
            fail "promtool check config ${3:+$3 }$2: $(echo "$said" | tail -n 1): this Prometheus refuses what PrometheusRemoteWrite renders"
            return
        fi
        parsed="promtool check config ${3:+$3 }accepts $2"
    else
        waited=0
        while :; do
            said=$(journalctl -b -q -o cat -u "$1" 2>/dev/null |
                grep -E 'Completed loading of configuration file|Error loading config' | tail -n 1)
            [ -n "$said" ] || [ "$waited" -ge 30 ] && break
            sleep 1
            waited=$((waited + 1))
        done
        case $said in
            *"Error loading config"*)
                fail "Prometheus refuses $2: $said"
                return
                ;;
            "")
                fail "Prometheus logged no 'Completed loading of configuration file' in 30s: journalctl -u $1 says why"
                return
                ;;
        esac
        parsed="Prometheus loaded $2"
    fi
    state=$(systemctl show -P ActiveState "$1")
    retry=$(journalctl -b -q -o cat -u "$1" 2>/dev/null | grep -F 'retrying' | tail -n 1)
    if [ "$state" = active ]; then
        ok "active, $parsed${retry:+; retrying the sink: $retry}"
    else
        fail "$state ($(systemctl show -P SubState "$1")): $parsed, but the agent does not run; journalctl -u $1 says why"
    fi
}
probe_nowait() {
    exporters=
    while [ "$1" != -- ]; do
        exporters="$exporters $1"
        shift
    done
    shift
    waiting=
    for exporter in $exporters; do
        after=" $(systemctl show --value -p RequiredBy,RequisiteOf,BoundBy,Before "$exporter" | tr '\n' ' ') "
        for unit in "$@"; do
            case $after in *" $unit "*) waiting="$waiting $unit ($exporter)" ;; esac
        done
    done
    if [ -z "$waiting" ]; then
        ok "$# services start without waiting on them"
    else
        fail "waiting:$waiting: nothing may wait on an exporter, whose sink can be away; drop it from that service's requires="
    fi
}
probe_hardening() {
    if ! command -v systemd-analyze >/dev/null 2>&1; then
        skip "no systemd-analyze in the image"
        return
    fi
    exposure=$(systemd-analyze security --no-pager "$1" 2>/dev/null |
        sed -n 's/.*Overall exposure level for [^:]*: \([0-9][0-9]*\.[0-9]\).*/\1/p')
    if [ -z "$exposure" ]; then
        fail "systemd-analyze security $1 printed no exposure level: run it in the guest for its error"
    elif [ "$(echo "$exposure" | tr -d .)" -le "$(echo "$2" | tr -d .)" ]; then
        ok "exposure $exposure, ceiling $2 ($3)"
    else
        fail "exposure $exposure over the $3 ceiling $2: a directive the preset sets does not hold; systemd-analyze security $1 lists each"
    fi
}
probe_symbols() {
    if [ ! -r /proc/kallsyms ]; then
        skip "no /proc/kallsyms (CONFIG_KALLSYMS=n): no symbols to read"
        return
    fi
    present=
    for symbol in "$@"; do
        if grep -Eq " $symbol([[:space:]]|\$)" /proc/kallsyms; then present="$present $symbol"; fi
    done
    if [ -z "$present" ]; then
        ok "$# symbols absent"
    else
        fail "present:$present: the running kernel is not the one built with those options off; rebuild, and check Kernel.build(config=...)"
    fi
}
probe_modules() {
    if [ ! -e /proc/modules ]; then
        ok "no loadable modules"
        return
    fi
    allowed=" $* "
    grew=yes
    while [ "$grew" = yes ]; do
        grew=no
        while read -r name _; do
            case $allowed in *" $name "*) continue ;; esac
            for holder in /sys/module/"$name"/holders/*; do
                case $allowed in *" ${holder##*/} "*) allowed="$allowed$name " grew=yes; break ;; esac
            done
        done </proc/modules
    done
    loaded=0
    outside=
    while read -r name _; do
        loaded=$((loaded + 1))
        case $allowed in *" $name "*) ;; *) outside="$outside $name" ;; esac
    done </proc/modules
    count=0
    shown=
    for name in $outside; do
        count=$((count + 1))
        [ "$count" -le 8 ] && shown="$shown $name"
    done
    [ "$count" -gt 8 ] && shown="$shown (and $((count - 8)) more)"
    if [ "$count" -eq 0 ]; then
        ok "$loaded loaded, each curated or held by one"
    else
        fail "$count loaded beyond the curated set:$shown: add each the image needs to Debian(kernel_modules=[...]), or find what loads it (udev, modprobe.d)"
    fi
}
probe_keys() {
    directory=${1%/*}
    if [ ! -e "$1" ]; then
        fail "no $1: ssh-host-keys.service did not make it; journalctl -u ssh-host-keys.service"
        return
    fi
    set -- "$1" $(stat -c '%U:%G %a' "$directory") $(stat -c '%U:%G %a' "$1")
    if [ "$2" != root:root ] || [ $((0$3 & 022)) -ne 0 ]; then
        fail "$directory is $2 $3: it must be root:root and writable by root only (chown root:root, chmod go-w)"
    elif [ "$4" != root:root ] || [ "$5" != 600 ]; then
        fail "$1 is $4 $5: a host key must be root:root 0600 (chown root:root, chmod 600)"
    else
        ok "$directory root:root $3, ${1##*/} root:root 600"
    fi
}
probe_instance_key() {
    if [ ! -s "$1" ] || [ ! -s "$2" ]; then
        fail "no $1 or $2: tundravm-instance-key.service did not make them; journalctl -u tundravm-instance-key.service"
        return
    fi
    set -- "$1" "$2" $(stat -c '%U:%G %a' "$1")
    pub=$(cat "$2")
    made=$(openssl ec -in "$1" -pubout -conv_form compressed -outform DER 2>/dev/null |
        tail -c 33 | od -An -v -tx1 | tr -d ' \n')
    if [ "$3" != root:root ] || [ "$4" != 600 ]; then
        fail "$1 is $3 $4: the instance key must be root:root 0600; only tundravm-instance-key.service writes it"
    elif [ "$made" != "$pub" ]; then
        fail "$2 is not the public key of $1: something besides tundravm-instance-key.service wrote one; journalctl -u tundravm-instance-key.service"
    else
        ok "root:root 600, pub $pub"
    fi
}
probe_root() {
    said=$(stat -c '%U:%G %a' /)
    if [ "$said" = "root:root 755" ]; then
        ok "0755 root:root"
    else
        fail "/ is $said: it must be root:root 0755, or anyone writes beside /etc and sshd refuses every key under /etc/ssh; journalctl -u tundravm-root-mode.service"
    fi
}
[ "${1:-}" = again ] && say "again: a held volume opened"
check=mode
mode=$(cat /run/tundravm/mode 2>/dev/null || true)
case $mode in
    simulated|tdx) ok "$mode" ;;
    *) fail "no mode in /run/tundravm/mode: tdx-evidence.service did not record one; journalctl -u tdx-evidence.service" ;;
esac
check=rtmr
if [ "$mode" = tdx ]; then
    skip "the guest reads RTMR0..2 only from a quote, which tdxs makes; tundravm attest INSTANCE --policy FILE compares them with measurements.json"
else
    skip "no TDX: a simulated guest has no registers to compare with measurements.json"
fi
check=rootfs:initramfs
probe_rootfs initramfs
check=cmdline
probe_cmdline 'mitigations=auto,nosmt' 'spec_store_bypass_disable=on'
check=socket:tdxs.socket
probe_active tdxs.socket 'the socket must listen; systemctl status names why it does not'
check=service:image-metrics.service
probe_service image-metrics.service
check=service:app.service
probe_locked /persistent data operator || probe_service app.service
check=timer:tick.timer
probe_active tick.timer 'the timer must be enabled; systemctl status names why it is not'
check=service:nginx.service
probe_service nginx.service
check=service:journal-sink.service
probe_service journal-sink.service
check=service:metrics-sink.service
probe_service metrics-sink.service
check=port:8080/tcp
probe_locked /persistent data operator || probe_port tcp 8080
check=port:5353/udp
probe_locked /persistent data operator || probe_port udp 5353
check=volume:/persistent
probe_volume /persistent yes operator /run/tundravm/owner/data
check=egress:198.51.100.1:7
probe_egress 198.51.100.1 7
check=egress:time.cloudflare.com
probe_hostset time.cloudflare.com host4_time.cloudflare.com host6_time.cloudflare.com
check=egress:nts.netnod.se
probe_hostset nts.netnod.se host4_nts.netnod.se host6_nts.netnod.se
check=egress:metadata:tdxs
probe_metadata tdxs - 169.254.169.254 no
check=egress:metadata:journal-export
probe_metadata journal-export - 169.254.169.254 no
check=egress:metadata:metrics-export
probe_metadata metrics-export - 169.254.169.254 no
check=egress:metadata:app
probe_metadata app - 169.254.169.254 no
check=egress:metadata:journal-sink
probe_metadata journal-sink - 169.254.169.254 no
check=egress:metadata:metrics-sink
probe_metadata metrics-sink - 169.254.169.254 no
check=dns
probe_dns 'cloudflare-dns.com'
check=time:nts
probe_time time.cloudflare.com nts.netnod.se
check=endpoint:8745
probe_endpoint 8745 tundravm-endpoint.service
check=observability:journal-export.service
probe_upload journal-export.service 'http://127.0.0.1:19532' /var/lib/journal-export/state 19532
check=observability:metrics-export.service
probe_agent metrics-export.service /etc/tundravm/metrics-export.json --agent
check=observability:series
probe_series 'http://127.0.0.1:9091' 'up|node_boot_time_seconds|node_filesystem_avail_bytes|node_filesystem_size_bytes|node_memory_MemAvailable_bytes|node_memory_MemTotal_bytes|node_vmstat_oom_kill|tundravm_system_state|tundravm_units_failed|tundravm_image_digest|tundravm_image_rtmr|tundravm_mode' 'tundravm_image_digest'
check=observability:no-wait
probe_nowait journal-export.service metrics-export.service -- tdxs.service image-metrics.service app.service journal-sink.service metrics-sink.service
check=hardening:journal-export.service
probe_hardening journal-export.service 2.5 static
check=hardening:metrics-export.service
probe_hardening metrics-export.service 2.5 static
check=hardening:app.service
probe_hardening app.service 2.6 jit
check=hardening:journal-sink.service
probe_hardening journal-sink.service 2.5 static
check=hardening:metrics-sink.service
probe_hardening metrics-sink.service 2.5 static
check=kernel:symbols
probe_symbols bond_create fuse_conn_init hibernate __io_uring_cancel l2tp_tunnel_create handle_sysrq kclist_add handle_userfault vhost_dev_init xsk_tx_peek_desc
check=kernel:modules
probe_modules
check=host-keys
probe_keys /etc/dropbear/dropbear_ed25519_host_key
check=root
probe_root
check=key:instance
probe_instance_key /run/tundravm/instance-key.pem /run/tundravm/instance-key.pub
say "done $passed ok $failed fail"
