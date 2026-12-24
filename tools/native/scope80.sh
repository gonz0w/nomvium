#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Only on the disposable, single-user OpenBSD 8.0 snapshots.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ]
[ "$(id -u)" = 0 ]
[ -f /mnt2/cases.csv ]
uname -a
date -u
sha256 /bsd /usr/sbin/unbound /usr/sbin/nsd /mnt2/client
# As in 8.0 /etc/netstart, this also assigns ::1.
set -x
ifconfig lo0 inet 127.0.0.1/8
link() {
    ifconfig "$1" inet "10.58.$2.$3/24" up
    ifconfig "$1" inet6 "fd58:$2::$3/64"
}
case "$1" in
resolver)
    # Terminate both source subnets on one guest-local interface so
    # both clients reach the listener without enabling IP forwarding.
    ifconfig veb0 create
    ifconfig vport0 create
    ifconfig vio0 up
    ifconfig vio1 up
    ifconfig veb0 add vio0 add vio1 add vport0 up
    link vport0 1 1
    ifconfig vport0 inet alias 10.58.2.1/24
    ifconfig vport0 inet6 alias fd58:2::1/64
    link vio2 3 1
    mkdir /var/unbound/scope
    cp /mnt2/client /root/client
    chmod 500 /root/client
    chown _unbound:_unbound /var/unbound/scope
    cp /mnt2/anchor /var/unbound/scope/anchor
    chmod 644 /var/unbound/scope/anchor
    cat > /var/scope.conf <<'EOF'
server:
    interface: 10.58.1.1@15353
    interface: fd58:1::1@15353
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 10.58.1.0/24 allow
    access-control: fd58:1::/64 allow
    username: "_unbound"
    chroot: ""
    directory: "/var/unbound/scope"
    pidfile: "/var/unbound/scope/unbound.pid"
    logfile: ""
    use-syslog: no
    log-queries: yes
    # Include the echoed EDNS question on ACL refusals for exact replay.
    ede: yes
    num-threads: 1
    outgoing-range: 64
    num-queries-per-thread: 32
    trust-anchor-file: "/var/unbound/scope/anchor"
    local-zone: "test." nodefault
    local-zone: "home.arpa." nodefault
    local-zone: "100.51.198.in-addr.arpa." nodefault
    domain-insecure: "home.arpa."
    domain-insecure: "100.51.198.in-addr.arpa."
    qname-minimisation: no
    serve-expired: no
    prefetch: no
remote-control:
    control-enable: yes
    control-interface: /var/unbound/scope/control.sock
    control-use-cert: no
stub-zone:
    name: "home.arpa."
    stub-addr: 10.58.3.2@15455
    stub-first: no
stub-zone:
    name: "100.51.198.in-addr.arpa."
    stub-addr: 10.58.3.2@15455
    stub-first: no
forward-zone:
    name: "."
    forward-addr: 10.58.3.2@15454
    forward-first: no
EOF
    if [ -f /mnt2/access ]; then
        ifconfig vport0 inet alias 10.58.4.1/24
        ifconfig vport0 inet6 alias fd58:4::1/64
        ifconfig vport0 inet alias 10.58.5.1/24
        ifconfig vport0 inet6 alias fd58:5::1/64
        sed '/^stub-zone:/,$d' /var/scope.conf > /var/access.conf
        cat >> /var/access.conf <<'EOF'
server:
    access-control: 10.58.4.0/24 allow
    access-control: fd58:4::/64 allow
    tls-cert-bundle: "/var/peer.pem"
    verbosity: 3
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 10.58.3.2@18530#upstream.test
    forward-first: no
EOF
        cp /var/access.conf /var/scope.conf
        touch /var/peer.pem
    fi
    if [ -f /mnt2/public.zone ]; then
        cat >> /var/scope.conf <<'EOF'
server:
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: fc00::/7
    private-domain: "office.public.test."
    private-domain: "office.secure.test."
    private-domain: "home.arpa."
EOF
    fi
    if [ -f /mnt2/parent.zone ]; then
        # Iteration begins at a local parent. No default forwarding route.
        sed -e '/^stub-zone:/,$d' -e '/    log-queries:/d' \
            -e '/    qname-minimisation:/d' /var/scope.conf > /var/initial.conf
        cat >> /var/initial.conf <<'EOF'
stub-zone:
    name: "test."
    stub-addr: 10.58.3.2@15454
    stub-first: no
server:
    qname-minimisation-strict: yes
EOF
        cp /var/initial.conf /var/scope.conf
        cp /var/initial.conf /var/expired.conf
        printf '    val-override-date: %s\n' "$(cat /mnt2/clock)" >> /var/expired.conf
        unbound-checkconf /var/expired.conf
        for option in log-queries log-replies val-permissive-mode; do
            [ "$(unbound-checkconf -o "$option" /var/initial.conf)" = no ]
        done
        [ "$(unbound-checkconf -o qname-minimisation /var/initial.conf)" = yes ]
        sha256 /var/initial.conf /var/expired.conf
    fi
    unbound-checkconf /var/scope.conf
    unbound -V
    sha256 /var/scope.conf
    ;;
upstream)
    cp /mnt2/client /root/client
    chmod 500 /root/client
    link vio0 3 2
    mkdir /var/scope
    chmod 755 /var/scope
    cp /mnt2/*.zone /var/scope/
    chmod 644 /var/scope/*.zone
    ports="15454 15455"
    if [ -f /mnt2/access ]; then ports="15454 15455 53"; fi
    if [ -f /mnt2/parent.zone ]; then ports="15454 53"; fi
    for port in $ports; do
        dir=/var/scope/$port
        mkdir "$dir"
        chown _nsd:_nsd "$dir"
        cat > "$dir.conf" <<EOF
server:
    ip-address: 10.58.3.2
    port: $port
    username: "_nsd"
    chroot: ""
    zonesdir: "/var/scope"
    pidfile: "$dir/nsd.pid"
    logfile: "$dir/nsd.log"
    zonelistfile: "$dir/zone.list"
    xfrdfile: "$dir/xfrd.state"
    xfrdir: "$dir"
remote-control:
    control-enable: no
EOF
    done
    if [ -f /mnt2/parent.zone ]; then
        cat >> /var/scope/15454.conf <<'EOF'
zone:
    name: "test."
    zonefile: "parent.zone"
EOF
        cat >> /var/scope/53.conf <<'EOF'
zone:
    name: "secure.test."
    zonefile: "active.zone"
EOF
        cp /var/scope/secure.zone /var/scope/active.zone
    else
        cat >> /var/scope/15454.conf <<'EOF'
zone:
    name: "secure.test."
    zonefile: "secure.zone"
EOF
        cat >> /var/scope/15455.conf <<'EOF'
zone:
    name: "home.arpa."
    zonefile: "private.zone"
zone:
    name: "100.51.198.in-addr.arpa."
    zonefile: "reverse.zone"
EOF
        if [ -f /mnt2/public.zone ]; then
            cat >> /var/scope/15454.conf <<'EOF'
zone:
    name: "public.test."
    zonefile: "public.zone"
EOF
        fi
    fi
    if [ -f /mnt2/access ]; then
        # A separate normal DNS listener stays reachable throughout TLS faults.
        sed '/ip-address: 10.58.3.2/a\
    ip-address: fd58:3::2\
    minimal-responses: yes' /var/scope/53.conf > /var/scope/plain.conf
        mv /var/scope/plain.conf /var/scope/53.conf
        cat >> /var/scope/53.conf <<'EOF'
zone:
    name: "secure.test."
    zonefile: "secure.zone"
EOF
    fi
    nsd -v
    for port in $ports; do
        nsd-checkconf "/var/scope/$port.conf"
        sha256 "/var/scope/$port.conf"
    done
    ;;
allowed|denied)
    if [ "$1" = allowed ]; then
        link vio0 1 2
        if [ -f /mnt2/access ]; then
            ifconfig vio0 inet alias 10.58.4.2/24
            ifconfig vio0 inet6 alias fd58:4::2/64
        fi
    else
        link vio0 2 2
        if [ -f /mnt2/access ]; then
            ifconfig vio0 inet alias 10.58.5.2/24
            ifconfig vio0 inet6 alias fd58:5::2/64
        fi
        route -n add -host 10.58.1.1 10.58.2.1
        route -n add -inet6 -host fd58:1::1 fd58:2::1
    fi
    cp /mnt2/client /root/client
    chmod 500 /root/client
    ;;
*) exit 1 ;;
esac
sleep 3
ifconfig -a
netstat -rn
