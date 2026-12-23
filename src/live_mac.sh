#!/bin/bash
# security-watch live feed for a macOS host. Read-only, no sudo, system bash 3.2.
# Same records as live_linux.sh: unified-log SSH/sudo/Screen Sharing events as they
# happen ("EV - <host> <proc>[pid]: <message>", the time is the moment of arrival) and,
# every INTERVAL seconds, the inbound TCP connections ("CONNS" block), the programs
# holding outbound connections ("O" lines) and newly started processes ("P" lines).
# What counts as suspicious is decided by security-watch, not here.
# Usage: bash -s -- <interval_seconds>
export LC_ALL=C
INTERVAL="${1:-5}"
PRIV='^(10[.]|127[.]|0[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|169[.]254[.]|::1$|fe[89ab]|f[cd])'
trap 'trap - EXIT; kill 0 2>/dev/null' EXIT HUP TERM INT PIPE

(
  log stream --info --style syslog --predicate \
      'process == "sshd" || process == "sshd-session" || process == "sshd-auth" || process == "sudo" || process == "screensharingd"' 2>/dev/null \
    | grep --line-buffered -E '\]: ' \
    | grep --line-buffered -vE '\]: \(' \
    | sed -l -E 's/^[0-9-]+ [0-9:.+-]+ +/EV - /'
) &

# `comm` is the executable path and may contain spaces, so it is read in its own ps call.
procs() {
  ps -axo pid=,ppid=,comm= 2>/dev/null | sed 's/^/C /'
  ps -axo pid=,args= 2>/dev/null | sed 's/^/A /'
}

PREV=""
while :; do
  NOW=$(date +%s)
  echo "CONNS $NOW" || break
  # netstat -anvl (-l: without it long IPv6 addresses are cut off, which makes them
  # unreadable): local/remote as "addr.port", owning "process:pid" in field 11 (a name
  # may contain spaces, so it runs up to the 8 fixed columns at the end). An established
  # socket is inbound only if a listener on its local port matches its address family
  # (tcp4/tcp6, or tcp46 for both), its address (or *), and its owner: an accepted socket
  # belongs to the listening program, or to what launchd started for a socket it holds.
  # A port number alone is not enough: an outbound IPv4 connection's random local port
  # can equal the port of an IPv6-only listener of another program.
  netstat -anvl -p tcp 2>/dev/null | awk -v T="$NOW" -v PRIV="$PRIV" '
    $1 !~ /^tcp/ { next }
    { n = split($4, a, "."); lp = a[n]; la = substr($4, 1, length($4) - length(lp) - 1)
      n = split($5, b, "."); rp = b[n]; ra = substr($5, 1, length($5) - length(rp) - 1)
      p = $11; for (i = 12; i <= NF - 8; i++) p = p "_" $i; sub(/:[0-9]+$/, "", p); if (p == "") p = "?" }
    $6 == "LISTEN" { if (la !~ /^(127\.|::1$)/) { nl[lp]++; lf[lp, nl[lp]] = $1; la_[lp, nl[lp]] = la; lpr[lp, nl[lp]] = p }; next }
    $6 == "ESTABLISHED" { c[++m] = la "\t" lp "\t" ra "\t" rp "\t" p "\t" $1 }
    function inbound(la, lp, p, fam,   j, lfam) {
      for (j = 1; j <= nl[lp]; j++) {
        lfam = lf[lp, j]
        if (lfam != "tcp46" && lfam != fam) continue
        if (la_[lp, j] != "*" && la_[lp, j] != la) continue
        if (lpr[lp, j] == p || lpr[lp, j] == "launchd") return 1
      }
      return 0
    }
    END {
      for (i = 1; i <= m; i++) {
        split(c[i], f, "\t"); la = f[1]; lp = f[2]; ra = f[3]; rp = f[4]; p = f[5]
        sub(/^::ffff:/, "", ra); sub(/%.*/, "", ra)
        if (ra ~ /^(127\.|::1$)/) continue
        if (inbound(la, lp, p, f[6])) {
          if (la != ra) print "CONN tcp", la ":" lp, ra ":" rp, p
        } else if (ra !~ PRIV && !((p " " rp) in seen)) {
          seen[p " " rp] = 1; out[++k] = "O\t" T "\t" p "\t" ra "\t" rp
        }
      }
      for (i = 1; i <= k; i++) print out[i]
    }'
  echo "CONNS_END" || break

  # Processes started since the last tick (everything on the first one). bash 3.2
  # misparses a pipeline inside <(...), so the result goes through a variable.
  OUTP=$(procs | awk -v prev="$PREV" -v T="$NOW" -v self="$$" '
    function base(s) { sub(/.*\//, "", s); return s }
    function ours(p, d) { for (d = 0; d < 8 && p > 1; d++) { if (p == self) return 1; p = pp[p] } return 0 }
    BEGIN { n = split(prev, a, " "); for (i = 1; i <= n; i++) old[a[i]] = 1 }
    $1 == "C" { p = $2; pp[p] = $3; s = $0; sub(/^C +[0-9]+ +[0-9]+ +/, "", s); exe[p] = s; order[++m] = p; next }
    $1 == "A" { p = $2; s = $0; sub(/^A +[0-9]+ +/, "", s); gsub(/\t/, " ", s); ar[p] = s; next }
    END {
      for (i = 1; i <= m; i++) {
        p = order[i]; all = all " " p
        if ((p in old) || p <= 1 || ours(p)) continue
        print "P\t" T "\t" p "\t" pp[p] "\t" base(exe[p]) "\t" base(exe[pp[p]]) "\t-\t" exe[p] "\t" substr(ar[p], 1, 600)
      }
      print "PIDS" all
    }')
  PREV=$(printf '%s\n' "$OUTP" | sed -n 's/^PIDS//p')
  printf '%s\n' "$OUTP" | grep -v '^PIDS' || :
  sleep "$INTERVAL" || break
done
