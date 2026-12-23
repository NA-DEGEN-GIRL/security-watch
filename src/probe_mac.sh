#!/bin/bash
# security-watch remote probe for a macOS host. Read-only: it changes nothing on the host.
# Needs no sudo: the unified log, `netstat -anv` and `ps` show other users' activity
# to an admin account. Written for the system bash 3.2.
# Usage: bash -s -- <since_unix_epoch>
# Output: one record per line, "<KEY> <fields...>", parsed by security-watch.
export LC_ALL=C
SINCE="${1:-$(( $(date +%s) - 86400 ))}"
PRIV='^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.)'
START=$(date -r "$SINCE" '+%Y-%m-%d %H:%M:%S')

echo "META platform darwin"
echo "META hostname $(scutil --get LocalHostName 2>/dev/null || hostname -s)"
echo "META os macOS $(sw_vers -productVersion 2>/dev/null) ($(sw_vers -buildVersion 2>/dev/null))"
echo "META uptime $(uptime | sed -E 's/.*up +//; s/, *[0-9]+ users?.*//')"
echo "META root no"

# --- authentication events since SINCE (library chatter "proc[pid]: (lib) ..." dropped) ---
if LOG=$(log show --start "$START" --info --style syslog --predicate \
    'process == "sshd" || process == "sshd-session" || process == "sshd-auth" || process == "sudo" || process == "screensharingd"' 2>/dev/null); then
  echo "META journal ok"
else
  echo "META journal limited"
fi
LOG=$(printf '%s\n' "$LOG" | grep -E '\]: ' | grep -vE '\]: \(')
SSHLOG=$(printf '%s\n' "$LOG" | grep -E ' sshd(-session|-auth)?\[')
FAIL=$(printf '%s\n' "$SSHLOG" | grep -E "Failed |Invalid user|Connection closed by (invalid|authenticating) user|Disconnected from (invalid|authenticating) user|Unable to negotiate|banner exchange|maximum authentication|Received disconnect from .*\[preauth\]")
IPS=$(printf '%s\n' "$FAIL" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}')
PUB=$(printf '%s\n' "$IPS" | grep . | grep -vE "$PRIV")
echo "SSHFAIL $(printf '%s\n' "$FAIL" | grep -c .) $(printf '%s\n' "$PUB" | grep -c .) $(printf '%s\n' "$PUB" | grep . | sort -u | wc -l | tr -d ' ')"
printf '%s\n' "$IPS" | grep . | sort | uniq -c | sort -rn | head -5 | while read -r c ip; do echo "SSHFAILTOP $c $ip"; done
printf '%s\n' "$FAIL" | grep -oE "(Invalid user|Failed password for( invalid user)?) [^ ]+" | awk '{print $NF}' | sort | uniq -c | sort -rn | head -5 | while read -r c u; do echo "SSHFAILUSER $c $u"; done
printf '%s\n' "$SSHLOG" | grep -oE "Accepted [a-z-]+ for [^ ]+ from [^ ]+" | awk '{print $4, $2, $6}' | sort | uniq -c | sort -rn | head -20 | while read -r c u m ip; do echo "ACCEPT $c $u $m $ip"; done
echo "SUDOFAIL $(printf '%s\n' "$LOG" | grep -E ' sudo\[' | grep -cE 'incorrect password attempt|authentication failure')"
# Screen Sharing / Remote Management logins: "Authentication: FAILED :: User Name: x :: Viewer Address: ip"
VNC=$(printf '%s\n' "$LOG" | grep -E ' screensharingd\[' | grep -E 'Authentication: (FAILED|SUCCEEDED)')
VIPS=$(printf '%s\n' "$VNC" | grep 'FAILED' | grep -oE 'Viewer Address: [^ ]+' | awk '{print $3}')
VPUB=$(printf '%s\n' "$VIPS" | grep . | grep -vE "$PRIV")
echo "VNCFAIL $(printf '%s\n' "$VIPS" | grep -c .) $(printf '%s\n' "$VPUB" | grep -c .) $(printf '%s\n' "$VPUB" | grep . | sort -u | wc -l | tr -d ' ')"
printf '%s\n' "$VNC" | grep 'SUCCEEDED' | sed -E 's/.*User Name: (.*) :: Viewer Address: ([^ ]+).*/\1 \2/' | tr ' ' '\t' \
  | awk -F'\t' 'NF>=2{u=$1; for(i=2;i<NF;i++) u=u"_"$i; print u, $NF}' | sort | uniq -c | sort -rn | head -10 | while read -r c u ip; do echo "VNCLOGIN $c $u $ip"; done

# --- protections ---
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
if [ -x "$FW" ]; then
  "$FW" --getglobalstate 2>/dev/null | grep -qE 'enabled|State = [12]' && echo "FIREWALL appfw active" || echo "FIREWALL appfw inactive"
fi
echo "FILEVAULT $(fdesetup status 2>/dev/null | head -1 | grep -qi 'is On' && echo on || echo off)"
echo "SIP $(csrutil status 2>/dev/null | grep -qi 'status: enabled' && echo enabled || echo disabled)"
echo "GATEKEEPER $(spctl --status 2>/dev/null | grep -q 'assessments enabled' && echo enabled || echo disabled)"
U=$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null) && echo "AUTOLOGIN $U"
X=$(xprotect version 2>/dev/null | grep -oE 'Installed: [0-9-]+' | awk '{print $2}')
[ -n "$X" ] && echo "XPROTECT $(xprotect version 2>/dev/null | grep -oE 'Version: [0-9]+' | awk '{print $2}') $(( ( $(date +%s) - $(date -j -f '%Y-%m-%d' "$X" +%s 2>/dev/null || date +%s) ) / 86400 ))"
for k in CriticalUpdateInstall ConfigDataInstall; do
  v=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate "$k" 2>/dev/null) && [ "$v" = 0 ] && echo "AUTOUPDATE off $k"
done
D=$(launchctl getenv DYLD_INSERT_LIBRARIES 2>/dev/null); [ -n "$D" ] && echo "DYLDENV $D"

# --- listening sockets (non-loopback). netstat -anvl names the owning process for
# every user without root; a name may contain spaces (joined with _) ---
{ netstat -anvl -p tcp 2>/dev/null; netstat -anvl -p udp 2>/dev/null; } | awk '
  { proto = $1; sub(/[46]+$/, "", proto)
    if (proto == "tcp") { if ($6 != "LISTEN") next; s = 11 }
    else if (proto == "udp") { if ($5 != "*.*") next; s = 10 }
    else next
    n = split($4, a, "."); port = a[n]; addr = substr($4, 1, length($4) - length(port) - 1)
    if (port == "*" || addr ~ /^(127\.|::1$|fe80::1%lo0)/) next
    p = $s; for (i = s + 1; i <= NF - 8; i++) p = p "_" $i; sub(/:[0-9]+$/, "", p); if (p == "") p = "?"
    print "LISTEN", proto, addr, port, p }' | sort -u

# --- accounts, keys, sensitive files ---
dscl . -list /Users UniqueID 2>/dev/null | awk '$2 == 0 {print "UID0 " $1}'
dscl . -list /Users UserShell 2>/dev/null | awk '$2 !~ /(nologin|false)$/ {print "SHELLUSER " $1}'
dscl . -read /Groups/admin GroupMembership 2>/dev/null | tr ' ' '\n' | grep -v '^GroupMembership:' | grep . | while read -r u; do echo "ADMIN $u"; done
for h in /var/root /Users/*; do
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -r "$f" ] && ssh-keygen -lf "$f" 2>/dev/null | awk -v f="$f" '{c=""; for(i=3;i<NF;i++) c=c" "$i; print "AUTHKEY " f " " $2 c}'
  done
done
for f in /etc/sudoers /etc/sudoers.d/* /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* /etc/pam.d/sshd /etc/pam.d/sudo /etc/pam.d/sudo_local /etc/pam.d/login; do
  [ -f "$f" ] && echo "MTIME $f $(stat -f %m "$f")"
done
grep -vE '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | awk '$2 != "localhost" && $2 != "broadcasthost"' | head -60 | while read -r l; do echo "HOSTS $l"; done
profiles list 2>/dev/null | grep -oE 'profileIdentifier: [^ ]+' | awk '{print "PROFILE user " $2}'

# --- suspicious executables (/tmp is /private/tmp on macOS) ---
ps -axo pid=,comm= 2>/dev/null | awk '{p = $1; sub(/^ *[0-9]+ +/, ""); if ($0 ~ /^\/(private\/)?(tmp|var\/tmp)\/|^\/Users\/Shared\//) print "TMPEXE " p " " $0}' | head -10
# new files that are really executable (Mach-O or #! script), not just +x data files
find /private/tmp /private/var/tmp /Users/Shared -xdev -type f -perm -u+x -newermt "$START" ! -path "*/.git/*" 2>/dev/null | head -200 | while IFS= read -r f; do
  case "$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" in cffaedfe|cefaedfe|cafebabe|feedfacf|2321*) echo "TMPFILE $f";; esac
done | head -10

# --- persistence: launchd jobs, cron, shell startup files ---
for d in /Library/LaunchDaemons /Library/LaunchAgents /Users/*/Library/LaunchAgents; do
  for f in "$d"/*.plist; do
    [ -f "$f" ] && echo "LAUNCHD ${f// /_} $(shasum -a 256 < "$f" 2>/dev/null | cut -c1-10)"
  done
done
crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | while IFS= read -r l; do echo "CRON $(id -un) $(printf '%s' "$l" | shasum -a 256 | cut -c1-10) $(printf '%s' "$l" | cut -c1-60)"; done
for f in /etc/crontab /etc/zshrc /etc/zprofile /etc/zshenv /etc/profile /etc/bashrc /etc/paths /etc/paths.d/* \
         "$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zshrc" "$HOME/.zlogin" "$HOME/.bash_profile" "$HOME/.profile"; do
  [ -f "$f" ] && echo "FILEHASH $f $(shasum -a 256 < "$f" 2>/dev/null | cut -c1-10)"
done
# SIP protects /usr, /bin and /System; elsewhere a set-uid program is unusual
find /usr/local /opt /Users/Shared /private/tmp /private/var/tmp -xdev -type f -perm -4000 2>/dev/null | head -100 | while IFS= read -r f; do echo "SUID ${f// /_}"; done

echo "END"
