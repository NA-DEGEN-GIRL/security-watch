//! Turns a probe snapshot (and its baseline diff) into human-readable findings.

use crate::baseline::Change;
use crate::config::{Kind, Target};
use crate::probe::{is_private_ip, Snapshot};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Alert,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Ok => "정상",
            Level::Info => "정보",
            Level::Warn => "주의",
            Level::Alert => "위험",
        }
    }
}

pub struct Finding {
    pub level: Level,
    pub text: String,
    pub details: Vec<String>,
}

fn f(level: Level, text: impl Into<String>, details: Vec<String>) -> Finding {
    Finding { level, text: text.into(), details }
}

/// `public`/`private` split of `(count, ip, extra)` rows, most frequent first.
fn split_by_ip(rows: Vec<(u64, String, String)>) -> (Vec<(u64, String, String)>, Vec<(u64, String, String)>) {
    let (mut public, mut private): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| !is_private_ip(&r.1));
    public.sort_by(|a, b| b.0.cmp(&a.0));
    private.sort_by(|a, b| b.0.cmp(&a.0));
    (public, private)
}

fn top(rows: &[(u64, String, String)], n: usize) -> Vec<String> {
    let mut v: Vec<String> = rows
        .iter()
        .take(n)
        .map(|(c, ip, extra)| if extra.is_empty() { format!("{ip}  ×{c}") } else { format!("{extra} @ {ip}  ×{c}") })
        .collect();
    if rows.len() > n {
        v.push(format!("… 외 {}개", rows.len() - n));
    }
    v
}

pub fn evaluate(t: &Target, s: &Snapshot, since: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    match t.kind {
        Kind::Local => eval_windows(s, since, &mut out),
        Kind::Remote { lan_only } if s.meta("platform") == Some("darwin") => eval_mac(s, lan_only, &mut out),
        Kind::Remote { lan_only } => eval_linux(s, lan_only, &mut out),
    }
    if !s.complete {
        out.push(f(Level::Warn, "검사 결과를 일부만 받았습니다 (스크립트가 끝까지 실행되지 않음)", vec![]));
    }
    out
}

fn eval_linux(s: &Snapshot, lan_only: bool, out: &mut Vec<Finding>) {
    if s.meta("journal") == Some("limited") {
        out.push(f(Level::Warn, "로그 읽기 권한이 없어 SSH/방화벽 로그를 확인하지 못했습니다", vec![
            "검사 계정을 adm 또는 systemd-journal 그룹에 추가하면 확인할 수 있습니다".into(),
        ]));
    }
    eval_ssh(s, lan_only, out);

    if let Some(r) = s.first("FWBLOCK") {
        if r.num(1) > 0 {
            out.push(f(Level::Info, format!("방화벽이 공인 IP 패킷 {}건을 차단 ({}개 IP)", r.num(1), r.num(2)), vec![
                "인터넷에서 이 서버까지 패킷이 도달했다는 뜻입니다 (포트포워딩된 포트)".into(),
            ]));
        }
    }
    if let Some(r) = s.first("FIREWALL") {
        if r.rest.ends_with("inactive") {
            let lvl = if lan_only { Level::Info } else { Level::Warn };
            out.push(f(lvl, "호스트 방화벽(ufw)이 꺼져 있습니다", vec![]));
        }
    }
    eval_unix_common(s, out);
    if let Some(r) = s.first("PRELOAD") {
        out.push(f(Level::Alert, "/etc/ld.so.preload 가 설정돼 있습니다 (루트킷이 자주 쓰는 수법)", vec![r.rest.clone()]));
    }
    let pkgmod: Vec<String> = s.all("PKGMOD").map(|r| r.rest.clone()).collect();
    if !pkgmod.is_empty() {
        out.push(f(Level::Alert, "핵심 시스템 프로그램이 패키지 원본과 다릅니다 (바꿔치기 의심)", pkgmod));
    }
    if s.first("REBOOT").is_some() {
        out.push(f(Level::Info, "보안 업데이트 적용을 위해 재부팅이 필요합니다", vec![]));
    }
}

/// macOS host: logins from the unified log, then the protections macOS itself offers.
fn eval_mac(s: &Snapshot, lan_only: bool, out: &mut Vec<Finding>) {
    if s.meta("journal") == Some("limited") {
        out.push(f(Level::Warn, "macOS 통합 로그를 읽지 못해 SSH 로그인 기록을 확인하지 못했습니다", vec![
            "검사 계정이 관리자(admin) 계정이어야 다른 프로세스의 로그를 볼 수 있습니다".into(),
        ]));
    }
    eval_ssh(s, lan_only, out);

    if let Some(r) = s.first("VNCFAIL") {
        let (total, public, uniq) = (r.num(0), r.num(1), r.num(2));
        if public > 0 {
            let lvl = if lan_only { Level::Alert } else { Level::Warn };
            out.push(f(lvl, format!("공인 IP에서 화면 공유 로그인 실패 {public}건 ({uniq}개 IP)"), vec![
                "화면 공유(5900)가 인터넷에 노출돼 있습니다. 공유기 포트포워딩을 확인하세요".into(),
            ]));
        } else if total > 0 {
            out.push(f(Level::Warn, format!("화면 공유 로그인 실패 {total}건 (모두 내부망)"), vec![]));
        }
    }
    let vnc: Vec<(u64, String, String)> = s
        .all("VNCLOGIN")
        .map(|r| (r.num(0), r.fields().get(2).unwrap_or(&"").to_string(), r.fields().get(1).unwrap_or(&"").to_string()))
        .collect();
    let (vnc_pub, vnc_priv) = split_by_ip(vnc);
    if !vnc_pub.is_empty() {
        out.push(f(if lan_only { Level::Alert } else { Level::Warn }, "공인 IP에서 화면 공유 로그인 성공, 본인 접속인지 확인하세요", top(&vnc_pub, 5)));
    }
    if !vnc_priv.is_empty() {
        out.push(f(Level::Info, "내부망 화면 공유 로그인", top(&vnc_priv, 3)));
    }

    let listening = |port: &str| s.all("LISTEN").any(|r| r.fields().get(2) == Some(&port));
    let mut sharing = Vec::new();
    if listening("5900") {
        sharing.push("화면 공유(5900)");
    }
    if listening("3283") {
        sharing.push("원격 관리 ARD(3283)");
    }
    if !sharing.is_empty() {
        out.push(f(if lan_only { Level::Info } else { Level::Warn }, format!("원격 화면 접속이 켜져 있습니다: {}", sharing.join(", ")), vec![
            "쓰지 않는다면 시스템 설정 > 일반 > 공유에서 끄는 것이 안전합니다".into(),
        ]));
    }
    if s.first("FIREWALL").is_some_and(|r| r.rest.ends_with("inactive")) {
        out.push(f(if lan_only { Level::Info } else { Level::Warn }, "macOS 방화벽이 꺼져 있습니다", vec![]));
    }
    if s.first("SIP").is_some_and(|r| r.rest == "disabled") {
        out.push(f(Level::Alert, "시스템 무결성 보호(SIP)가 꺼져 있습니다", vec![
            "시스템 파일을 바꿔치기할 수 있는 상태입니다. 직접 끈 것이 아니라면 복구 모드에서 csrutil enable로 켜세요".into(),
        ]));
    }
    if s.first("GATEKEEPER").is_some_and(|r| r.rest == "disabled") {
        out.push(f(Level::Warn, "Gatekeeper(앱 서명 확인)가 꺼져 있습니다", vec![]));
    }
    if let Some(r) = s.first("DYLDENV") {
        out.push(f(Level::Alert, "모든 프로그램에 라이브러리를 끼워 넣는 설정(DYLD_INSERT_LIBRARIES)이 있습니다", vec![r.rest.clone()]));
    }
    let off: Vec<String> = s.all("AUTOUPDATE").filter_map(|r| r.fields().get(1).map(|k| k.to_string())).collect();
    if !off.is_empty() {
        out.push(f(Level::Warn, "보안 응답·XProtect 자동 설치가 꺼져 있습니다", off));
    }
    if let Some(r) = s.first("XPROTECT") {
        if r.num(1) > 30 {
            out.push(f(Level::Warn, format!("XProtect(내장 악성코드 차단) 정의가 {}일째 업데이트되지 않았습니다", r.num(1)), vec![]));
        }
    }
    if s.first("FILEVAULT").is_some_and(|r| r.rest == "off") {
        out.push(f(Level::Info, "디스크 암호화(FileVault)가 꺼져 있습니다", vec![
            "기기를 도난당하면 디스크 내용을 그대로 읽을 수 있습니다. 켜면 재부팅 후 화면에서 한 번 로그인해야 원격 접속이 됩니다".into(),
        ]));
    }
    if let Some(r) = s.first("AUTOLOGIN") {
        out.push(f(Level::Info, format!("자동 로그인이 켜져 있습니다 ({})", r.rest), vec![]));
    }
    eval_unix_common(s, out);
}

/// Checks shared by Linux and macOS hosts.
fn eval_unix_common(s: &Snapshot, out: &mut Vec<Finding>) {
    let uid0: Vec<String> = s.all("UID0").map(|r| r.rest.clone()).filter(|n| n != "root").collect();
    if !uid0.is_empty() {
        out.push(f(Level::Alert, "root 외에 UID 0(관리자 권한) 계정이 있습니다", uid0));
    }
    let tmpexe: Vec<String> = s.all("TMPEXE").map(|r| r.rest.clone()).collect();
    if !tmpexe.is_empty() {
        out.push(f(Level::Alert, "임시 폴더에서 실행 중인 프로그램이 있습니다", tmpexe));
    }
    let tmpfile: Vec<String> = s.all("TMPFILE").map(|r| r.rest.clone()).collect();
    if !tmpfile.is_empty() {
        out.push(f(Level::Warn, "임시 폴더에 새 실행 파일이 생겼습니다", tmpfile));
    }
}

/// SSH brute force, logins and sudo failures (same records on Linux and macOS).
fn eval_ssh(s: &Snapshot, lan_only: bool, out: &mut Vec<Finding>) {
    // SSH brute force / probing
    if let Some(r) = s.first("SSHFAIL") {
        let (total, public, uniq) = (r.num(0), r.num(1), r.num(2));
        let tops: Vec<(u64, String, String)> =
            s.all("SSHFAILTOP").map(|r| (r.num(0), r.fields().get(1).unwrap_or(&"").to_string(), String::new())).collect();
        let (pub_rows, _) = split_by_ip(tops);
        let users: Vec<String> = s.all("SSHFAILUSER").map(|r| r.fields().get(1).unwrap_or(&"").to_string()).collect();
        let mut details = top(&pub_rows, 5);
        if !users.is_empty() {
            details.push(format!("시도한 계정 이름: {}", users.join(", ")));
        }
        if public > 0 && lan_only {
            details.push("공유기 안쪽 서버인데 인터넷에서 SSH 시도가 들어왔습니다. 공유기 포트포워딩/DMZ를 확인하세요".into());
            out.push(f(Level::Alert, format!("공인 IP에서 SSH 접속 시도 {public}건 ({uniq}개 IP)"), details));
        } else if public > 0 {
            out.push(f(Level::Info, format!("인터넷 SSH 무차별 대입 시도 {public}건 ({uniq}개 IP), 성공 기록은 아래 참고"), details));
        } else if total > 0 {
            out.push(f(Level::Info, format!("SSH 로그인 실패 {total}건 (모두 내부망)"), vec![]));
        }
    }

    // Successful SSH logins
    let accepts: Vec<(u64, String, String)> = s
        .all("ACCEPT")
        .map(|r| {
            let x = r.fields();
            (r.num(0), x.get(3).unwrap_or(&"").to_string(), format!("{} ({})", x.get(1).unwrap_or(&""), x.get(2).unwrap_or(&"")))
        })
        .collect();
    let password: Vec<String> = accepts
        .iter()
        .filter(|a| a.2.contains("(password)") || a.2.contains("(keyboard-interactive"))
        .map(|a| format!("{} @ {}  ×{}", a.2, a.1, a.0))
        .collect();
    let (pub_ok, priv_ok) = split_by_ip(accepts);
    if !pub_ok.is_empty() {
        let lvl = if lan_only { Level::Alert } else { Level::Warn };
        out.push(f(lvl, "공인 IP에서 SSH 로그인 성공, 본인 접속인지 확인하세요", top(&pub_ok, 5)));
    }
    if !password.is_empty() {
        out.push(f(Level::Warn, "비밀번호 방식 SSH 로그인이 있습니다 (키 인증만 쓰는 것을 권장)", password));
    }
    if !priv_ok.is_empty() {
        let n: u64 = priv_ok.iter().map(|r| r.0).sum();
        out.push(f(Level::Info, format!("내부망 SSH 로그인 {n}건"), top(&priv_ok, 3)));
    }

    if let Some(r) = s.first("SUDOFAIL") {
        if r.num(0) > 0 {
            out.push(f(Level::Warn, format!("sudo 비밀번호 실패 {}건", r.num(0)), vec![]));
        }
    }
}

fn eval_windows(s: &Snapshot, since: u64, out: &mut Vec<Finding>) {
    let since_overwritten = |key: &str| -> bool {
        let start = s.first("RDPLOGSTART").map(|r| r.num(0)).unwrap_or(0);
        start > since + 60 && s.first(key).is_some()
    };
    let rows = |key: &str| -> Vec<(u64, String, String)> {
        s.all(key).map(|r| (r.num(0), r.fields().get(1).unwrap_or(&"").to_string(), String::new())).collect()
    };

    if let Some(r) = s.first("RDP") {
        if r.rest.starts_with("enabled") {
            if r.rest.contains("nla=0") {
                out.push(f(Level::Warn, "원격 데스크톱(RDP)이 켜져 있고 NLA(사전 인증)가 꺼져 있습니다", vec![]));
            } else {
                out.push(f(Level::Info, "원격 데스크톱(RDP) 켜짐 (NLA 사용)", vec![]));
            }
        }
    }
    let (conn_pub, conn_priv) = split_by_ip(rows("RDPCONN"));
    if !conn_pub.is_empty() {
        let n: u64 = conn_pub.iter().map(|r| r.0).sum();
        let mut d = top(&conn_pub, 5);
        d.push("RDP가 인터넷에 노출돼 있습니다. 공유기 포트포워딩에서 RDP(3389) 규칙을 확인하세요".into());
        out.push(f(Level::Alert, format!("공인 IP에서 RDP 접속 {n}건 ({}개 IP)", conn_pub.len()), d));
    }
    if !conn_priv.is_empty() {
        let n: u64 = conn_priv.iter().map(|r| r.0).sum();
        out.push(f(Level::Info, format!("내부망 RDP 접속 {n}건"), top(&conn_priv, 3)));
    }
    let (fail_pub, _) = split_by_ip(rows("RDPFAIL"));
    if !fail_pub.is_empty() {
        let n: u64 = fail_pub.iter().map(|r| r.0).sum();
        out.push(f(Level::Alert, format!("공인 IP의 RDP 로그인 실패 {n}건 (비밀번호 대입 공격)"), top(&fail_pub, 5)));
    }
    if since_overwritten("RDPCONN") {
        out.push(f(Level::Warn, "RDP 로그가 검사 기간 중에 덮어써졌습니다 (짧은 시간에 접속이 많았다는 뜻)", vec![]));
    }
    let logons: Vec<(u64, String, String)> = s
        .all("RDPLOGON")
        .map(|r| {
            let x = r.fields();
            (r.num(0), x.get(2).unwrap_or(&"").to_string(), x.get(1).unwrap_or(&"").to_string())
        })
        .collect();
    let (logon_pub, logon_priv) = split_by_ip(logons);
    if !logon_pub.is_empty() {
        out.push(f(Level::Warn, "외부 IP에서 RDP 로그인 성공, 본인 접속인지 확인하세요", top(&logon_pub, 5)));
    }
    if !logon_priv.is_empty() {
        out.push(f(Level::Info, "내부망 RDP 로그인", top(&logon_priv, 3)));
    }

    if let Some(r) = s.first("LOGONFAILTOTAL") {
        if r.num(0) > 0 {
            let (p, q) = split_by_ip(rows("LOGONFAIL"));
            let lvl = if p.is_empty() { Level::Warn } else { Level::Alert };
            let mut d = top(&p, 5);
            d.extend(top(&q, 3));
            out.push(f(lvl, format!("Windows 로그인 실패 {}건", r.num(0)), d));
        }
    } else if s.meta("securitylog") == Some("no-admin") {
        out.push(f(Level::Info, "Windows 로그인 실패 기록은 '관리자 권한으로 실행'해야 확인됩니다", vec![]));
    }
    if let Some(r) = s.first("SSHD") {
        if r.rest == "Running" {
            out.push(f(Level::Info, "OpenSSH 서버(sshd)가 실행 중입니다", vec![]));
        }
    }
    if let Some(r) = s.first("DEFENDER") {
        let val = |name: &str| r.fields().into_iter().find_map(|x| x.strip_prefix(name));
        if r.rest.contains("realtime=False") || r.rest.contains("antivirus=False") {
            out.push(f(Level::Warn, "Microsoft Defender 실시간 보호가 꺼져 있습니다", vec![r.rest.clone()]));
        } else {
            if val("tamper=") == Some("False") {
                out.push(f(Level::Warn, "Microsoft Defender 변조 방지(Tamper Protection)가 꺼져 있습니다", vec![
                    "악성코드가 백신을 끄지 못하게 막는 기능입니다. Windows 보안 > 바이러스 및 위협 방지 설정에서 켤 수 있습니다".into(),
                ]));
            }
            let age = val("sigage=").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            if age > 7 {
                out.push(f(Level::Warn, format!("Microsoft Defender 정의 파일이 {age}일째 업데이트되지 않았습니다"), vec![]));
            }
        }
    }
    // "<count> <status> <name> | <path>"; what Defender has not dealt with comes first.
    let mut threats: Vec<(bool, u64, String)> = s
        .all("THREAT")
        .map(|r| {
            let mut p = r.rest.splitn(3, ' ');
            let n = p.next().and_then(|n| n.parse().ok()).unwrap_or(1);
            let (status, settled) = crate::rules::threat_status(p.next().unwrap_or(""));
            let (name, path) = p.next().unwrap_or("").split_once(" |").unwrap_or(("?", ""));
            let times = if n > 1 { format!("  ×{n}") } else { String::new() };
            (settled, n, format!("[{status}] {name} | {}{times}", crate::rules::threat_target(path.trim())))
        })
        .collect();
    if !threats.is_empty() {
        threats.sort_by_key(|t| t.0);
        let total: u64 = threats.iter().map(|t| t.1).sum();
        let open: u64 = threats.iter().filter(|t| !t.0).map(|t| t.1).sum();
        let mut d: Vec<String> = threats.iter().take(8).map(|t| t.2.clone()).collect();
        if threats.len() > 8 {
            d.push(format!("… 외 {}종류", threats.len() - 8));
        }
        let title = if open > 0 {
            d.push("Windows 보안 > 바이러스 및 위협 방지 > 보호 기록에서 조치 결과를 확인하세요".into());
            format!("Microsoft Defender가 악성코드를 탐지했습니다 ({total}건, 조치 확인 필요 {open}건)")
        } else {
            d.push("Defender가 모두 조치했습니다. 직접 실행한 것이 아니면 어디서 왔는지 확인하세요".into());
            format!("Microsoft Defender가 악성코드를 탐지했습니다 ({total}건, 모두 조치됨)")
        };
        out.push(f(Level::Alert, title, d));
    }
    let fw_off: Vec<String> =
        s.all("FIREWALL").filter(|r| r.rest.ends_with("False")).map(|r| r.fields()[0].to_string()).collect();
    if !fw_off.is_empty() {
        out.push(f(Level::Warn, format!("Windows 방화벽이 꺼진 프로필: {}", fw_off.join(", ")), vec![]));
    }
}

fn category(cat: &str) -> (&'static str, Level) {
    match cat {
        "LISTEN" => ("열린 포트", Level::Warn),
        "SHELLUSER" => ("로그인 가능한 계정", Level::Alert),
        "USER" => ("로컬 계정", Level::Alert),
        "UID0" => ("UID 0 계정", Level::Alert),
        "ADMIN" => ("관리자 그룹 구성원", Level::Alert),
        "AUTHKEY" => ("SSH 허용 키(authorized_keys)", Level::Alert),
        "MTIME" => ("중요 설정 파일 수정", Level::Warn),
        "UNIT" => ("systemd 서비스/타이머", Level::Warn),
        "CRON" | "CRONFILE" => ("cron 예약 작업", Level::Warn),
        "AUTORUN" => ("자동 실행 항목(Run 키/시작프로그램)", Level::Warn),
        "TASK" => ("예약 작업(작업 스케줄러)", Level::Warn),
        "SERVICE" => ("자동 시작 서비스", Level::Warn),
        "RDP" => ("원격 데스크톱 설정", Level::Warn),
        "SSHD" => ("OpenSSH 서버 상태", Level::Warn),
        "FIREWALL" => ("방화벽 설정", Level::Warn),
        "PERSIST" => ("시스템 시작 지점(Winlogon/IFEO/LSA 등)", Level::Alert),
        "HOSTS" => ("hosts 파일 항목", Level::Warn),
        "PROXY" => ("시스템 프록시 설정", Level::Warn),
        "SUID" => ("누가 실행해도 root 권한으로 도는 프로그램(SUID)", Level::Alert),
        "FILEHASH" => ("부팅/로그인 때 실행되는 시스템 스크립트", Level::Warn),
        "UNITHASH" => ("systemd 서비스/타이머 내용", Level::Warn),
        "LAUNCHD" => ("macOS 자동 실행 항목(LaunchAgents/LaunchDaemons)", Level::Warn),
        "PROFILE" => ("macOS 구성 프로파일", Level::Alert),
        _ => ("기타", Level::Info),
    }
}

/// One finding per category of baseline changes.
pub fn changes_to_findings(changes: &[Change]) -> Vec<Finding> {
    let mut cats: Vec<&str> = changes.iter().map(|c| c.category.as_str()).collect();
    cats.dedup();
    cats.sort();
    cats.dedup();
    let mut out = Vec::new();
    for cat in cats {
        let (label, add_level) = category(cat);
        let mut level = Level::Info;
        let mut d = Vec::new();
        for c in changes.iter().filter(|c| c.category == cat) {
            // Units that appear or disappear are already reported by the unit list (UNIT).
            if cat == "UNITHASH" && !c.key.contains('/') && (c.old.is_none() || c.new.is_none()) {
                continue;
            }
            let item_level = match cat {
                // User-level systemd units change during normal deploys; report them softly.
                "UNIT" if c.key.starts_with("user:") => Level::Info,
                // Packages install SUID programs under /usr; anywhere else is not normal.
                "SUID" if c.key.starts_with("/usr/") => Level::Warn,
                _ => add_level,
            };
            match (&c.old, &c.new) {
                (None, Some(_)) => {
                    level = level.max(item_level);
                    d.push(format!("+ 새로 생김: {}", c.key));
                }
                (Some(o), Some(n)) => {
                    // A redirected start point is as serious as a new one.
                    level = level.max(if cat == "PERSIST" { item_level } else { item_level.min(Level::Warn) });
                    if matches!(cat, "MTIME" | "FILEHASH" | "UNITHASH" | "LAUNCHD") {
                        d.push(format!("~ 수정됨: {}", c.key));
                    } else {
                        d.push(format!("~ 바뀜: {}  ({o} → {n})", c.key));
                    }
                }
                (Some(_), None) => d.push(format!("- 없어짐: {}", c.key)),
                (None, None) => {}
            }
        }
        if !d.is_empty() {
            out.push(f(level, format!("기준선 대비 변경: {label}"), d));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{diff, items};

    fn changes(before: &str, after: &str) -> Vec<Finding> {
        changes_to_findings(&diff(&items(&Snapshot::parse(before)), &items(&Snapshot::parse(after))))
    }

    #[test]
    fn defender_state_and_detections() {
        let mut out = Vec::new();
        eval_windows(&Snapshot::parse("DEFENDER realtime=True antivirus=True sigage=0 tamper=True\nEND"), 0, &mut out);
        assert!(out.is_empty());
        eval_windows(
            &Snapshot::parse("DEFENDER realtime=True antivirus=True sigage=9 tamper=False\nTHREAT 3 4 Trojan:Win32/Example.A | file:_C:\\x\\a b.exe\nTHREAT 1 1 Trojan:Win32/Example.B | \nEND"),
            0,
            &mut out,
        );
        assert_eq!(out.iter().filter(|f| f.level == Level::Warn).count(), 2);
        let threat = out.iter().find(|f| f.level == Level::Alert).unwrap();
        assert!(threat.text.contains("(4건, 조치 확인 필요 1건)"), "{}", threat.text);
        assert_eq!(threat.details[0], "[조치 기록 없음] Trojan:Win32/Example.B | 대상 정보 없음");
        assert_eq!(threat.details[1], "[제거됨] Trojan:Win32/Example.A | C:\\x\\a b.exe  ×3");
        out.clear();
        eval_windows(&Snapshot::parse("THREAT 1 3 Trojan:Win32/Example.A | file:_C:\\x\\a.exe\nEND"), 0, &mut out);
        assert!(out.iter().any(|f| f.level == Level::Alert && f.text.contains("(1건, 모두 조치됨)")));
    }

    #[test]
    fn modified_core_program_is_an_alert() {
        let mut out = Vec::new();
        eval_linux(&Snapshot::parse("PKGMOD /usr/bin/ssh\nEND"), true, &mut out);
        assert!(out.iter().any(|f| f.level == Level::Alert && f.details == ["/usr/bin/ssh"]));
    }

    #[test]
    fn macos_host_is_judged_by_its_own_protections() {
        let t = Target { name: "mac".into(), kind: Kind::Remote { lan_only: true } };
        let quiet = "META platform darwin\nMETA journal ok\nSSHFAIL 0 0 0\nACCEPT 3 me publickey 192.168.1.5\nSUDOFAIL 0\nVNCFAIL 0 0 0\n\
                     FIREWALL appfw active\nFILEVAULT on\nSIP enabled\nGATEKEEPER enabled\nXPROTECT 5380 2\nLISTEN tcp * 22 launchd\nUID0 root\nEND";
        let out = evaluate(&t, &Snapshot::parse(quiet), 0);
        assert!(out.iter().all(|f| f.level == Level::Info), "{:?}", out.iter().map(|f| &f.text).collect::<Vec<_>>());
        let bad = "META platform darwin\nSSHFAIL 4 4 2\nSSHFAILTOP 3 203.0.113.9\nVNCFAIL 2 0 0\nFIREWALL appfw inactive\nFILEVAULT off\nSIP disabled\n\
                   GATEKEEPER disabled\nXPROTECT 5380 45\nDYLDENV /tmp/x.dylib\nAUTOUPDATE off CriticalUpdateInstall\nLISTEN tcp * 5900 launchd\nTMPEXE 5 /private/tmp/a\nEND";
        let out = evaluate(&t, &Snapshot::parse(bad), 0);
        let has = |level: Level, text: &str| out.iter().any(|f| f.level == level && f.text.contains(text));
        assert!(has(Level::Alert, "SSH 접속 시도"));
        assert!(has(Level::Alert, "SIP"));
        assert!(has(Level::Alert, "DYLD_INSERT_LIBRARIES"));
        assert!(has(Level::Alert, "임시 폴더에서 실행"));
        assert!(has(Level::Warn, "Gatekeeper") && has(Level::Warn, "XProtect") && has(Level::Warn, "자동 설치"));
        assert!(has(Level::Warn, "화면 공유 로그인 실패"));
        assert!(has(Level::Info, "화면 공유(5900)") && has(Level::Info, "FileVault") && has(Level::Info, "방화벽"));
        // a Linux snapshot still takes the Linux path
        let linux = evaluate(&t, &Snapshot::parse("FIREWALL ufw inactive\nEND"), 0);
        assert!(linux.iter().any(|f| f.text.contains("ufw")));
    }

    #[test]
    fn launchd_jobs_and_profiles_are_baselined() {
        let c = changes("LAUNCHD /Library/LaunchDaemons/a.plist aa\nEND", "LAUNCHD /Library/LaunchDaemons/a.plist bb\nLAUNCHD /Users/me/Library/LaunchAgents/b.plist cc\nEND");
        assert_eq!(c[0].level, Level::Warn);
        assert!(c[0].details.contains(&"~ 수정됨: /Library/LaunchDaemons/a.plist".to_string()));
        assert!(c[0].details.contains(&"+ 새로 생김: /Users/me/Library/LaunchAgents/b.plist".to_string()));
        assert_eq!(changes("END", "PROFILE user com.example.mdm\nEND")[0].level, Level::Alert);
    }

    #[test]
    fn baseline_change_levels() {
        // a hijacked start point stays an alert even though it is a "change", not an addition
        let c = changes("PERSIST winlogon\\Shell = explorer.exe\nEND", "PERSIST winlogon\\Shell = explorer.exe, x.exe\nEND");
        assert_eq!(c[0].level, Level::Alert);
        assert_eq!(changes("END", "SUID /usr/bin/newtool\nEND")[0].level, Level::Warn);
        assert_eq!(changes("END", "SUID /tmp/sh\nEND")[0].level, Level::Alert);
        assert_eq!(changes("FILEHASH /etc/profile aa\nEND", "FILEHASH /etc/profile bb\nEND")[0].details, ["~ 수정됨: /etc/profile"]);
        // a new unit is reported once (by UNIT), its drop-in and edits by UNITHASH
        assert!(changes("END", "UNITHASH system a.service aa\nEND").is_empty());
        assert_eq!(changes("END", "UNITHASH system a.service.d/override.conf aa\nEND").len(), 1);
        assert_eq!(changes("UNITHASH system a.service aa\nEND", "UNITHASH system a.service bb\nEND")[0].level, Level::Warn);
    }
}
