import os
import re
import sys
import time
import json
import shutil
import tempfile
import subprocess
from pathlib import Path
from statistics import mean, pstdev
from datetime import datetime
from typing import Optional, Tuple, List

# ===== Base dir resolution (robust to __file__ being missing) ==============

def _resolve_base_dir() -> Path:
    """Resolve base dir robustly across script/interactive/notebook.
    Priority: env TORCHK_BASEDIR -> script dir -> cwd.
    """
    base_env = os.environ.get("TORCHK_BASEDIR")
    if base_env:
        return Path(base_env).expanduser().resolve()
    try:
        return Path(__file__).resolve().parent
    except NameError:
        return Path.cwd().resolve()

HERE = _resolve_base_dir()
TOR_DIR = HERE / "tor"
PT_DIR = TOR_DIR / "pluggabletransports"
TOR_EXE = TOR_DIR / "tor.exe"
LYREBIRD_EXE = PT_DIR / "lyrebird.exe"
BRIDGES_TXT = HERE / "bridges.txt"

# ===== Regexes ==============================================================
BOOTSTRAP_RE = re.compile(r"Bootstrapped (\d+)%")
SOCKS_RE1 = re.compile(r"Opened Socks listener on .*127\.0\.0\.1:(\d+)")
SOCKS_RE2 = re.compile(r"Socks listener listening on port (\d+)")
IPV6_RE = re.compile(r"\[([0-9a-fA-F:]+)\]:(\d+)")
IPV4_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)")

# ===== Tunables =============================================================
SOFT_TIMEOUT = int(os.environ.get("TORCHK_SOFT_TIMEOUT", "60"))
HARD_TIMEOUT = int(os.environ.get("TORCHK_TIMEOUT", "60"))
NO_OUTPUT_KILL_S = int(os.environ.get("TORCHK_NO_OUTPUT_KILL_S", str(SOFT_TIMEOUT)))

PING_PER_HOST = int(os.environ.get("TORCHK_PING_PER_HOST", "3"))
PING_DEADLINE_S = int(os.environ.get("TORCHK_PING_DEADLINE_S", "10"))
PING_TARGETS = {
    "google": os.environ.get("TORCHK_PING_GOOGLE", "https://www.google.com/generate_204"),
    "ya": os.environ.get("TORCHK_PING_YA", "https://ya.ru/generate_204"),
    "chatgpt": os.environ.get("TORCHK_PING_CHATGPT", "https://chatgpt.com/"),
}

DEFAULT_SPEED_SOURCES = {
    "tele2": [
        "http://speedtest.tele2.net/10MB.zip",
        "https://speedtest.tele2.net/10MB.zip",
    ],
    "think": [
        "http://download.thinkbroadband.com/10MB.zip",
        "https://download.thinkbroadband.com/10MB.zip",
    ],
}
SPEED_SOURCES = json.loads(os.environ.get("TORCHK_SPEED_SOURCES", json.dumps(DEFAULT_SPEED_SOURCES)))
SPEED_TIMEOUT_S = int(os.environ.get("TORCHK_SPEED_TIMEOUT_S", "120"))
INSECURE_SSL = os.environ.get("TORCHK_INSECURE_SSL", "0") == "1"
SSL_NO_REVOKE = os.environ.get("TORCHK_SSL_NO_REVOKE", "0") == "1"
MIN_BYTES_OK = int(os.environ.get("TORCHK_MIN_BYTES_OK", str(6 * 1024 * 1024)))

# Ускорители времени при большом списке мостов / поведение при отсутствии бинарников
SPEED_LIMIT_N = int(os.environ.get("TORCHK_SPEED_LIMIT_N", "0"))  # 0 = без лимита; иначе меряем скорость только у топ-N по пинг-скор
KEEP_LOGS = os.environ.get("TORCHK_KEEP_LOGS", "0") == "1"       # не удалять temp-папки
STRICT = os.environ.get("TORCHK_STRICT", "0") == "1"              # 1 = падать, если нет tor.exe/lyrebird.exe/bridges.txt
SELFTEST_FALLBACK = os.environ.get("TORCHK_SELFTEST_FALLBACK", "1") == "1"  # 1 = если нет бинарников, выполнить самотесты и завершить 0

EXPORT_BASENAME = os.environ.get("TORCHK_EXPORT_BASE", f"tor_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}")

# ===== Utils ================================================================

def find_curl() -> Optional[str]:
    return shutil.which("curl.exe") or shutil.which("curl")


def _null_sink() -> str:
    return "NUL" if os.name == "nt" else "/dev/null"


def _strip_bridge_prefix(s: str) -> str:
    return s[7:] if s.lower().startswith("bridge ") else s


def _dedup_bridges(lines: List[str]) -> List[str]:
    seen = set(); out: List[str] = []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith('#'):
            continue
        if not s.lower().startswith('bridge '):
            s = 'Bridge ' + s
        t = 'obfs4' if 'obfs4' in s.lower() else ('webtunnel' if 'webtunnel' in s.lower() else 'other')
        m6 = IPV6_RE.search(s); m4 = IPV4_RE.search(s)
        host = m6.group(1) if m6 else (m4.group(1) if m4 else '-')
        port = m6.group(2) if m6 else (m4.group(2) if m4 else '-')
        mfp = re.search(r"\b([A-F0-9]{40})\b", s)
        fp = mfp.group(1) if mfp else '-'
        key = (t, host, port, fp)
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def _score(r: dict) -> float:
    if not r.get('ok'):
        return 1e9
    boot = r.get('boot') or 9999.0
    p = r.get('ping') or {}
    vals = [p[k][0] for k in ('google','ya','chatgpt') if p.get(k)]
    jits = [p[k][1] for k in ('google','ya','chatgpt') if p.get(k)]
    avg = (sum(vals)/len(vals)) if vals else 5000.0
    jitter = (sum(jits)/len(jits)) if jits else 1000.0
    return boot*50 + avg + jitter*0.5

# ===== Tor lifecycle (no context manager; manual cleanup) ===================

def start_tor_instance(bridge_line: str) -> Tuple[subprocess.Popen, Path]:
    tmpdir = Path(tempfile.mkdtemp(prefix="tor-bridgecheck-"))
    lyrebird_path = str(LYREBIRD_EXE.resolve()).replace('\\', '/')
    datadir = str((tmpdir / "data").resolve()).replace('\\', '/')
    torrc = tmpdir / "torrc"
    torrc.write_text("\n".join([
        f"DataDirectory {datadir}",
        "ClientOnly 1",
        "UseBridges 1",
        f"ClientTransportPlugin obfs4,webtunnel exec {lyrebird_path}",
        "SocksPort auto",
        "Log notice stdout",
        bridge_line,
    ]) + "\n", encoding="utf-8")
    proc = subprocess.Popen([str(TOR_EXE), "-f", str(torrc)], cwd=str(TOR_DIR), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    return proc, tmpdir


def wait_for_boot(proc: subprocess.Popen) -> Tuple[int, Optional[int], Optional[float], float, str]:
    progress = 0; socks_port = None; start = time.time(); last_progress = start; last_any = start; boot_done = None
    out_lines: List[str] = []
    for line in proc.stdout or []:
        out_lines.append(line)
        now = time.time(); last_any = now
        m = BOOTSTRAP_RE.search(line)
        if m:
            try:
                p = int(m.group(1))
                if p > progress:
                    progress = p; last_progress = now
                    if p >= 100 and boot_done is None:
                        boot_done = now
            except Exception:
                pass
        if socks_port is None:
            m1 = SOCKS_RE1.search(line); m2 = SOCKS_RE2.search(line) if not m1 else None
            if m1:
                socks_port = int(m1.group(1))
            elif m2:
                socks_port = int(m2.group(1))
        if boot_done is not None and socks_port is not None:
            break
        if (now - last_progress) > SOFT_TIMEOUT and progress < 100:
            break
        if (now - last_any) > NO_OUTPUT_KILL_S and progress < 100:
            break
        if (now - start) > HARD_TIMEOUT:
            break
    took = time.time() - start
    boot = (boot_done - start) if boot_done else None
    return progress, socks_port, boot, took, "".join(out_lines)


def kill_tree(pid: int):
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def cleanup_tmp(path: Path, retries: int = 15, delay: float = 0.2):
    # На Windows lock-файлы держатся чуть дольше — делаем мягкий ретрай.
    for _ in range(retries):
        try:
            shutil.rmtree(path)
            return True
        except Exception:
            time.sleep(delay)
    return False

# ===== Measurements (sequential) ===========================================

CURL_WRITEOUT_JSON = json.dumps({
    "http_code": "%{http_code}",
    "size_download": "%{size_download}",
    "time_total": "%{time_total}",
    "speed_download": "%{speed_download}",
    "remote_ip": "%{remote_ip}",
    "effective_url": "%{url_effective}",
    "ssl_verify_result": "%{ssl_verify_result}"
})


def _curl_time_total(port: int, url: str) -> Optional[float]:
    curl = find_curl()
    if not curl:
        return None
    cmd = [
        curl, "--socks5-hostname", f"127.0.0.1:{port}",
        "--silent", "--show-error", "--http1.1",
        "--max-time", str(PING_DEADLINE_S),
        "--output", _null_sink(),
        "--write-out", "%{time_total}",
        url,
    ]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=PING_DEADLINE_S + 2)
        return float(out.strip()) if out.strip() else None
    except Exception:
        return None


def measure_pings(port: int, per_host: int = 3):
    res = {}
    for key, url in PING_TARGETS.items():
        samples: List[float] = []
        for _ in range(per_host):
            sec = _curl_time_total(port, url)
            if sec and sec > 0:
                samples.append(sec * 1000.0)
        if samples:
            res[key] = (int(round(mean(samples))), int(round(pstdev(samples))) if len(samples) > 1 else 0)
        else:
            res[key] = None
    return res


def measure_speeds(port: int):
    curl = find_curl()
    if not curl:
        return None
    results = {}

    def attempt(url: str, insecure: bool = False):
        cmd = [
            curl, "--socks5-hostname", f"127.0.0.1:{port}",
            "--location", "--silent", "--show-error", "--http1.1",
            "--max-time", str(SPEED_TIMEOUT_S),
            "--output", _null_sink(),
            "--write-out", CURL_WRITEOUT_JSON,
            url,
        ]
        if SSL_NO_REVOKE and os.name == 'nt':
            cmd.append("--ssl-no-revoke")
        if insecure:
            cmd.append("--insecure")
        t0 = time.time()
        try:
            raw = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=SPEED_TIMEOUT_S + 10)
            dt = time.time() - t0
            meta = json.loads(raw) if raw.strip().startswith('{') else {"raw": raw}
            size = float(meta.get("size_download", 0.0))
            if size < MIN_BYTES_OK:
                return None, {"ok": False, "reason": f"too_small:{int(size)}", "meta": meta, "elapsed": dt}
            ttot = float(meta.get("time_total", dt)) or dt
            kib_s = (size / 1024.0) / (ttot if ttot > 0 else 1.0)
            return (kib_s * 1024.0, dt), {"ok": True, "meta": meta, "elapsed": dt, "calc_kib_s": kib_s}
        except subprocess.CalledProcessError as e:
            return None, {"ok": False, "rc": e.returncode, "output": e.output}
        except Exception as e:
            return None, {"ok": False, "exception": str(e)}

    for name, urls in SPEED_SOURCES.items():
        best = None; logs = []
        for u in urls:
            r, lg = attempt(u, insecure=False); logs.append({"url": u, **lg})
            if r: best = r; break
        if not best and INSECURE_SSL:
            for u in urls:
                if u.lower().startswith('https://'):
                    r, lg = attempt(u, insecure=True); logs.append({"url": u, **lg, "insecure": True})
                    if r: best = r; break
        results[name] = best

    return results

# ===== Export ===============================================================

def export_csv_html(results: list[dict], phase: str):
    speed_names = list(SPEED_SOURCES.keys())
    headers = ["RANK","SCORE","STATUS","PROG","BOOT(s)","TIME(s)"]
    if phase == 'pings':
        headers += ["PING google(ms)","PING ya(ms)","PING chatgpt(ms)","REASON","BRIDGE"]
    else:
        headers += [f"SPEED {n}(KiB/s)" for n in speed_names] + ["SPEED avg(KiB/s)","REASON","BRIDGE"]

    ok_results = [r for r in results if r.get('ok')]
    ranked = sorted(ok_results, key=_score)

    def spd_kib(r, name):
        v = (r.get('speeds') or {}).get(name)
        return '-' if v is None else f"{v[0]/1024:.0f}"

    def spd_avg_kib(r):
        vals = []
        for n in speed_names:
            v = (r.get('speeds') or {}).get(n)
            if v is not None:
                vals.append(v[0]/1024.0)
        return '-' if not vals else f"{(sum(vals)/len(vals)):.0f}"

    rows = []
    for i, r in enumerate(ranked, 1):
        row = [str(i), f"{_score(r):.0f}", 'OK', r.get('progress',0), ('-' if r.get('boot') is None else f"{r['boot']:.2f}"), f"{r.get('took',0.0):.2f}"]
        if phase == 'pings':
            for key in ('google','ya','chatgpt'):
                p = (r.get('ping') or {}).get(key)
                row.append('-' if p is None else f"{p[0]}/{p[1]}")
        else:
            row += [spd_kib(r, n) for n in speed_names] + [spd_avg_kib(r)]
        row += [r.get('reason',''), _strip_bridge_prefix(r.get('title',''))]
        rows.append(row)

    csv_path = HERE / f"{EXPORT_BASENAME}_{phase}.csv"
    try:
        import csv
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f); w.writerow(headers); w.writerows(rows)
        print(f"✔ CSV сохранён: {csv_path}")
    except Exception as e:
        print(f"✖ CSV ошибка: {e}")

    html_path = HERE / f"{EXPORT_BASENAME}_{phase}.html"
    try:
        html = _build_html(headers, rows, default_sort_col=1, title=f"Tor Bridges — {phase}")
        html_path.write_text(html, encoding='utf-8')
        print(f"✔ HTML сохранён: {html_path}")
    except Exception as e:
        print(f"✖ HTML ошибка: {e}")


def _build_html(headers, rows, default_sort_col=1, title="tor results"):
    css = """
    <style>
      body{font-family:system-ui,Segoe UI,Roboto,Ubuntu,Arial,sans-serif;background:#0b0f14;color:#e6edf3;padding:24px}
      h1{font-size:20px;margin:0 0 12px}
      table{border-collapse:collapse;width:100%;background:#0e1621}
      th,td{border:1px solid #223042;padding:8px 10px;white-space:nowrap}
      th{position:sticky;top:0;background:#132034;cursor:pointer}
      tr:nth-child(even){background:#0f1a29}
      .mono{font-family:ui-monospace,SFMono-Regular,Consolas,Monaco,monospace}
    </style>
    """
    # JS без f-string конфликта; подставим onload через плейсхолдер
    onload_snippet = f"sortBy({default_sort_col});" if default_sort_col is not None else ""
    js = """
    <script>
    const cmp=(a,b)=>(!isNaN(a)&&!isNaN(b))?(+a-+b):(''+a).localeCompare(b,undefined,{numeric:true});
    let dir=1,last=-1; function sortBy(n){const tb=document.querySelector('tbody');const rows=[...tb.querySelectorAll('tr')];if(last===n) dir*=-1; else {dir=1; last=n}; rows.sort((r1,r2)=>{const a=r1.children[n].innerText; const b=r2.children[n].innerText; return dir*cmp(a,b)}); rows.forEach(r=>tb.appendChild(r));}
    window.addEventListener('DOMContentLoaded',()=>{__ONLOAD__});
    </script>
    """
    js = js.replace("__ONLOAD__", onload_snippet)
    thead = "<tr>" + "".join([f"<th onclick=\"sortBy({i})\">{h}</th>" for i,h in enumerate(headers)]) + "</tr>"
    body_rows = []
    for row in rows:
        tds = []
        for j,val in enumerate(row):
            cls = "mono" if j < 12 else ""
            tds.append(f"<td class=\"{cls}\">{val}</td>")
        body_rows.append("<tr>" + "".join(tds) + "</tr>")
    return f"""
<!doctype html>
<meta charset='utf-8'>
<title>{title}</title>
{css}
<h1>{title}</h1>
<table>
  <thead>{thead}</thead>
  <tbody>
    {''.join(body_rows)}
  </tbody>
</table>
{js}
"""

# ===== Helpers: prereq checks & selftests ==================================

def _missing_prereqs() -> List[str]:
    missing = []
    if not TOR_EXE.exists():
        missing.append(str(TOR_EXE))
    if not LYREBIRD_EXE.exists():
        missing.append(str(LYREBIRD_EXE))
    if not BRIDGES_TXT.exists():
        missing.append(str(BRIDGES_TXT))
    return missing


def run_selftests():
    """Offline self-tests that do not require Tor binaries.
    - path resolution
    - HTML rendering
    - CSV/HTML export with fake data
    """
    print("[selftest] starting… base=", HERE)
    # 1) path resolution sanity
    _ = _resolve_base_dir()
    # 2) HTML render sanity
    sample_headers = ["RANK","SCORE","STATUS","PROG","BOOT(s)","TIME(s)","PING google(ms)","REASON","BRIDGE"]
    sample_rows = [["1","123","OK","100","1.23","2.34","500/20","ok","webtunnel …"]]
    html = _build_html(sample_headers, sample_rows, default_sort_col=1, title="Selftest")
    (HERE/"selftest.html").write_text(html, encoding="utf-8")
    print("[selftest] wrote:", HERE/"selftest.html")
    # 3) CSV/HTML export with fake results
    fake = [{
        'title': 'Bridge webtunnel [2001:db8::1]:443 ABCDEF'*1,
        'ok': True, 'progress': 100, 'boot': 1.23, 'took': 2.34,
        'reason': 'ok', 'ping': {'google': (500,20), 'ya': (700,30), 'chatgpt': (600,25)},
        'speeds': {'tele2': (500*1024, 1.0), 'think': (650*1024, 1.0)},
    }]
    export_csv_html(fake, phase='pings')
    export_csv_html(fake, phase='speeds')
    print("[selftest] export ok →", HERE)

# ===== Main ================================================================

def main():
    # Prereq checks with friendly behavior
    missing = _missing_prereqs()
    if missing:
        print("✖ Не найдены критичные файлы:")
        for m in missing:
            print("  -", m)
        print("ℹ Укажи правильный путь через переменную окружения TORCHK_BASEDIR, или положи файлы в:", HERE)
        if STRICT:
            # прежнее поведение (по запросу): завершение с кодом 1
            sys.exit(1)
        if SELFTEST_FALLBACK:
            print("[fallback] Запускаю офлайновые selftests вместо основного прогона…")
            run_selftests()
            return 0
        # Мягкое завершение без падения
        print("[skip] Нет бинарников/bridges.txt — основной прогон пропущен.")
        return 0

    # === Основной прогон ===
    bridges = _dedup_bridges(BRIDGES_TXT.read_text(encoding='utf-8', errors='ignore').splitlines())
    results = []

    print("=== PHASE 1: BOOT+PINGS (sequential) ===")
    for idx, b in enumerate(bridges, 1):
        pretty = _strip_bridge_prefix(b)
        print(f"[{idx}/{len(bridges)}] {pretty[:120]}")
        proc, tmpdir = start_tor_instance(b)
        try:
            progress, port, boot, took, _ = wait_for_boot(proc)
            ok = progress >= 100 and port is not None and boot is not None
            reason = 'ok' if ok else (f'timeout-{HARD_TIMEOUT}' if took >= HARD_TIMEOUT else 'unknown')
            ping = measure_pings(port, PING_PER_HOST) if ok else None
            results.append({'title': b, 'ok': ok, 'progress': progress, 'boot': boot, 'took': took, 'reason': reason, 'ping': ping, 'speeds': None})
        finally:
            try:
                kill_tree(proc.pid)
            except Exception:
                pass
            time.sleep(0.3)
            if not KEEP_LOGS:
                cleanup_tmp(tmpdir)

    export_csv_html(results, phase='pings')

    # отберём OK по фазе 1, возможно ограничим количеством (ускорение)
    ok_indices = [i for i, r in enumerate(results) if r.get('ok')]
    if SPEED_LIMIT_N > 0 and len(ok_indices) > SPEED_LIMIT_N:
        ok_sorted = sorted(ok_indices, key=lambda i: _score(results[i]))[:SPEED_LIMIT_N]
    else:
        ok_sorted = ok_indices

    print("\n=== PHASE 2: SPEEDS 10MB (sequential, only OK from phase 1) ===")
    for i in ok_sorted:
        r = results[i]
        b = r['title']; pretty = _strip_bridge_prefix(b)
        print(f"[speed] {pretty[:120]}")
        proc, tmpdir = start_tor_instance(b)
        try:
            progress, port, boot, took, _ = wait_for_boot(proc)
            ok = progress >= 100 and port is not None and boot is not None
            speeds = measure_speeds(port) if ok else None
            r['speeds'] = speeds
        finally:
            try:
                kill_tree(proc.pid)
            except Exception:
                pass
            time.sleep(0.3)
            if not KEEP_LOGS:
                cleanup_tmp(tmpdir)

    export_csv_html(results, phase='speeds')

    print("\n=== SUMMARY (after both phases) ===")
    print("STATUS  PROG  BOOT(s)  TIME(s)   PING google(ms)  PING ya(ms)  PING chatgpt(ms)   SPEED tele2  SPEED think   REASON         BRIDGE")
    for r in results:
        lab = 'OK' if r.get('ok') else 'FAIL'
        boot = '-' if r.get('boot') is None else f"{r['boot']:.2f}"
        pg = '-' if not (r.get('ping') or {}).get('google') else f"{r['ping']['google'][0]}/{r['ping']['google'][1]}"
        py = '-' if not (r.get('ping') or {}).get('ya') else f"{r['ping']['ya'][0]}/{r['ping']['ya'][1]}"
        pc = '-' if not (r.get('ping') or {}).get('chatgpt') else f"{r['ping']['chatgpt'][0]}/{r['ping']['chatgpt'][1]}"
        s1 = '-' if not (r.get('speeds') or {}).get('tele2') else f"{r['speeds']['tele2'][0]/1024:.0f}"
        s2 = '-' if not (r.get('speeds') or {}).get('think') else f"{r['speeds']['think'][0]/1024:.0f}"
        print(f"{lab:<6} {r.get('progress',0):>3}%  {boot:>7}  {r.get('took',0.0):>7.2f}  {pg:>14}  {py:>10}  {pc:>15}  {s1:>11}  {s2:>11}  {r.get('reason',''):<13} {_strip_bridge_prefix(r.get('title',''))}")

    return 0

# ===== Self-tests (do not require Tor binaries) =============================
if os.environ.get("TORCHK_SELFTEST", "0") == "1":
    # Запуск офлайновых самотестов по требованию
    run_selftests()

if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        sys.exit(130)
