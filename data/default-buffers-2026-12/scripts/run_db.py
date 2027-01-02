"""Run one default_buffers_01 cell (PLAN.md sections 3-6 and 9).

    python scripts/default_buffers/run_db.py --run B --fw <firmware dir> [--n 20] [--neg-level 2]

Output (new folder, never reused): results/default_buffers_01/runs/<run>/<config>_L<level>/<ts>/
  uart_raw.log, uart_lines.tsv   every UART byte / line with host time
  capture.pcapng, tshark.log     wired-adapter capture of the whole cell (host 192.168.0.100)
  attempts.csv                   one row per handshake attempt (classification per PLAN.md section 4)
  client_output.log              full client stdout/stderr per attempt
  resets.csv                     every board reset (after a FAILED attempt) and its result
  negative.csv                   the wrong-root check (not counted in the 20)
  boot.log                       programmer output (flash and resets)
  lwipopts.h                     the exact lwipopts.h of the flashed image
  metadata.json, summary.json

Pass/fail (PLAN.md section 4, unchanged):
  DELIVERED: client exit 0 AND board prints "[tls] HANDSHAKE #n OK" with PHASE and CYC lines.
  FAILED: anything else (client error, board FAIL/err line, hang, or no completion in 30 s).
SLOW is a cell-level label decided against run B in the report, not here.
"""
import argparse
import csv
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rerun"))
from common import (BOARD_IP, BOARD_PORT, CLIENT_EXE, PROGRAMMER, WOLFSSL_DIR, cyc_ms, git,  # noqa: E402
                    now_iso, now_stamp, sha256_file, write_json_new)
from run_cell import UartCapture, ping_ok, route_info  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
RES = REPO / "results" / "default_buffers_01"
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
WIRED_IF = "Ethernet"
ATTEMPT_LIMIT_S = 30
BOARD_GRACE_S = 2.0
BOARD_ERR = ("handshake FAIL", "lwip err cb", "calloc failed", "wolfSSL_new failed")


def wired_route_ok():
    info = route_info()
    try:
        return json.loads(info).get("InterfaceAlias") == WIRED_IF, info
    except Exception:
        return False, info


def programmer(args, log):
    cmd = [str(PROGRAMMER), "-c", "port=SWD", *args]
    log.write(f"\n$ {' '.join(cmd)}   # {now_iso()}\n")
    log.flush()
    return subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, text=True).returncode


def wait_boot(cap, since_idx, timeout=30):
    """Wait for 'server listening' after line index since_idx, then for ping."""
    end = time.time() + timeout
    ok = False
    while time.time() < end:
        with cap.lock:
            if any("TLS 1.3 server listening" in s for _, s in cap.lines[since_idx:]):
                ok = True
                break
        time.sleep(0.05)
    if not ok:
        return False, "no 'server listening' within 30 s"
    t = time.time()
    while not ping_ok():
        if time.time() - t > 30:
            return False, "no ping reply within 30 s"
    return True, f"listening; ping ok after {time.time() - t:.2f} s"


def run_client(root, lf, tag):
    args = [str(CLIENT_EXE), "-h", BOARD_IP, "-p", str(BOARD_PORT), "-v", "4", "-A", str(root), "-g"]
    t0, w0 = time.perf_counter(), time.time()
    try:
        p = subprocess.run(args, cwd=WOLFSSL_DIR, capture_output=True, text=True, timeout=ATTEMPT_LIMIT_S)
        rc, status, so, se = p.returncode, ("ok" if p.returncode == 0 else "client_error"), p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, status = "", "timeout"
        so = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        se = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
    t1, w1 = time.perf_counter(), time.time()
    lf.write(f"===== {tag} rc={rc} status={status} wall_ms={(t1 - t0) * 1000:.3f}\n{so}{se}\n")
    lf.flush()
    err = " | ".join(l.strip() for l in (so + se).splitlines()
                     if re.search(r"err|fail|wolfSSL_connect|verify", l, re.I))[:300]
    return dict(t0=t0, t1=t1, w0=w0, w1=w1, rc=rc, status=status, client_err=err)


def board_lines(cap, t0, t_end):
    with cap.lock:
        return [(t, s) for t, s in cap.lines if t0 <= t <= t_end]


def classify(cap, r):
    """Wait a short grace for board output, then apply PLAN.md section 4."""
    deadline = r["t1"] + BOARD_GRACE_S
    while time.perf_counter() < deadline:
        ls = board_lines(cap, r["t0"], time.perf_counter())
        if any("HANDSHAKE #" in s and " OK" in s for _, s in ls) and any(s.startswith("CYC ") for _, s in ls) \
                or any(k in s for _, s in ls for k in BOARD_ERR):
            time.sleep(0.2)
            break
        time.sleep(0.05)
    ls = [s for _, s in board_lines(cap, r["t0"], time.perf_counter())]
    ok_line = next((s for s in ls if "HANDSHAKE #" in s and " OK" in s), "")
    phase = next((s for s in ls if s.startswith("PHASE ")), "")
    cyc = next((s for s in ls if s.startswith("CYC ")), "")
    errs = [s.strip() for s in ls if any(k in s for k in BOARD_ERR)]
    ticks = sum(1 for s in ls if s.startswith("tick #"))
    board_ms = ""
    stage = ""
    if cyc:
        f = [int(x) for x in cyc.split()[1:]]
        board_ms = f"{cyc_ms(f[1], f[5]):.3f}"
    if phase:
        stage = "finished"
    elif any("accept" in s.lower() for s in ls):
        stage = "accepted (no PHASE line)"
    else:
        stage = "no accept line"
    delivered = (r["rc"] == 0 and ok_line and phase and cyc)
    if delivered:
        verdict, kind = "DELIVERED", ""
    else:
        verdict = "FAILED"
        if r["status"] == "timeout":
            kind = "TIMEOUT"
        elif errs:
            kind = "BOARD_ERROR"
        elif r["status"] != "ok":
            kind = "CLIENT_ERROR"
        else:
            kind = "NO_BOARD_OK"
        if ticks == 0 and (r["t1"] - r["t0"]) > 3:
            kind += "+NO_HEARTBEAT"
    return dict(verdict=verdict, kind=kind, board_ok=ok_line.strip(), board_ms=board_ms,
                board_err=" | ".join(errs)[:300], board_stage=stage, cyc=cyc, ticks_during=ticks)


def pcap_streams(pcap):
    """Per TCP stream: first frame epoch, server->client and client->server payload bytes."""
    out = subprocess.run([TSHARK, "-r", str(pcap), "-Y", "tcp", "-T", "fields", "-e", "tcp.stream",
                          "-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.len", "-e", "tcp.flags.reset"],
                         capture_output=True, text=True).stdout
    st = {}
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 5 or not p[0]:
            continue
        s = st.setdefault(int(p[0]), {"t_first": float(p[1]), "srv_bytes": 0, "cli_bytes": 0, "rst": 0})
        n = int(p[3] or 0)
        if p[2] == BOARD_IP:
            s["srv_bytes"] += n
        else:
            s["cli_bytes"] += n
        s["rst"] += int(p[4] == "1" or p[4] == "True")
    return st


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True, help="B, S, A, C, B_repeat ...")
    ap.add_argument("--fw", required=True)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--neg-level", type=int, required=True, help="level whose root is used for the negative check")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    fw = (REPO / a.fw).resolve()
    fm = json.loads((fw / "firmware.json").read_text())
    binf = fw / "TLS_X9.bin"
    if sha256_file(binf) != fm["bin_sha256"]:
        sys.exit("firmware image hash does not match firmware.json")
    level, cfg = fm["level"], fm["config"]
    root = RES / "chains" / f"L{level}" / "out" / "root_cert.pem"
    neg_root = RES / "chains" / f"L{a.neg_level}" / "out" / "root_cert.pem"
    ok, info = wired_route_ok()
    if not ok:
        sys.exit(f"route to {BOARD_IP} is not via '{WIRED_IF}': {info}. Cell not started.")

    out = RES / "runs" / a.run / f"{cfg}_L{level}" / now_stamp()
    out.mkdir(parents=True, exist_ok=False)
    print("cell:", out.relative_to(REPO).as_posix(), flush=True)
    shutil.copyfile(fw / "lwipopts.h", out / "lwipopts.h")
    meta = {"run": a.run, "config": cfg, "level": level, "n_planned": a.n, "note": a.note,
            "started_at": now_iso(), "git_commit": git("rev-parse", "HEAD"),
            "firmware_dir": fw.relative_to(REPO).as_posix(), "firmware": fm,
            "lwipopts_sha256": sha256_file(out / "lwipopts.h"),
            "root": root.relative_to(REPO).as_posix(), "root_sha256": sha256_file(root),
            "neg_root": neg_root.relative_to(REPO).as_posix(),
            "client": {"exe": str(CLIENT_EXE), "exe_sha256": sha256_file(CLIENT_EXE),
                       "args": ["-h", BOARD_IP, "-p", str(BOARD_PORT), "-v", "4", "-A", "<root>", "-g"],
                       "limit_s": ATTEMPT_LIMIT_S},
            "route_to_board": info}

    tl = open(out / "tshark.log", "x")
    tsh = subprocess.Popen([TSHARK, "-i", WIRED_IF, "-f", f"host {BOARD_IP}", "-w", str(out / "capture.pcapng")],
                           stdout=tl, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    time.sleep(2.0)
    cap = UartCapture(out / "uart_raw.log", out / "uart_lines.tsv")
    cap.start()
    rows, resets = [], []
    try:
        with open(out / "boot.log", "x", encoding="utf-8") as bl, \
                open(out / "client_output.log", "x", encoding="utf-8") as lf:
            if programmer(["-w", str(binf), "0x08000000", "-v", "-rst"], bl) != 0:
                raise SystemExit("programmer failed; see boot.log")
            ok, msg = wait_boot(cap, 0)
            if not ok:
                raise SystemExit("boot: " + msg)
            with cap.lock:
                banner = [s for _, s in cap.lines]
            meta["boot_banner"] = banner
            ch = next((s for s in banner if re.match(r"\s*Chain\s*:", s)), "")
            m = re.search(r"level (\d)", ch)
            meta["board_chain_line"] = ch.strip()
            meta["board_chain_level"] = int(m.group(1)) if m else None
            meta["board_clock_line"] = next((s.strip() for s in banner if "MHz" in s), "")
            meta["board_cache_line"] = next((s.strip() for s in banner if "cache" in s.lower()), "")
            if meta["board_chain_level"] != level:
                raise SystemExit(f"board reports chain level {meta['board_chain_level']}, expected {level}")

            for i in range(1, a.n + 1):
                r = run_client(root, lf, f"attempt {i}")
                c = classify(cap, r)
                row = {"attempt": i, "t_start_epoch": f"{r['w0']:.6f}", "t_end_epoch": f"{r['w1']:.6f}",
                       "wall_ms": f"{(r['t1'] - r['t0']) * 1000:.3f}", "rc": r["rc"], "client_status": r["status"],
                       **c, "client_err": r["client_err"], "reset_after": 0}
                print(f"  {i:2d} {c['verdict']:9s} {c['kind']:14s} board_ms={c['board_ms']:>10s} "
                      f"wall_ms={row['wall_ms']}", flush=True)
                if c["verdict"] == "FAILED":
                    with cap.lock:
                        idx = len(cap.lines)
                    rc = programmer(["-rst"], bl)
                    okb, msg = wait_boot(cap, idx) if rc == 0 else (False, f"programmer rc={rc}")
                    resets.append({"after_attempt": i, "time": now_iso(), "programmer_rc": rc,
                                   "ok": okb, "detail": msg})
                    row["reset_after"] = 1
                    print(f"     reset: {msg}", flush=True)
                    if not okb:
                        rows.append(row)
                        raise SystemExit("board did not come back after reset: " + msg)
                rows.append(row)

            r = run_client(neg_root, lf, f"negative (root L{a.neg_level})")
            c = classify(cap, r)
            neg = {"root_level": a.neg_level, "rc": r["rc"], "client_status": r["status"],
                   "client_err": r["client_err"], "board_err": c["board_err"],
                   "expected_failure_seen": r["status"] != "ok",
                   "t_start_epoch": f"{r['w0']:.6f}", "t_end_epoch": f"{r['w1']:.6f}"}
            print(f"  negative root L{a.neg_level}: status={r['status']} (expected failure: "
                  f"{neg['expected_failure_seen']})", flush=True)
        time.sleep(2.0)
    finally:
        cap.close()
        try:
            os.kill(tsh.pid, signal.CTRL_BREAK_EVENT)
            tsh.wait(15)
        except Exception:
            tsh.terminate()
        tl.close()
        cols = ["attempt", "t_start_epoch", "t_end_epoch", "wall_ms", "rc", "client_status", "verdict", "kind",
                "board_ok", "board_ms", "board_err", "board_stage", "cyc", "ticks_during", "client_err",
                "reset_after", "pcap_srv_bytes", "pcap_cli_bytes", "pcap_rst"]
        try:
            st = pcap_streams(out / "capture.pcapng")
        except Exception as e:
            st, meta["pcap_error"] = {}, str(e)
        for row in rows:
            t0, t1 = float(row["t_start_epoch"]), float(row["t_end_epoch"])
            hit = [s for s in st.values() if t0 - 0.5 <= s["t_first"] <= t1 + 0.5]
            row["pcap_srv_bytes"] = "|".join(str(s["srv_bytes"]) for s in hit)
            row["pcap_cli_bytes"] = "|".join(str(s["cli_bytes"]) for s in hit)
            row["pcap_rst"] = "|".join(str(s["rst"]) for s in hit)
        with open(out / "attempts.csv", "x", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for row in rows:
                w.writerow(row)
        with open(out / "resets.csv", "x", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["after_attempt", "time", "programmer_rc", "ok", "detail"])
            w.writeheader()
            for x in resets:
                w.writerow(x)
        if "neg" in locals():
            hit = [s for s in st.values() if float(neg["t_start_epoch"]) - 0.5 <= s["t_first"] <= float(neg["t_end_epoch"]) + 0.5]
            neg["pcap_srv_bytes"] = "|".join(str(s["srv_bytes"]) for s in hit)
            with open(out / "negative.csv", "x", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(neg))
                w.writeheader()
                w.writerow(neg)
        dl = [r for r in rows if r["verdict"] == "DELIVERED"]
        bms = [float(r["board_ms"]) for r in dl]
        wms = [float(r["wall_ms"]) for r in dl]
        kinds = {}
        for r in rows:
            if r["verdict"] == "FAILED":
                kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        summ = {"run": a.run, "config": cfg, "level": level, "attempts": len(rows), "delivered": len(dl),
                "failed": len(rows) - len(dl), "failed_by_kind": kinds, "resets": len(resets),
                "board_ms_median": statistics.median(bms) if bms else None,
                "board_ms_slowest": max(bms) if bms else None,
                "wall_ms_median": statistics.median(wms) if wms else None,
                "wall_ms_slowest": max(wms) if wms else None,
                "pcap_srv_bytes_delivered": sorted({r["pcap_srv_bytes"] for r in dl}),
                "board_chain_level": meta.get("board_chain_level"),
                "negative_check": locals().get("neg")}
        meta["finished_at"] = now_iso()
        write_json_new(out / "metadata.json", meta)
        write_json_new(out / "summary.json", summ)
        print("summary:", json.dumps({k: summ[k] for k in ("delivered", "failed", "failed_by_kind", "resets",
                                                          "board_ms_median", "board_ms_slowest")}), flush=True)


if __name__ == "__main__":
    main()
