# Handshake rerun logs, December 2026

These are the logs of the handshake rerun made on 24 December 2026. They are **not** the
logs of the original latency run reported in the paper. Those original logs are not in this
repository.

Two experiments:

- **A**: phase timing, six cells (ML-DSA Level 2, 3, 5 × unoptimised, optimised),
  1,000 consecutive cold TLS 1.3 handshakes per cell, clean direct Ethernet link.
- **B**: optimised firmware, Level 2 and 5, 1,000 handshakes per cell on an impaired link
  made with clumsy 0.3 on the host:
  - B1: 1% packet loss in each direction.
  - B2: 50 ms lag set in each direction. The measured ICMP round trip was about
    143–156 ms, so B2 is reported as that measured round trip, not as +100 ms.
- **B_sanity**: 20 handshakes with no impairment, run just before each B cell.

`SUMMARY.md` gives the results, the statistics used and everything that differed from the
original setup. `CORRECTIONS.md` is the log of corrections made during the rerun.

## Folder layout

```
A/<cell>/<timestamp>/           one folder per Experiment A cell (L2_unopt ... L5_opt)
B/<cell>/<timestamp>/           one folder per Experiment B cell (L2_B1, L5_B1, L2_B2, L5_B2)
B/<cell>/rtt_*_before.txt       ping RTT to the board just before a B2 cell (30 pings)
B/<cell>/rtt_*_after.txt        ping RTT just after a B2 cell
B_sanity/<cell>/<timestamp>/    20-handshake clean-link check before each B cell
chains/L2|L3|L5/<timestamp>/    certificates used at each level (public parts only)
firmware/<config>_L<n>/<ts>/    record of each firmware image used (no binaries)
firmware_cyc_print_0ee459a.diff the only firmware source change for the rerun
SUMMARY.md, CORRECTIONS.md      results and corrections
tables_*.md, gap_ci_*.md        tables generated from the per-cell summaries
```

Paths written inside the files as `results/rerun/...` correspond to this folder.

## Files in each cell folder

| File | What it is |
|---|---|
| `uart_raw.log` | Every byte received from the board's UART (115200 baud), written as received. Contains the boot banner (build flags, cache state, chain level, clock) and, per handshake, the lines below. |
| `uart_lines.tsv` | The same UART data split into lines. Columns: host monotonic time (s), host wall-clock time (Unix s), line text. |
| `clients.csv` | One row per client process (one process per connection, no resumption). Columns: `conn` (1-based), `t_start_perf`/`t_end_perf` (host monotonic s), `wall_ms` (process start to exit, ms), `rc` (exit code), `status` (`ok`, `error` or `timeout`; timeout 60 s). |
| `client_output.log.gz` | Full stdout/stderr of every client process (wolfSSL 5.9.1 example client), gzipped. |
| `connections.csv` | Parsed, one row per client connection: board result, the five raw cycle counts, intervals in ms, the firmware's own microsecond values, and flags (see below). |
| `summary.json` | Statistics per interval for the valid handshakes, plus failure counts and connections over 1 s. |
| `metadata.json` | Run record: commit, firmware tag and flags, SHA-256 of the image flashed, boot banner, impairment settings, client command, start and end times. |
| `boot.log` | Output of STM32_Programmer_CLI for the flash (with verification) or reset that started the cell. |

### UART lines used

```
  [tls] accept from <ip>:<port>             TCP connection accepted
  [tls] HANDSHAKE #k OK  <ms> ms ...        handshake k completed on the board
PHASE k  total  ch  sh  cert  fin           microseconds from TCP accept (firmware values)
CYC k  accept  ch  sh  cert  fin            raw DWT CYCCNT values (added for the rerun)
```

The five events are: connection accepted, ClientHello received, ServerHello queued,
certificate flight queued, client Finished received.

### Units and intervals in `connections.csv`

- `cyc_*`: raw 32-bit DWT cycle counts at 550 MHz.
- Intervals, in milliseconds, computed from cycles as `((b - a) mod 2^32) / 550,000`:
  `accept_ch_ms`, `ch_sh_ms`, `sh_cert_ms`, `cert_fin_ms`, `total_ms` (accept to Finished).
- `fw_*_us`: the firmware's own microsecond offsets from accept (from the `PHASE` line).
- `client_wall_ms`: client process start to exit, in ms. This includes process start-up
  and is not a handshake latency.
- `valid` is 1 when the client exited 0, the board logged OK, the cycle record is complete
  and exactly one board accept matched that client process. Statistics use valid rows only;
  all other rows are counted in `summary.json`.
- `over_1s` is 1 when `total_ms` is above 1,000 ms.
- `heartbeat_in_hs` is 1 when the board's 1 s heartbeat line was printed during the handshake.

## Other notes

- Home-folder paths in these copies have been replaced with `<home>`. Nothing else was
  changed.
- The commits named in `SUMMARY.md` and `metadata.json` (`0ee459a`, `870d744`, `98a266f`,
  `d3ac485`) are on a local branch that is not published. The firmware source change from
  `0ee459a` is given in full in `firmware_cyc_print_0ee459a.diff`. The firmware is otherwise
  the tagged `handshake-config` / `handshake-config-unopt` source.
- The Level 2 and Level 3 chains were regenerated for the rerun, because the original trust
  roots were no longer available; the Level 5 chain is the one committed in
  `Core/Inc/certs_pqc.h`. Only certificates are included here. The `certs_pqc.h` headers for
  Level 2 and 3 are not included because they contain the test leaf private key.
- Not included: packet captures, firmware binaries, the chain generator executable and
  private keys. Two early copies of the tables with unreadable characters (see
  `CORRECTIONS.md`) are also not included; the corrected copies are.
