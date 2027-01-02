# Default lwIP buffer test

This folder holds the logs of a test of whether the X9.146 dual-certificate server flight is
delivered when lwIP uses smaller TCP buffers than the enlarged values used in the paper. The board
was the STM32H723ZG TLS 1.3 server at 550 MHz (wolfSSL 5.8.0, lwIP 2.1.2), with the same firmware,
certificate chains, client (wolfSSL 5.9.1 example client) and direct Ethernet cable as the December
2026 handshake rerun. Only the lwIP settings changed. The runs were made on 2 January 2027.

## What was tested

Three lwIP configurations, each at Level 2, 3 and 5 (ML-DSA-44, 65 and 87, each with ECDSA P-256):

| Config | Folder name | What it is |
|---|---|---|
| B | `enlarged` | The enlarged values used in the paper (control) |
| A | `cubemx_default_rx5` | lwIP `opt.h` / CubeMX defaults, with 5 RX buffers |
| S | `S` | TCP and heap values from ST's LwIP_TCP_Echo_Server example for the NUCLEO-H723ZG (STM32Cube FW_H7 V1.12.1) |

Each cell (one configuration at one level) has **20 handshakes**. B was also repeated at Level 5.
That makes 10 cells and **200 handshakes, and all 200 completed**. No board resets were needed.
The full results, settings and notes are in `REPORT.md`. The plan, written before the runs
(including the pass/fail rule), is in `PLAN.md`.

## Contents

- `PLAN.md`, `REPORT.md`: the plan and the report.
- `configs/<config>/lwipopts.h`: the three lwIP configurations. `EFFECTIVE_VALUES.txt` lists the
  values as the compiler evaluates them.
- `runs/<run>/<config>_L<level>/<timestamp>/`, one folder per cell:
  - `uart_raw.log`, `uart_lines.tsv`: the board's raw UART output, and the same lines with host
    timestamps.
  - `attempts.csv`: one row per handshake, with the client exit code, the board's result line and
    timing, and server bytes per connection from the packet capture.
  - `client_output.log`: the client's full output for every attempt.
  - `negative.csv`: a check with another level's root certificate, which must fail.
  - `resets.csv`, `boot.log`: board resets (none) and programmer output.
  - `lwipopts.h`, `metadata.json`, `summary.json`: the exact configuration, the firmware and
    lwipopts hashes, the chain level read back from the board, and the cell summary.
- `firmware/<config>_L<level>/<timestamp>/firmware.json`: the SHA-256 of each firmware image and
  its D2 RAM layout. `cubemx_default_L2` is the untouched CubeMX default with 12 RX buffers. It was
  built only to show that its RX pool overlaps the lwIP heap, and it was not run.
- `restore/`: the reflash of the paper's Level 5 image after the runs, and one check handshake.
- `scripts/run_db.py`: the script that ran each cell. It imports `common.py` and `run_cell.py` from
  the rerun scripts, which are not in this folder.

Home paths are replaced with `<home>`. Packet captures, firmware binaries, `.elf` and `.map` files
and private keys are not included. Some paths mentioned in `REPORT.md` (for example the firmware
images and the failed build variants) refer to the original results folder and are not in this copy.
