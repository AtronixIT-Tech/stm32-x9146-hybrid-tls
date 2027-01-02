# default_buffers_01: is only the Level 2 flight delivered under default lwIP buffers?

Runs made 2027-01-02, 00:06 to 00:12 (host time), in worktree `TLS_X9-default-buffers`, branch
`default-buffers-01`. Plan: `PLAN.md` (section 9 written before any flashing; section 4, the
pass/fail rule, unchanged). Same firmware source, clock (550 MHz), chains, client (wolfSSL 5.9.1
example client, `-v 4 -g`), cable and wired adapter as the December rerun. Only lwipopts.h (and, for
the RX-buffer count, `ETH_RX_BUFFER_CNT` in `ethernetif.c`) differs between configurations. Nagle is
disabled in the firmware as before.

**Short answer:** under both default configurations tested (A: CubeMX/opt.h default with 5 RX
buffers; S: ST's LwIP_TCP_Echo_Server values), the Level 2, Level 3 and Level 5 flights are all
delivered, 20 out of 20 each, with no resets and no SLOW cell. The statement "only the Level 2
flight is delivered" is **FALSE** for A and **FALSE** for S.

## 1. Results

Board time is the DWT total from accept to server Finished (`CYC` line), over DELIVERED handshakes.
SLOW means a board median more than 2x the run-B median at the same level (PLAN.md section 4).

| Config | Level | Delivered / 20 | Median ms | Slowest ms | Median / B | Resets | Error | Server bytes per connection (capture) |
|---|---|---|---|---|---|---|---|---|
| B (enlarged) | L2 | 20 | 31.91 | 39.40 | 1.00 | 0 | none | 11,207 |
| B (enlarged) | L3 | 20 | 43.97 | 65.35 | 1.00 | 0 | none | 15,155 |
| B (enlarged) | L5 | 20 | 53.84 | 64.15 | 1.00 | 0 | none | 20,389 |
| S (ST example) | L2 | 20 | 30.23 | 46.57 | 0.95 | 0 | none | 11,207 |
| S (ST example) | L3 | 20 | 39.68 | 51.15 | 0.90 | 0 | none | 15,155 |
| S (ST example) | L5 | 20 | 55.05 | 73.13 | 1.02 | 0 | none | 20,389 |
| A (CubeMX default, RX 5) | L2 | 20 | 33.67 | 41.94 | 1.06 | 0 | none | 11,207 |
| A (CubeMX default, RX 5) | L3 | 20 | 48.01 | 55.60 | 1.09 | 0 | none | 15,155 |
| A (CubeMX default, RX 5) | L5 | 20 | 60.90 | 73.84 | 1.13 | 0 | none | 20,389 |
| B repeat (enlarged) | L5 | 20 | 51.12 | 67.29 | 0.95 | 0 | none | 20,389 |

- FAILED: 0 of 200 attempts. SLOW: no cell (largest ratio 1.13, A at L5). No resets were needed.
- Client wall time (process start to exit, median / slowest, ms): B 270.3 / 389.4, 280.1 / 303.5,
  285.0 / 306.0; S 269.7 / 285.8, 277.1 / 295.0, 287.2 / 306.6; A 77.3 / 86.5, 91.3 / 101.2,
  105.6 / 118.4; B repeat 282.7 / 301.5 (L2, L3, L5). See section 5 for why A is shorter.
- **Each level sent its own chain.** The board's boot banner reported `Chain : ML-DSA-44/65/87
  level 2/3/5` as expected in every cell (`metadata.json`, `board_chain_level`). The server bytes
  per connection, from the capture, are 11,207 / 15,155 / 20,389 B at L2 / L3 / L5 in every
  configuration. The wrong-root check (a client given another level's root) failed as expected in
  all 10 cells.
- Failure location (bytes accepted by lwIP, bytes reaching the client, errors on each side): not
  applicable, as no attempt failed. lwIP-accepted bytes are not in the UART log in any case.
- Nothing broke for unrelated reasons; no `BROKEN.txt` was needed.
- **Run C was not run.** The run order starts C only if S, or else A, shows a FAILED or SLOW cell.
  Neither did.
- **Restore:** the rerun opt_L5 image (`results/rerun/firmware/opt_L5/2026-12-24_073257/TLS_X9.bin`,
  SHA-256 `bf122a87...`) was reflashed. One handshake was DELIVERED (`HANDSHAKE #1 OK 55.350 ms`,
  chain level 5). Saved in `restore/2027-01-02_001201/`. (This image is byte-identical to this
  run's `enlarged_L5` image.)

Per-cell folders: `runs/<run>/<config>_L<level>/<timestamp>/` with `uart_raw.log`,
`capture.pcapng`, `attempts.csv`, `client_output.log`, `resets.csv`, `negative.csv`, `boot.log`,
`lwipopts.h`, `metadata.json`, `summary.json`.

## 2. Settings side by side

Values are as the compiler evaluates them (`configs/EFFECTIVE_VALUES.txt`). All three use 5 RX
buffers and this project's `ethernetif.c`.

| Setting | A: CubeMX default, RX 5 | S: ST echo example | B: enlarged (paper) |
|---|---|---|---|
| TCP_MSS | 536 (opt.h) | 1460 (ST: `1500 - 40`) | 1460 (project) |
| TCP_WND | 2,144 (opt.h: 4*MSS) | 5,840 (ST: `4*TCP_MSS`) | 17,520 (project: 12*MSS) |
| TCP_SND_BUF | 1,072 (opt.h: 2*MSS) | 5,840 (ST: `4*TCP_MSS`) | 23,360 (project: 16*MSS) |
| TCP_SND_QUEUELEN | 8 (opt.h formula) | 16 (opt.h formula) | 64 (project) |
| MEMP_NUM_TCP_SEG | 16 (opt.h) | 16 (ST: `= TCP_SND_QUEUELEN`) | 64 (project) |
| MEM_SIZE (lwIP heap) | 1,600 (opt.h) | 14,336 (ST: `14*1024`) | 24,000 (project) |
| LWIP_RAM_HEAP_POINTER | 0x30004000 (CubeMX H7 default) | 0x30004000 (ST) | 0x30002000 (project) |
| MEMP_NUM_TCP_PCB | 5 (opt.h) | 10 (ST) | 5 (opt.h) |
| TCP_TTL | 255 (opt.h) | 255 (ST) | 255 (opt.h) |
| TCP_SNDLOWAT | 1,071 (opt.h) | 2,921 (opt.h) | 4,096 (project) |
| TCP_SNDQUEUELOWAT | 5 (opt.h) | 8 (opt.h) | 16 (project) |
| TCP_WND_UPDATE_THRESHOLD | 536 (opt.h) | 1,460 (opt.h) | 2,920 (project) |
| PBUF_POOL_SIZE | 16 (opt.h) | 16 (opt.h) | 16 (opt.h) |
| PBUF_POOL_BUFSIZE | 592 (opt.h, from MSS) | 1,516 (opt.h, from MSS) | 1,516 (opt.h, from MSS) |
| ETH_RX_BUFFER_CNT | 5 (decision R5) | 5 | 5 |
| D2 layout | RX pool 0x30000100-0x30001FA3, heap 0x30004000-0x30004640 | RX pool 0x30000100-0x30001FA3, heap 0x30004000-0x30007800 | RX pool 0x30000100-0x30001FA3, heap 0x30002000-0x30007DC0 |

Sources:
- "project": this repository's `LWIP/Target/lwipopts.h` at `rerun-2026-12`.
- "opt.h": lwIP 2.1.2 `opt.h`; the same values are CubeMX 6.15's defaults (`LWIP-v2.1.2_Cube_Modes.xml`).
- "ST": `<home>\STM32Cube\Repository\STM32Cube_FW_H7_V1.12.1\Projects\NUCLEO-H723ZG\Applications\LwIP\LwIP_TCP_Echo_Server\Inc\lwipopts.h`,
  package STM32Cube FW_H7 V1.12.1, SHA-256 `a695ede581e8924c5de9c026a3c73ea5bee21200fb9b150bffb1803c9a0eaed0`.
  S uses ST's heap address because the map shows no overlap. ST's other options (pbuf, ICMP,
  DHCP, UDP, checksum) were not taken.

**The untouched CubeMX default overlaps memory on this board and was not run.** With CubeMX's
default 12 RX buffers, the RX pool (`.Rx_PoolSection`) runs from **0x30000100 to 0x30004A83**,
while the lwIP heap starts at **0x30004000**. That image (`firmware/cubemx_default_L2/2027-01-01_045447`)
was built only to read its map.

Two run-C variants from A do not build, so they could not be offered even if C had been needed:
- `C_sndbuf_paper` (TCP_SND_BUF 23,360 with the paper's queue length 64 at MSS 536):
  `#error TCP_SND_QUEUELEN must be at least as much as (2 * TCP_SND_BUF/TCP_MSS)`.
- `C_wnd` (TCP_WND 17,520 at MSS 536): `#error TCP_WND is larger than space provided by
  PBUF_POOL_SIZE * (PBUF_POOL_BUFSIZE - protocol headers)`.
The two approved variants (`C_sndbuf_optfml`, `C_mss`) do build; they were not run.

## 3. Which single setting fixed the failure

None. No configuration failed, so run C was not triggered and no setting was changed.

## 4. Verdict on "only the Level 2 flight is delivered"

- **A (CubeMX/opt.h default, 5 RX buffers): FALSE.** L3 and L5 were delivered 20 out of 20. They
  were not slow either: board medians 48.0 ms and 60.9 ms, 1.09x and 1.13x the enlarged control.
- **S (ST's example values): FALSE.** L3 and L5 were delivered 20 out of 20, at 0.90x and 1.02x
  the enlarged control.

This holds for this firmware as it is now. I did not test, and cannot say, what setup produced the
original claim (as instructed, it was not guessed at or rebuilt).

## 5. Things that surprised me

1. **The smallest settings work.** A sends a 20,389 B flight through a 1,072 B send buffer and a
   1,600 B lwIP heap. The firmware's send callback (`tls_send_io` in `Core/Src/main.c`) writes
   only what `tcp_sndbuf` allows and returns WANT_WRITE on a full buffer or ERR_MEM; `tls_sent_cb`
   resumes the handshake when data is acknowledged. So a small buffer means more round trips, not a
   failure. In the L5 capture A sends the flight in about 25 ms against a 2,144 B client-facing
   receive window.
2. **A's client wall time is about 190 ms shorter than B's and S's** (77-106 ms against 270-287 ms).
   Board time is not affected. In the captures, with B and S the client sends its Finished and then
   holds its next record for about 210 ms, until the board's ACK arrives. With A, the board ACKs
   the client's Finished within about 17 ms and the client sends straight away. My reading, not
   verified: the client is waiting for an ACK (Nagle on the client side), and lwIP ACKs sooner when
   its small window reopens past TCP_WND_UPDATE_THRESHOLD than it does with the large window, where
   it waits for the delayed-ACK timer. The December rerun's optimised cells showed the same ~249 ms
   client wall time, so this is in the paper's configuration too.
3. **S was not slower than B**, and at L2 and L3 its medians were slightly lower (0.95x, 0.90x).
   The run-to-run spread is of that size: the B repeat at L5 came in at 0.95x of the first B run.
4. **The host NIC coalesces received segments.** The capture shows server segments of 1,072, 2,920
   and 4,380 B, larger than the board's MSS (536 or 1,460). Segment counts from the capture are
   therefore not the board's segments; byte totals are unaffected.
5. The untouched CubeMX default (12 RX buffers) overlaps the heap on this board, as shown in
   section 2.
6. As in every rerun cell, the wired adapter reported a 100 Mbps link.

## Notes on what is committed

- Committed locally on `default-buffers-01` (not pushed). `results/default_buffers_01/.gitattributes`
  (`* -text`) stops line-ending conversion of the raw logs.
- The `.elf`, `.bin` and `.map` files are covered by the repository's `.gitignore`, so they stay
  on disk only; each `firmware.json` records their SHA-256.
- The run `metadata.json` files and `chains/L2|L3/build_info.txt` contain local home paths (the
  client executable and wolfSSL build paths). They are unredacted in this local commit; a redacted
  copy would be needed before anything is published.
