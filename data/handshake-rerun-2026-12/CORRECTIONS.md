# Corrections log (rerun-2026-12)

Entries are appended, never edited or removed.

## 2026-12-24 07:27 firmware/opt_L2/2026-12-24_072736: aborted build attempt
`build_fw.py` called `make` by bare name and Python could not find it, so nothing was
compiled and no image exists in that folder (it holds only the diff and an empty build
log, plus ATTEMPT_FAILED.txt). The script was fixed to call the IDE's bundled make.exe by
full path, and the image used for opt_L2 is firmware/opt_L2/2026-12-24_072751.

## 2026-12-24 09:00 B/L2_B2/2026-12-24_083907: wording of the impairment field
metadata.json says the clumsy command-line options "did not take". That is an inference,
not a verified cause. What was observed: after the first B2 launch of clumsy, ping to the
board showed 0–1 ms RTT and 1 of 5 pings lost, i.e. no lag and possibly drop still active.
No cell was run in that state. The user then set Lag 50 ms in/out and Drop off by hand in
the clumsy window, after which ping RTT was 132–170 ms, and the cell was run. The cause of
the first launch's state was not determined.

## 2026-12-24 09:20 results/rerun/gap_ci_2026-12-24_091852.md: garbled characters
The dash in the CI column was written in the console code page and is unreadable. Superseded by gap_ci_2026-12-24_091902.md (same numbers, same seed, "to" instead of a dash). tables_2026-12-24_091838.md likewise superseded by tables_2026-12-24_091902.md. The older files are kept.
