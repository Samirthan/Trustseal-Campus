# Evidence

Generated 2026-12-21 11:16 UTC on Python 3.13.18 on Linux x86_64 (seed 2026, 16.2 s). Re-run with `python -m trustseal.evidence`. Counts are repeatable; timings depend on the machine.

## 1. Does a tiny edit slip through?

1000 random documents (10 signed batches of 100) were registered through the real API.

- Genuine files accepted: **1000 / 1000** (false rejections: 0).
- One-edit forgeries caught: **1000 / 1000**.

| Kind of edit | Tried | Caught |
|---|---|---|
| bit flip | 184 | 184 |
| byte appended | 216 | 216 |
| byte replaced | 201 | 201 |
| last byte removed | 219 | 219 |
| two bytes swapped | 180 | 180 |

Server-side check latency, in process, no network: median 4.19 ms, 95th percentile 5.43 ms.

## 2. Proof size and speed as batches grow

| Documents in batch | Proof (hashes) | Proof (bytes) | Build tree (ms) | Make a proof (ms, median) | Check a proof (µs, median) |
|---|---|---|---|---|---|
| 1 | 0 | 0 | 0.0 | 0.0 | 0.1 |
| 10 | 4 | 128 | 0.01 | 0.006 | 2.3 |
| 100 | 7 | 224 | 0.06 | 0.075 | 3.9 |
| 1,000 | 10 | 320 | 0.6 | 0.589 | 5.0 |
| 10,000 | 14 | 448 | 6.47 | 5.993 | 7.4 |

Checking a proof stays tiny because it grows with log2(n). Making a proof is slower than it should be: the current code recomputes sibling subtrees, so it grows roughly linearly with batch size. Caching the tree is on the to-do list.

## 3. Can the log be quietly rewritten?

- Editing one field of one entry (300 random trials over 50 entries): detected **300 / 300**, pointed at the exact entry in 300.
- Rewriting an entry **and recomputing its hash**: detected 49 / 49 when it is not the newest entry (the next entry no longer links to it).
- Doing the same to the **newest** entry: detected 0 / 1. The chain alone cannot see this. That is why the head hash must be copied somewhere public (planned: publish it automatically).

## What this does not show

- These are synthetic documents, not real certificates, and one machine.
- It proves the checking logic works. It does not prove the issuer is honest, or that the signing key is safe.
- No independent security audit has been done.
