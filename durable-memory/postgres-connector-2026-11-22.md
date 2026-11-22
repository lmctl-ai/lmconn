# PostgreSQL connector (2026-11-22)

`src/cmd-postgres.js` implements the PostgreSQL wire protocol with Node `net`, `crypto`, and filesystem streams only. SCRAM-SHA-256 is used for PostgreSQL 17 defaults. COPY uploads are streamed in 64 KiB packets. Result values are deliberately not coerced, preserving numeric and bigint precision as strings; credentials are looked up by encrypted store service handle and never emitted.

Real integration verification (grepcent sizing trial): Node24 on ARM64 t4g1,
Postgres17.12 official container, SCRAM authentication, nullable/multiline Unicode
CSV and numeric beyond2^53, then1,517,891 points plus parent/lookup rows copied
through lmconn. All31 reconstructed fields matched producer checksums and
759 source/hash/offset samples passed. No pg/redis npm dependency or passwords
in project argv/env files. Source payloads were not copied to S3.

A fresh9-test loopback protocol suite covers actual fragmented replies,
multiple result sets, exact numeric/NULL values, valid/invalid server proofs,
malformed lengths, timeout/closed cleanup, COPY framing and its NULL token.
Full suite with CI-pinned lmmock0.1.14/lmscript0.2.448:538 pass,11 skip.
Compiled Bun smoke passes including new op registration/missing credentials.
The source uses TCP for loopback/SSH forwarding; direct TLS and prepared-statement
parameters remain future capabilities, not claimed support.

Bounded cleanup review plan: this new connector, its tests, router/schema and
smoke/docs only. Retain the demonstrated framing/auth/precision behavior; remove
only dead/speculative additions. No further behavior refactor was warranted.
