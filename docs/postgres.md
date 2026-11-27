# PostgreSQL connector

`lmconn postgres` speaks the PostgreSQL wire protocol directly using Node built-ins. It supports SCRAM-SHA-256, fragmented packets, query/SQL-file execution, ping, and bounded (64 KiB) streaming `COPY FROM STDIN` CSV uploads.

Credentials are read from the encrypted credential store by service handle. Store `username` (or `pg_user`), `password` (or `pg_password`), and optionally `host`, `port`, and `database`; passwords are never returned in the JSON envelope. Examples:

```sh
lmconn postgres ping my-db
lmconn postgres query my-db 'select count(*) from events'
lmconn postgres sql-file my-db migrations.sql
lmconn postgres copy my-db events events.csv
```

Rows are objects keyed by PostgreSQL column name. All non-null values, including numeric and bigint values, remain strings; SQL `NULL` is JSON `null`.

Multiple comma-separated hosts and ports may be supplied. The first host that matches `--target-session-attrs` is used; `read-write` skips read-only replicas and fails instead of silently writing to one. `prefer-standby` falls back to a primary only when no standby is reachable.

```sh
lmconn postgres query my-db "update jobs set state='done' where id=$1" \
  --host 10.0.0.11,10.0.0.12 --port 5433,5433 --target-session-attrs read-write
```

The `PgConnection` API accepts `hosts`, `ports` and `targetSessionAttrs`, streams in-memory CSV with `copyFrom(sql, Buffer|string)`, and exposes `begin()`, `commit()`, `rollback()` and `transaction(fn)`. A transaction's callback receives the same connection; any thrown error rolls the batch back.
