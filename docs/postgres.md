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
