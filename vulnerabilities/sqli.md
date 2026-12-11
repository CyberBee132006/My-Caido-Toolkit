# SQL Injection (SQLi)

> **Summary:** User input is concatenated into a SQL query, letting the attacker change the
> query's logic — read, modify, or destroy the database, and sometimes run OS commands.
> **OWASP:** A03 Injection · **CWE-89**.

## What it is
The app builds a SQL query by sticking user input directly into the query string. The attacker
supplies input that the database parses as **SQL code**, not data — so they can bypass logins,
dump tables, and more. SQLi is old but still everywhere, and still critical.

## How it works (the mechanics)
Vulnerable code:
```
"SELECT * FROM users WHERE name = '" + input + "'"
```
With `input = ' OR '1'='1`, the query becomes:
```
SELECT * FROM users WHERE name = '' OR '1'='1'
```
`'1'='1'` is always true → the WHERE clause matches every row. The single quote "broke out" of
the string literal; everything after is interpreted as SQL.

Detection/exploitation techniques:
- **Error-based** — a broken query returns a DB error (confirms injection; may leak data).
- **UNION-based** — append `UNION SELECT ...` to pull data into the visible response.
- **Boolean-based blind** — no output, but a TRUE vs FALSE condition changes the response.
- **Time-based blind** — no output and no difference, but you can make the DB *sleep* and
  measure the delay.
- **Out-of-band** — make the DB connect to your server (DNS/HTTP) to exfiltrate data fast.

## How an attacker thinks
1. "Does any special character change the response or cause an error?" Inject `'`, `"`, `)`.
2. "Which technique works here — do I see output (UNION), a boolean difference, or must I go
   time-based?"
3. "What DBMS is it?" (MySQL/PostgreSQL/MSSQL/Oracle have different syntax — error strings,
   `7*7` behaviour, and comment styles reveal it.)
4. "How do I enumerate?" DB → tables → columns → rows, usually via `information_schema`.
5. "Can I escalate beyond data?" File read/write, stacked queries, `xp_cmdshell` (MSSQL),
   `COPY ... TO PROGRAM` (PostgreSQL) → RCE.

## How to find & prove it (every variant)
- **Passive:** the *Error Signature Detector* flags DB errors in responses automatically.
- **Active:** the *SQLi Prober* workflow runs error + boolean + time-based tests on each param.
- **Payloads:** `payloads/sqli/` — `error-based.txt`, `union.txt`, `blind.txt`,
  `auth-bypass.txt`.
- **Prove each class you can reach:** error → boolean → time → OOB. A time-based delay of ~5s on
  `' OR SLEEP(5)-- -` is undeniable proof even with zero visible output.
- **Don't stop at the login bypass** — enumerate to show real data impact for the report.
- **Automate extraction** once confirmed: `sqlmap -r request.txt -p param --batch --dbs`
  (export the request from Caido Replay). sqlmap also handles WAF tamper scripts.

## Impact & escalation
Full data breach (credentials, PII, payment data); authentication bypass; data tampering/
deletion; file read/write; and, depending on DB config, remote code execution on the DB server
and lateral movement into the internal network.

## How to fix it (blue team)
1. **Parameterised queries / prepared statements** — the real fix. Input is bound as data, never
   parsed as SQL:
   ```sql
   SELECT * FROM users WHERE name = ?      -- bind input as a parameter
   ```
   Use them everywhere, including ORDER BY / dynamic columns (allow-list those separately).
2. **Use an ORM** correctly (don't drop to raw string-built SQL).
3. **Least privilege** DB account (no DBA/file/`xp_cmdshell` rights for the app user).
4. **Input validation** as defence-in-depth (type/length/format), not as the primary control.
5. **WAF** to slow attackers — never as the only line of defence.

## References
- OWASP SQLi: https://owasp.org/www-community/attacks/SQL_Injection
- PortSwigger SQLi labs: https://portswigger.net/web-security/sql-injection
- OWASP SQLi Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
