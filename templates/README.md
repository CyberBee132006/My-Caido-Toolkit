# Nuclei-style Templates + Bulk Runner

Define a check **once** in portable YAML, run it against **hundreds** of hosts.
This is far more maintainable than one-off scripts, and the templates import
alongside the entire public nuclei set.

```bash
# install nuclei (and update the public template set):
./tools/recon/install.sh

# run all My-Caido templates against a host list from the recon pipeline:
./templates/run.sh -l recon-example.com-*/live.txt

# push matched requests into Caido too:
./templates/run.sh -l live.txt --caido

# a single template against one target:
./templates/run.sh https://target.tld -t ssti-detect
```

## Included templates (`my-caido/`)

| Template | Severity | What it finds |
|----------|----------|---------------|
| `ssti-detect` | high | SSTI via evaluated arithmetic (`{{7*7}}`→49), multi-engine |
| `error-sqli` | high | Error-based SQLi (MySQL/Postgres/MSSQL/Oracle error strings) |
| `exposed-files` | medium | `.git/config`, `.env`, `.DS_Store`, backups, `phpinfo` |
| `cors-misconfig` | medium | Reflected `Origin` **+** `Allow-Credentials: true` |
| `open-redirect` | medium | External `Location` from `next`/`url`/`redirect`/… params |

## Validate / extend

```bash
nuclei -validate -t templates/my-caido/     # lint before running
```

Add your own: copy a file, change `id`/`info`, edit `http:` matchers. The
[nuclei templating guide](https://docs.projectdiscovery.io/templates/introduction)
documents every field. Keep each template single-purpose and tag it `my-caido`
so you can run just this set with `-t templates/my-caido/`.

## Where this fits
- Run after the **recon pipeline** on its `live.txt`.
- Use `--caido` so anything that matches lands in Caido for manual follow-up with
  the active workflows and the payload engine.

> ⚠️ Templates send traffic. Authorized targets only.
