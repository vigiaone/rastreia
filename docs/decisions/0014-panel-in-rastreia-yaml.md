# 0014. The panel reads rastreia.yaml; RASTREIA_* with the old names until 1.0

- Status: Accepted; superseded in part by [0015](0015-one-file-no-old-names.md) (the variables, the old names and TOML, kept for 0.x here, are gone in 1.0)
- Date: 2026-12-21
- Supersedes: [0013](0013-panel-env-and-migration-order.md) (its first two points; the migration
  order stays as 0013 says)
- Amends: [0010](0010-yaml-config.md) ("The panel does not read the file"; TOML)

## Context

The template's rule 2 (goweb 0011) is YAML first: every setting in one file, decoded strictly
and read again while the app runs, the environment holding only where the app runs and its
secrets. rastreia's worker reads `rastreia.yaml` (0010); the panel and the user and token
commands still read every setting from `CVE_WATCH_*` variables. 0013 planned one breaking
release for the file, the `RASTREIA_` prefix and the end of TOML. ajuda (0010), centraliza
(0009) and registra (0007) have since made the same move without breaking anyone: the file in
front of the variables, the variables kept for the major. Production (infra-config
`cve-watch/web-setup.sh`) sets the panel's settings in `web.env` and `db.env`, the worker's in
`checker.env`, `worker.env` and `db.env`, all under `CVE_WATCH_*` (the secrets the config names
are `CVEWATCH_*`, `NVD_API_KEY`, `GITHUB_TOKEN`, `VIGIA_CENTRAL_TOKEN`: the file's choice, not
rastreia's variables), and mounts `/etc/cve-watch/conf` at `/etc/rastreia` for the worker only.

## Decision

- **One file for both.** The panel reads the `panel:` section of the same `rastreia.yaml`,
  named by `RASTREIA_CONFIG`. One file is one pipeline, one mount and one review; the worker's
  products, schedule defaults and the panel's address change together. The worker decodes the
  section (strict: a mistyped key is refused by both) and never uses it; the panel accepts a
  file only if the worker's checks pass too (`watch.ParseConfig`). TOML has no panel section.
- **Each key stands for one `RASTREIA_*` variable** and goes through the checks the variable did
  (`loadConfigFrom`, goweb's `auth.FromEnv`). A key the file sets wins; until 1.0 the variable
  fills a key the file leaves out, and the start log lists those. Without `RASTREIA_CONFIG`
  nothing changes. Errors name the key and never show a value.
- **Only in the environment:** `RASTREIA_LISTEN` (the healthcheck), `RASTREIA_DATA`,
  `RASTREIA_DB` (the panel's last good copy lives there), `RASTREIA_CONFIG`, `RASTREIA_SECRET`,
  `RASTREIA_AUTH_KEY`, the worker's `RASTREIA_WORKER_KEY` and `RASTREIA_INSTANCE_NAME`. goweb's
  providers file stays a file of its own (`panel.sign_in.providers_file`), not inlined.
- **`*_env` keys** (`nvd_api_key_env`, `github_token_env`, `sign_in.client_secret_env`) name
  their own variable (new or old name), the one their source names (the same NVD key or GitHub
  token, for the same service), or one outside `RASTREIA_*` and `CVE_WATCH_*`; never
  `VIGIA_CENTRAL_*`, another secret the worker's sections name, or a variable a second key
  names. So no key can send the DSN, the cookie secret, the worker's key or a notifier's token
  where its own goes. An unset variable means no key, as the variable it replaces did.
- **Reload every 30 s.** `lang` changes at once; everything else is built at start and waits for
  a restart, which the log names. A refused file is logged and the one in force stays.
- **The panel's own last good copy**, in the `meta` table (`panel_config_last_good`): the
  worker's is confkit's one row, and the panel's acceptance also depends on its own environment,
  so a body one accepts the other may refuse. No migration is needed (the table exists). The
  commands read the copy and never write it.
- **The prefix is `RASTREIA_`.** Each of rastreia's variables is read as `RASTREIA_X`, else its
  old name `CVE_WATCH_X`; a process logs once which old names it read. Names the configuration
  chooses (a `*_env` value, `client_id_env` in goweb's providers file) are read as written. The
  cookie names (`__Host-rastreia*`), the token prefix (`cve-watch_`) and the data files stay.
- **TOML is deprecated, still read in 0.x** (a warning at load): web-setup.sh still runs
  `config import config.toml` on a host without `rastreia.yaml`.

## Consequences

- Deploying 0.25 with today's environment changes nothing but the deprecation lines in the log.
- A 0.24 worker refuses a file with a `panel:` section: both containers run 0.25 before the
  section is written.
- A setting is changed by a commit to the file. A new panel setting is a `fileKeys` entry, a
  field in `watch.Panel`, checked in `loadConfigFrom`, in `config.example.yaml`
  (`TestConfigFile`).
- **1.0** reads the panel's settings only from the file, drops the `CVE_WATCH_*` names and the
  TOML reader (with `config import`, `config.example.toml` and BurntSushi/toml).
