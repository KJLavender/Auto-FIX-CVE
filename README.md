# Auto-FIX-CVE

**English** | [繁體中文](README.zh-TW.md)

Auto-FIX-CVE finds known security holes (CVEs) in the libraries your project depends on, shows which lines of your own code use the vulnerable parts, and fixes them. A CVE is a public ID for a known security flaw, such as CVE-2021-23337.

Most scanners stop at "upgrade to version X". But an upgrade can break your code, and sometimes there is no fixed version to upgrade to. This tool upgrades and repairs the code the upgrade breaks. If you can't upgrade, it copies the upstream fix (a "backport") into the version you already have. A change is kept only if your tests still pass. Otherwise it is rolled back.

On eight real security upgrades that break code (marked, PyJWT, urllib3, Werkzeug and others, across npm, uv, Poetry and Pipenv), it fixed all 57 vulnerabilities and the projects' tests still passed. The six code repairs took one model round each and cost about $0.12 in total. See [Benchmark](#benchmark).

The project is in early development.

## How it works

1. Scan. It reads your lockfile (the file that pins exact dependency versions) and asks [OSV.dev](https://osv.dev), a public vulnerability database, for known CVEs, fixed versions and fix commits.
2. Find usage. It parses your source code and lists every place that imports or calls the vulnerable package. Each finding is labelled `LIKELY REACHABLE` (your code calls an API named in the advisory), `imported`, or `not imported`.
3. Plan. For each package it picks one of: upgrade, override (for a package pulled in indirectly), backport, or skip. It shows the plan and waits for you to confirm.
4. Fix. An upgrade runs your checks (build, typecheck, tests). If they fail, a language model reads the failure and edits your call sites, up to 3 rounds by default. A backport asks the model to port the upstream fix commit into the installed package.
5. Verify. Your checks must pass and a rescan must be clean. For a backport, a proof-of-concept script (PoC) must show the bug on the unpatched package and show it gone after the patch, also after a clean reinstall.

Other details:

- Every suggested upgrade target is checked against OSV again, so an upgrade does not land on a different CVE. Releases that were yanked (PyPI, crates.io) or deprecated (npm) are skipped.
- For Go and Rust, the advisory lists the vulnerable functions, and reachability uses that list. For indirect packages, the finding points to the line where you use the direct dependency that pulls it in.
- Backports are re-applied after each install by a small `postinstall` script with no dependencies, committed to your repo.

## What is supported

| Ecosystem | Lockfiles | Fix |
|---|---|---|
| JavaScript / TypeScript | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6-v9), `yarn.lock` (classic and Berry) | npm, pnpm, Yarn; backport for npm |
| Python | `uv.lock`, `poetry.lock`, `Pipfile.lock`, pinned `requirements.txt` | uv, Poetry, Pipenv (not plain `requirements.txt`) |
| Go | `go.mod` | edits `go.mod`, runs `go mod tidy`, checks with `go build` and `go test` |
| Rust | `Cargo.lock` | edits `Cargo.toml` or runs `cargo update --precise`, checks with `cargo build` and `cargo test` |
| .NET (C#) | `packages.lock.json`, or `obj/project.assets.json` (written by every `dotnet restore`) | edits `.csproj` or `Directory.Packages.props`, runs `dotnet restore`, checks with `dotnet build` (and `dotnet test` for test projects) |

Python has no backports yet. Python package managers have no post-install hook, so a patch to installed files would vanish on the next `uv sync` or `pip install`. Python also has no built-in permission sandbox like Node's, so running a PoC written from untrusted advisory text could not be contained as well.

For indirect (transitive) packages, `fix` uses npm and pnpm overrides, uv constraints, `cargo update --precise`, or a direct `PackageReference` in .NET. Poetry and Pipenv have no override mechanism, so indirect Python packages there are reported but not changed.

## Install and run

You need Node.js 22.12 or newer and a lockfile from the table above. `scan` needs network access to OSV and nothing else. `fix` also needs the project's own package manager and the Claude Code CLI (`claude`), logged in (see [LLM backend](#llm-backend)).

Run it straight from GitHub:

```bash
npx github:KJLavender/Auto-FIX-CVE scan path/to/project
```

Or from a clone. The examples below use this form:

```bash
npm install                                 # also builds dist/
node dist/cli.js scan   path/to/project     # report CVEs and where your code uses them
node dist/cli.js fix    path/to/project     # plan, confirm, fix, verify
node dist/cli.js verify path/to/project     # re-run backport PoCs (for CI)
node dist/cli.js doctor                     # which tools are installed and what each one enables
```

Example `scan` output (from `test/fixtures/vuln-app`):

```
lodash@4.17.20  (direct)  LIKELY REACHABLE
  [HIGH] GHSA-35jh-r3h4-6jhm (CVE-2021-23337)  Command Injection in lodash
      fix: https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c
  → safe version: 4.18.1
  used in 2 place(s):
    src/render.ts:5:20  template  const compiled = _.template(userTemplate); ← named in GHSA-35jh-r3h4-6jhm, ...
    src/render.ts:6:19  merge     return compiled(merge({}, data));

minimist@1.2.5  (direct)  not imported by your code
  [CRITICAL] GHSA-xvch-5gv4-984h (CVE-2021-44906)  Prototype Pollution in minimist
  → safe version: 1.2.6
```

The safe version here is 4.18.1 and not 4.18.0: 4.18.0 fixes the CVEs but is deprecated on npm, so it is skipped.

## Commands

### scan

```bash
node dist/cli.js scan path/to/project --json                # machine-readable
node dist/cli.js scan path/to/project --no-dev              # skip dev-only dependencies
node dist/cli.js scan path/to/repo -r                       # every project in a monorepo
node dist/cli.js scan path/to/project --min-severity high   # hide low and moderate
```

If a directory has both a JavaScript and a Python lockfile, both are scanned. `-r` walks subdirectories and merges everything into one report. Exit codes: `0` nothing found, `1` vulnerabilities found, `2` error.

`--fail-on` decides what makes the exit code `1`:

| Value | Fails when |
|---|---|
| `any` (default) | any vulnerability is found |
| `likely` | a vulnerability is likely reachable from your code |
| `high` | severity is high or critical |
| `risk` | a vulnerability is known to be exploited, or is high or critical and reachable |
| `none` | never |

Severity alone blocks too much: a HIGH advisory in code you never call can hold up a build for weeks. `risk` fails only on what matters now. "Known to be exploited" means it is in CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog. Each CVE also gets its [EPSS](https://www.first.org/epss/) score, an estimate of the chance it is exploited in the next 30 days. `--epss-threshold 0.1` makes `risk` also fail on anything scored 10% or more.

Other `scan` options:

```bash
node dist/cli.js scan . --triage --max-cost 0.20            # model judges reachability; spending cap in USD
node dist/cli.js scan . --sarif results.sarif --markdown summary.md
node dist/cli.js scan . --baseline .autofix-baseline.json --update-baseline   # once; commit the file
node dist/cli.js scan . --baseline .autofix-baseline.json                     # later: only new vulnerabilities fail
node dist/cli.js scan . --vex app.vex.json                  # write an OpenVEX document
node dist/cli.js scan . --sbom api.cdx.json                 # scan an SBOM instead of lockfiles
```

- `--triage` has the model read the advisories and the code around each call and answer `reachable`, `not reachable` or `unclear`, with its reasoning. It checks at most 10 packages per project (`--triage-limit`). Answers can differ between runs, so treat them as a review aid. About $0.15 for five packages in the Python example.
- `--sarif` writes a SARIF report. This is the format GitHub code scanning reads, so alerts show up on the lockfile entry and on the lines of your code that call the vulnerable API.
- `--baseline` is for old projects. Record what is already there, and only new vulnerabilities fail the build. Known ones stay in the report.
- `--vex` writes an [OpenVEX](https://openvex.dev) document that other scanners such as Trivy can read. It holds statements this tool can back: packages the model triaged as not reachable, ignore rules that carry a justification, and verified backports.
- `--sbom` takes a CycloneDX or SPDX JSON file, for example from `trivy image`, so you can check images that are already deployed. It checks npm, PyPI, Go, crates.io and NuGet packages, and OS packages for Debian, Ubuntu, Alpine, AlmaLinux and Rocky Linux. Other systems are counted but not checked. `--os-list <file>` writes pins for the fixed OS packages, for offline mirrors. Without source code reachability is unknown, so use `--fail-on any`, `high` or `risk`.

Malicious packages (for example `event-stream` 3.3.6) come from the OpenSSF malicious-packages feed and GitHub's malware advisories. They are listed first as critical, fail every `--fail-on` level except `none`, and cannot be ignored. `fix` moves off the bad release if a clean one exists, and otherwise says to remove the package. Treat the machine's secrets as leaked, because the package ran at install time.

### Accepted risks

To leave a vulnerability unfixed on purpose, record it in `.autofix-cve.json`. A reason is required. An optional `until` date brings it back for review:

```json
{
  "$schema": "https://raw.githubusercontent.com/KJLavender/Auto-FIX-CVE/main/schema/autofix-cve.schema.json",
  "backports": [],
  "ignore": [
    { "id": "CVE-2021-44906", "package": "minimist", "reason": "only parses our own build script arguments", "until": "2027-01-01" }
  ]
}
```

`id` can be a GHSA, PYSEC, GO, RUSTSEC or CVE id. Ignored vulnerabilities are left out of findings, `--fail-on`, SARIF and `fix`. `scan` lists them with their reasons. A rule with no reason, or past its `until` date, is not applied, and `scan` says so.

### fix

```bash
node dist/cli.js fix path/to/project --dry-run          # show the plan only
node dist/cli.js fix path/to/project --check "npm test" # your own verification command(s)
node dist/cli.js fix path/to/project --only marked      # one package
node dist/cli.js fix path/to/project --lockfile uv.lock # pick one when JS and Python sit side by side
node dist/cli.js fix path/to/project --no-breaking      # semver-compatible upgrades only
node dist/cli.js fix path/to/project --prefer-backport  # backport instead of a breaking upgrade
node dist/cli.js fix path/to/project --no-backport      # never patch installed packages
node dist/cli.js fix path/to/project --yes              # no prompt (CI)
node dist/cli.js fix path/to/project --max-cost 0.50    # stop calling the model after $0.50
node dist/cli.js fix path/to/project --pr               # commit on a new branch and open a pull request
```

`fix` prints a plan and asks before it changes anything:

```
Plan
  skip     axios 0.21.0 → 0.34.0  breaking upgrade with no build/test command to verify it (pass --check); no backport possible
  upgrade  lodash 4.17.20 → 4.18.0  5 vulns, likely
  upgrade  minimist 1.2.5 → 1.2.6  1 vuln, not-imported
  verify with: (none found)
  Nothing is downgraded. Failed fixes are rolled back.
Apply 2 change(s)? [y/N]
```

How it picks an action:

| Situation | Action |
|---|---|
| Fixed version is semver-compatible | upgrade (direct), or override (indirect, tied to the exact vulnerable version so other copies are untouched) |
| Fixed version is breaking and checks exist | upgrade, and the model repairs code if the checks fail |
| Breaking, and `--prefer-backport` or `--no-breaking` is set, or there are no checks to verify with | backport |
| Indirect package that needs a breaking upgrade | backport |
| No fixed release, but an upstream fix commit exists | backport |
| Upgrade failed after all repair rounds | rolled back, then backport |
| No fix commit to port | skip |

Safety rules:

- It never downgrades. It moves to the smallest version above the current one that OSV reports as clean.
- It asks first. Without a terminal it refuses to run unless you pass `--yes`.
- It rolls back failures: `package.json`, the lockfile, every edited file and `node_modules` are restored. This also happens if the model is unavailable or `--max-cost` runs out partway.
- It does not hang on prompts. Child commands run without stdin and with `CI=1`, and `npx` never downloads packages on its own.
- It refuses a dirty git tree unless you pass `--allow-dirty`, so you can review the result with `git diff`.

Example from `test/fixtures/breaking-app`, where marked 4 removed the callable module export:

```
FIXED  marked 2.1.3 → 4.3.0  upgrade
  model repair rounds: 1, cost: $0.0260
  model: marked 4.x no longer exports the module as a function; it exposes a named `marked` export. ...
  changed: package.json, package-lock.json, src/render.js
```

For the upgrade path, your checks run first, before anything is touched, so a failure that was already there is not blamed on the upgrade. If checks fail afterwards, the model gets the failing output, the usage sites, the package's exports before and after the upgrade, its changelog and the relevant files. It answers with exact search/replace edits. After `--max-attempts` rounds (default 3) everything is rolled back.

For the backport path, the tool downloads the fix commits linked from the advisory and has the model write a PoC. The PoC must report "vulnerable" on the installed version, or that CVE is left open. The model then ports the fix into every shipped copy of the code (source, CJS and ESM bundles, minified builds), the PoCs are re-run, and your checks run. The edits are saved, the package is deleted and reinstalled, and the PoCs run once more to prove the patch survives `npm install` and `npm ci`.

A backport adds these files to your repo:

```
.autofix-cve.json                         which CVEs are backported, for which exact version
.autofix-cve/apply-patches.cjs            dependency-free postinstall script
.autofix-cve/patches/marked@2.1.3.json    the search/replace edits
.autofix-cve/poc/GHSA-….cjs               the PoCs that proved the fix
```

`scan` treats those CVEs as fixed only for that exact version, and only while the patch is applied. If the version changes, or an install skipped scripts, they are reported again.

`--pr` commits the fixes to a new `autofix-cve/<timestamp>` branch, pushes it and opens a pull request. It uses `gh` when `origin` is on GitHub. For any other host it opens a merge request through the GitLab REST API, which needs a token with `api` scope in `AUTOFIX_GITLAB_TOKEN`. The description lists each fixed CVE with its evidence, the model's explanation of each code change, anything not fixed and why, and the rescan result.

Across runs, `fix` and `mitigate` keep lessons in `.autofix-cve/memory.json`: what worked and what failed for each package and version step. The next time the same package comes up, the most relevant lessons go into the model's prompt. Only outcomes the tool checked itself are stored. `AUTOFIX_MEMORY=/path/memory.json` shares the file between repositories, and `--no-memory` turns it off.

### verify

```bash
node dist/cli.js verify path/to/project
```

Re-runs every stored PoC and exits `1` if a vulnerability is back, for example after an install with `--ignore-scripts`.

### mitigate

```bash
node dist/cli.js mitigate path/to/project
```

Sometimes there is nothing to upgrade to. For example, `xlsx` 0.18.5 on npm has a prototype pollution and a ReDoS advisory, and the fixed versions were never published to npm. `mitigate` takes each such vulnerability that your code calls into, shows the model the advisories and your call sites, and asks for guards there: input validation, size caps, removing dangerous keys, or a safer option of the same API. Your checks must pass or the change is rolled back. Manifests, lockfiles and installed packages are never edited, and the model may answer that no guard applies.

The vulnerability stays in every report, marked as mitigated with the remaining risk, as long as the added code is still there. Upgrade with `fix` once a fixed release ships.

### vet

```bash
node dist/cli.js vet lodash@4.17.20 left-pad pypi:requests==2.31.0 go:github.com/gin-gonic/gin@v1.9.0 cargo:serde nuget:Newtonsoft.Json@12.0.1
node dist/cli.js vet axios --deny-license GPL-3.0 AGPL-3.0 --strict --json
```

The check before you add a package. Packages are npm by default; use `pypi:`, `go:`, `cargo:` or `nuget:` for the others. With no version it checks the latest release. It reports malware (including releases already pulled from the registry), known vulnerabilities with their fixed release, deprecated or yanked releases, release age (younger than `--min-age` days, default 7, gives a warning, since hijacked releases are usually caught within days), and the license against `--allow-license` or `--deny-license`. Each package gets PASS, WARN or FAIL. The exit code is `1` when any fails, and `--strict` makes warnings fail too.

### runtime

```bash
node dist/cli.js runtime path/to/repo                  # report
node dist/cli.js runtime path/to/repo --fix            # pin the base images
node dist/cli.js runtime path/to/repo --fail-on risk --json
```

Some vulnerabilities are not in any package. Node2Shell (CVE-2026-111497) is a bug in the Brotli decoder built into Node.js, and the same upstream bug was fixed in .NET 8.0.33. A lockfile scan can't see these. `runtime` reads every Dockerfile under the directory and checks the Node.js and .NET images they build on. For pinned tags (`node:22.20.0-slim`) it lists the vulnerabilities fixed in later releases of the same line. Floating tags (`node:22-bookworm-slim`) depend on what the registry served at build time, so it reports and pins them. It also warns when support ends within 90 days, or already has.

`--fix` rewrites each affected `FROM` line (or the `ARG` it takes the version from) to the newest release of the same line, keeping the variant. It never changes the major version. A `@sha256` digest is dropped, because the new one is only known after pulling. Rebuild and redeploy afterwards.

### audit

```bash
node dist/cli.js audit . --sbom api.cdx.json
```

Runs lockfile scans, the runtime check and any SBOMs in one go. It puts a CVE that shows up in several components at the top, each with its own fix. Node2Shell is the example: one Brotli bug shipped inside Node.js, .NET and Debian's `libbrotli1`. Upgrading one leaves the others exposed. `--fail-on any|high|risk` turns the result into a gate. By default it only reports.

## GitHub Action

```yaml
name: CVE scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci            # applies backports via postinstall, needed by verify
      - uses: KJLavender/Auto-FIX-CVE@main
        with:
          fail-on: likely      # any | likely | high | risk | none
```

The action scans, writes a table to the job summary, uploads the SARIF report to code scanning, and runs `verify` when the project has backports. Inputs: `path`, `recursive`, `baseline`, `min-severity`, `fail-on`, `include-dev`, `sarif-file`, `upload-sarif`, `verify`.

## Benchmark

Eight real security upgrades that break or could break code. Each is a tiny project with tests in `bench/cases`. `npm run bench` copies each one to a temp directory, runs `fix --yes`, and measures the result:

| Case | Upgrade | Vulns before → after | Result | Model rounds | Source lines changed | Cost | Time |
|---|---|---|---|---|---|---|---|
| js-jsonwebtoken | jsonwebtoken 8.5.1 → 9.0.0 | 3 → 0 | fixed | 0 | none | $0.000 | 6s |
| js-marked | marked 2.1.3 → 4.3.0 | 2 → 0 | fixed | 1 | +1 −1 | $0.015 | 11s |
| js-xml2js | xml2js 0.4.23 → 0.5.0 | 1 → 0 | fixed | 0 | none | $0.000 | 4s |
| py-poetry-pyjwt | pyjwt 1.7.1 → 2.15.1, pytest 8.4.2 → 9.1.1 | 12 → 0 | fixed, fixed | 1 | +2 −2 | $0.025 | 36s |
| py-pipenv-urllib3 | urllib3 1.26.5 → 2.8.0 | 10 → 0 | fixed | 1 | +1 −1 | $0.019 | 23s |
| py-pyjwt | pyjwt 1.7.1 → 2.15.0 | 11 → 0 | fixed | 1 | +2 −2 | $0.024 | 13s |
| py-urllib3 | urllib3 1.26.5 → 2.8.0 | 10 → 0 | fixed | 1 | +1 −1 | $0.018 | 13s |
| py-werkzeug | werkzeug 2.2.3 → 3.1.9 | 8 → 0 | fixed | 1 | +2 −2 | $0.017 | 13s |

All 57 known vulnerabilities were fixed and every project's tests still pass. Six upgrades broke the code, and the model repaired each in one round by changing one or two lines: marked's removed callable export, PyJWT 2's required `algorithms` and `str` tokens, urllib3 2's `method_whitelist` renamed to `allowed_methods` (under uv and Pipenv), and Werkzeug 3's removed `url_quote`. Total model cost was about $0.12. The numbers are in `bench/RESULTS.md`. Model output varies between runs. Typical cost elsewhere: $0.02-0.03 per upgrade repair and about $0.07 per backport.

## Security model

The model never runs anything. It is called with no tools and can only return JSON: a verdict, an explanation, or search/replace edits. This tool decides which commands run (the install, your checks, the PoCs). Advisory text and upstream diffs are untrusted input, so the model's output is limited:

- Code edits are exact search/replace operations. They cannot touch `package.json`, lockfiles or anything outside the project. Backport edits stay inside the one package being patched.
- PoC scripts run under the Node.js permission model (`--permission`): read-only access to the project, no file writes, no child processes, no native addons, and a 10 second timeout.
- Nothing is kept unless your checks pass, and for backports the PoCs too.

The commands themselves run with the least they need:

- No credentials. Installs and checks get an environment with only what builds need (`PATH`, home and temp directories, proxy and CA settings, package-manager config). Tokens and keys such as `GITHUB_TOKEN` and `AWS_*` are left out, so the install script of a freshly upgraded, possibly compromised release can't read them. If an install needs one, such as `NPM_TOKEN` for a private registry, name it in `AUTOFIX_PASS_ENV=NPM_TOKEN`.
- `--ignore-scripts` (on `fix` and `mitigate`) stops packages' install scripts from running. It also turns backports off, since they rely on the project's `postinstall`.
- Scope check. In a git repository, each fix is compared afterwards with what it said it would change. If another tracked file changed, or a new file appeared in a sensitive place (CI config, `.npmrc`, `.env`, git hooks, a `Dockerfile`), everything since the fix started is rolled back and the fix is reported as failed. Folders that package managers rewrite anyway (`node_modules`, `vendor`, `.venv`, `target`, `obj`, `.yarn`) are allowed. `--allow-changes <path...>` permits more.
- Audit log. `fix` and `mitigate` write `.autofix-cve/audit/<command>-<time>.jsonl`, one JSON line per event: the plan, every command with its exit code, every model call with a SHA-256 of the prompt and the full reply that was applied, and the results. `--audit-log <file>` writes it elsewhere and `--no-audit` turns it off.
- Your own sandbox. Set `AUTOFIX_EXEC_WRAPPER` and every project command runs inside it, with `{dir}` replaced by the project directory and the command added as the last argument. For example: `docker run --rm -v {dir}:/work -w /work node:22 sh -c`.

## LLM backend

By default the model is called through the Claude Code CLI (`claude -p`) in headless mode, with tools, settings and session history turned off. It uses your existing login, so you need no API key. `scan` without `--triage` does not call a model at all.

| Variable | Default | Meaning |
|---|---|---|
| `AUTOFIX_MODEL` | `claude-sonnet-5-5` | model id |
| `AUTOFIX_EFFORT` | `medium` | reasoning effort |
| `AUTOFIX_LLM_BIN` | `claude` | path to the CLI executable |
| `AUTOFIX_POETRY`, `AUTOFIX_PIPENV` | `poetry`, `pipenv` | command to use, e.g. `uvx poetry` |
| `AUTOFIX_PNPM`, `AUTOFIX_YARN` | `pnpm`, `yarn` | command to use, e.g. `npx pnpm@9` |

If a local CLI is not an option, for example a company gateway in CI, set `AUTOFIX_LLM=openai` to call any OpenAI-compatible `/chat/completions` endpoint:

| Variable | Default | Meaning |
|---|---|---|
| `AUTOFIX_LLM` | `cli` | `cli` or `openai` |
| `AUTOFIX_OPENAI_BASE_URL` | required | e.g. `https://gateway.example.com/v1` |
| `AUTOFIX_OPENAI_API_KEY` | none | sent as `Authorization: Bearer …` |
| `AUTOFIX_MODEL` | required | a model the endpoint serves |
| `AUTOFIX_OPENAI_JSON` | `json_schema` | `json_schema`, `json_object`, or `none` if the gateway has no `response_format` |
| `AUTOFIX_PRICE_INPUT`, `AUTOFIX_PRICE_OUTPUT` | `0` | USD per million tokens, so `--max-cost` can count spending |

A reply that is not valid JSON, or lacks a required field, gets one retry before the fix fails and rolls back. `doctor` checks that the endpoint answers.

## Mirrors and offline use

Every outside service can be pointed at a mirror, for networks that reach the internet only through a proxy such as Nexus.

| Variable | Default | Used for |
|---|---|---|
| `AUTOFIX_OSV_URL` | `https://api.osv.dev/v1` | advisories |
| `AUTOFIX_NPM_REGISTRY` | `npm_config_registry`, else `https://registry.npmjs.org` | skipping deprecated releases |
| `AUTOFIX_PYPI_URL` | `https://pypi.org/pypi` | skipping yanked releases |
| `AUTOFIX_CRATES_INDEX` | `https://index.crates.io` | crates.io index |
| `AUTOFIX_CRATES_API` | `https://crates.io/api/v1` | `vet` for crates |
| `AUTOFIX_GO_PROXY` | `https://proxy.golang.org` | `vet` for Go modules |
| `AUTOFIX_NUGET_API` | `https://api.nuget.org/v3` | `vet` for NuGet |
| `AUTOFIX_GITHUB_API` | `https://api.github.com` | backport diffs (GitHub Enterprise) |
| `AUTOFIX_EPSS_URL` | `https://api.first.org/data/v1/epss` | EPSS scores: a URL, a local JSON file, or `off` |
| `AUTOFIX_KEV_URL` | CISA's feed | KEV catalog: a URL, a local JSON file, or `off` |
| `AUTOFIX_NODE_RELEASES_URL`, `AUTOFIX_NODE_VULNS_URL`, `AUTOFIX_NODE_CHANGELOG_URL`, `AUTOFIX_NODE_SCHEDULE_URL`, `AUTOFIX_DOTNET_RELEASES_URL` | the official sources | `runtime` release and advisory data |

When run through npm or npx, the registry from your `.npmrc` is used automatically. If a registry can't be reached, the tool still works, but it can't rule out deprecated or yanked versions.

## FAQ

Does it change my packages on its own? No. `fix` shows a plan and waits for `y`. `scan` never changes anything.

What if an upgrade breaks my code? The model tries to repair the call sites. If your checks still fail, everything is rolled back. A breaking upgrade is never tried without checks to verify it.

Does it need an API key? No, unless you choose the `openai` backend.

## Development

```bash
npm test            # unit tests (offline)
npm run typecheck
npm run dev -- scan test/fixtures/vuln-app
npm run bench       # builds, then runs the benchmark (calls the model)
```

The fixtures under `test/fixtures/` are intentionally vulnerable. Copy them to a temporary directory before running `fix`, because it changes the project in place.

## License

MIT
