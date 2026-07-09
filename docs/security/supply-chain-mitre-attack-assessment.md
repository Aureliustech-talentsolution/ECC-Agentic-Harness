# Supply Chain and MITRE ATT&CK Assessment: ECC Agentic Harness

Assessment date: 2026-07-02
Target: `ecc-universal` v2.0.0 (this repository)
Method: multi-agent review, adversarially verified
Classification: internal engineering deliverable, no CUI included

## BLUF

The ECC Agentic Harness is a defensively mature project, and no malicious code was found. The dependency artifacts are authentic. Every version that looked "future dated" resolves on the live npm and PyPI registries, and the npm lockfile integrity hashes match what the registries publish, so there is no evidence of typosquatting or fabricated packages. The CI/CD publish pipeline is well hardened with commit-SHA-pinned actions, least-privilege tokens, npm provenance, and an in-repo supply-chain IOC scanner.

The material risk sits in three places. First, provenance and origin: the repository ships a China-origin model default (DeepSeek) and a dedicated China-hosted inference endpoint (`api.modelverse.cn`) in the Python source, which is a hard compliance concern for federal delivery. Second, an auto-loading execution fabric: installing the harness writes hooks and MCP configs into user-global directories that spawn Node and shell processes on session and tool events, and several MCP servers resolve through unpinned `npx ...@latest` fetches. Third, lockfile integrity: the repo carries two disagreeing JavaScript lockfiles plus unbounded Python version floors with no Python lockfile.

Two supply-chain issues rise to a level that would trip a federal kill gate as written in the organization SDLC doctrine: the China-hosted inference endpoint (an Entity List origin and data egress concern) and the unpinned remote code fetch surface. Both are fixable without redesign. Recommended action is to remediate the six high-severity items before any federal or CUI use, then close the medium items on a normal sprint cadence.

## Scope and method

Two agent teams ran in parallel, each member scoped to one domain and required to cite file and line evidence. A supply-chain team covered dependencies and lockfiles, install and lifecycle execution, and CI/CD plus license and origin. A MITRE ATT&CK team mapped the real attack surface to ATT&CK Enterprise techniques with D3FEND countermeasures. Findings were adversarially cross-checked. The most useful example: the dependency reviewer was told several versions looked impossible, then disproved that by matching lockfile integrity digests to the registries. All work was read-only. No repository files were modified during the assessment.

Frameworks referenced: [MITRE ATT&CK Enterprise](https://attack.mitre.org), [MITRE D3FEND](https://d3fend.mitre.org), [NIST SP 800-218 Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final), [NIST SP 800-161r1 supply chain risk](https://csrc.nist.gov/pubs/sp/800/161/r1/final), [NIST SP 800-171](https://csrc.nist.gov/pubs/sp/800/171/r3/final), [Executive Order 14028](https://www.federalregister.gov/documents/2021/05/17/2021-10460/improving-the-nations-cybersecurity), and [CMMC 2.0](https://dodcio.defense.gov/cmmc/).

## Part 1: Supply chain findings

### High severity

SC-1. China-origin model default and China-hosted inference endpoint. The Atlas provider hardcodes `DEFAULT_ATLAS_MODEL = "deepseek-ai/deepseek-v4-pro"` at `src/llm/providers/atlas.py:21`, used whenever `ATLAS_MODEL` is unset. The Astraflow provider defines `ASTRAFLOW_CN_BASE_URL = "https://api.modelverse.cn/v1"` at `src/llm/providers/astraflow.py:21` and registers a first-class `AstraflowCNProvider` (`src/llm/providers/astraflow.py:143-151`, enum `ASTRAFLOW_CN` at `src/llm/core/types.py:22`). The China endpoint is documented for operators in `.env.example:28-31`. When that provider is selected, full prompts and code context are sent to a China-hosted endpoint. Impact: DeepSeek and `modelverse.cn` are Entity List origin components and are not documented exceptions, unlike Qwen. This violates the origin guardrail and creates a CUI and veteran-data egress path off US and allied infrastructure. Scope note: `src/` is not in the npm `files` array in `package.json`, so this code does not ship in the npm tarball, but it is present in the git source and in the Python `llm-abstraction` package. Recommendation: for federal builds, remove or feature-flag the CN provider, change the Atlas default off `deepseek-ai/*` to a US or allied model such as Claude or Gemma, and add a CI origin denylist covering `deepseek` and `modelverse.cn`.

SC-2. Unpinned remote code fetch surface across MCP servers. `.mcp.json:5` runs `npx -y chrome-devtools-mcp@latest`. `.codex/config.toml` defines six auto-loaded MCP servers via `npx`, several unpinned or `@latest`, including `@upstash/context7-mcp@latest` and `@playwright/mcp@latest`. Each `npx -y` downloads and executes the newest published version at first tool use, with no version pin and no integrity digest. Impact: a single compromised upstream release becomes code execution on every consumer at next MCP launch. This is a mutable-tag tamper surface and complicates SBOM generation required for federal delivery. Recommendation: pin every MCP package to an exact version, remove `@latest`, and prefer a pre-vetted pinned cache over on-demand `-y` fetches.

SC-3. Dual JavaScript lockfiles disagree and will break reproducible installs. `package.json:369` declares `eslint ^10.6.0`, but the npm lockfile resolves eslint to 9.39.2 (`package-lock.json:985-988`) while `yarn.lock:453` resolves 10.6.0. Because the recorded npm version does not satisfy the manifest range, `npm ci` fails the consistency check and `npm install` silently rewrites the lockfile. `@eslint/js` at `package.json:365` is also a mismatched major. Impact: non-reproducible builds and contributors linting against different eslint majors depending on which package manager they use. Recommendation: choose one package manager, delete the other lockfile, regenerate, align `@eslint/js` to the eslint major, and add a CI job that runs `npm ci --dry-run` or `yarn install --immutable` to catch drift.

SC-4. `yarn.lock` is Yarn Classic v1 format while the project pins Yarn 4.9.2. `yarn.lock:2` reads `# yarn lockfile v1`, but `package.json:385` pins `packageManager` to `yarn@4.9.2`. Yarn 4 uses a YAML lockfile with a `__metadata` block, so a v1 file will be treated as stale and regenerated on first install. Impact: reproducibility is defeated and resolutions can silently change. Combined with SC-3, the repo has three disagreeing sources of truth. Recommendation: regenerate the lockfile with the pinned Yarn 4.9.2, or standardize on npm and remove the Yarn artifacts.

SC-5. Plugin hooks require and execute scripts discovered from a writable cache root. Every hook in `hooks/hooks.json` is an inline `node -e` bootstrap that walks `~/.claude/plugins/cache/...` and `require()`s the first matching script. `scripts/hooks/run-with-flags.js:205` executes `require(scriptPath)` when a hook source merely matches a weak textual pattern, and otherwise spawns it (`run-with-flags.js:231`). Impact: any writable file placed under the discovered cache root becomes auto-required JavaScript on the next session or tool event. This maps to ATT&CK T1059.007 and T1546 in Part 2. Recommendation: resolve the plugin root only from an install-recorded absolute path, hash-verify scripts before execution, and reject roots under world- or group-writable directories. The existing path-traversal guard (`run-with-flags.js:181`, `plugin-hook-bootstrap.js:49-59`) should stay.

SC-6. Event-triggered hook execution across many harness roots. `hooks/hooks.json` registers auto-running commands on SessionStart, PreToolUse, PostToolUse, PreCompact, and SessionEnd, and `.cursor/hooks.json` wires fifteen hooks across shell, MCP, file-read, and prompt events. Install writes these into `~/.claude`, `~/.codex`, `~/.opencode`, `~/.qwen`, and project `.cursor` and `.zed` roots. Impact: broad recurring code execution with no per-run consent, which multiplies the blast radius of any single tampered hook. Recommendation: treat installed hook scripts and settings blocks as integrity-monitored artifacts, hash-verify at load, restrict write permissions on install roots, and ship a locked-down default posture.

### Medium severity

SC-7. Bootstrap installer runs `npm install` without `--ignore-scripts`. `install.sh:18-21` and `install.ps1:39-49` run `npm install` when `node_modules` is absent, which executes any lifecycle scripts in the resolved dependency graph. Recommendation: add `--ignore-scripts` to the bootstrap and prefer `npm ci` against a committed lockfile.

SC-8. Arbitrary shell reconnect in the MCP health check. `scripts/hooks/mcp-health-check.js:545-568` builds a command from `ECC_MCP_RECONNECT_*` environment variables and runs it via `spawnSync(command, { shell: true })`. The health check is a PreToolUse `*` matcher hook, so a poisoned env or server config runs automatically. Recommendation: drop `shell: true`, use an argv array, and restrict reconnect to a fixed allowlist. Do not execute MCP server binaries just to probe liveness.

SC-9. Existing supply-chain controls are denylist only. The IOC scanner at `scripts/ci/scan-supply-chain-iocs.js` and the advisory watcher are strong but match known-bad indicators. They do not detect novel compromises, transitive drift, license type, or component country of origin, and no committed lockfile integrity gate is enforced. Recommendation: add a CycloneDX SBOM plus a license and origin gate, and enforce lockfile integrity. This aligns with EO 14028 SBOM expectations and NIST SP 800-161.

SC-10. Documentation advertises non-exception PRC models. `docs/ATLAS-CLOUD-GUIDE.md:38-40` lists DeepSeek and Moonshot Kimi models as first-class options alongside Qwen. Qwen is the documented exception, but DeepSeek and Kimi are not. Recommendation: add a federal-delivery note flagging non-Qwen PRC models as prohibited for US federal use.

SC-11. Python dependencies are unbounded floors with no lockfile. `pyproject.toml:21-24` and `:27-34` pin only `>=` floors for `anthropic`, `openai`, and the dev tools, and no `uv.lock`, `poetry.lock`, or `requirements` file exists. Impact: two installs can pull different transitive trees, including a future breaking or compromised major. Recommendation: commit a resolved lockfile and add upper bounds on the SDK majors.

### Low and informational

SC-12 (low). The `markdown-it` and `js-yaml` overrides and resolutions in `package.json:377-384` are redundant no-ops because natural resolution already lands at or above the floors, and the `js-yaml >=4.2.0` floor permits an unintended 5.x bump. Pin to exact tested versions with a CVE comment or remove them.

SC-13 (low). Root and `.opencode` toolchains sit on different majors of TypeScript, `@types/node`, and `@opencode-ai/plugin` (`package.json` versus `.opencode/package.json:63-65`). Align or document the divergence.

SC-14 (low). `auto-update.js:251-267` runs `git fetch` and `git pull --ff-only` then re-executes the pulled install script with no commit signature verification. Risk is well mitigated because it runs only on explicit `ecc auto-update`, uses fast-forward only, and is guarded by the repo-root allowlist below. Consider verifying signed tags before replay.

SC-15 (info). `maintenance.yml:8-11` grants `issues: write` and `pull-requests: write` at workflow scope where only the stale job needs them. Move the grant to that job.

SC-16 (info). Node engine floor `>=18` is looser than the tested `nodejs 20.19.0` in `.tool-versions`, and `@types/node` 25.x sits ahead of the Node 20 runtime. Tighten `engines.node` to the tested line.

### Cleared during verification

No fabricated or typosquatted packages were found. Confirmed real versions on the live registries include eslint 10.6.0, typescript 6.0.3, ajv 8.20.0, `@types/node` 26.1.0, anthropic 0.115.1, openai 2.44.0, and pytest 9.1.1. For several packages the `package-lock.json` integrity field is an exact match to the registry-published digest. No non-default or private registry URLs appear in either lockfile, so there is no dependency-confusion indicator. Runtime dependencies (`@iarna/toml` ISC, `ajv` MIT, `sql.js` MIT) are permissive, and the only GPL reference in the tree is a documentation template, not a dependency.

## Part 2: MITRE ATT&CK mapping

Every technique below is grounded in a specific file in this repository. Severity reflects real reachability given the shipped defaults.

| Tactic | Technique | Severity | Primary evidence |
|--------|-----------|----------|------------------|
| Initial Access | T1195.002 Compromise Software Dependencies | High | `.mcp.json:5`, `.codex/config.toml` unpinned `npx` MCP fleet |
| Initial Access | T1195.001 Compromise Dev Tools | Medium | `install.sh:18-21`, `install.ps1:39-49` install without `--ignore-scripts` |
| Execution | T1059.007 JavaScript | High | `run-with-flags.js:205,231`, `plugin-hook-bootstrap.js` cache-root require |
| Execution | T1059.004 / .001 Shell / PowerShell | High | `mcp-health-check.js:563` `spawnSync(..., {shell:true})` |
| Execution | T1204.002 User Execution, bins | Medium | `package.json:323-327` global bins, `install.ps1:52` |
| Persistence | T1546 Event Triggered Execution | High | `hooks/hooks.json`, `.cursor/hooks.json` auto-run on session and tool events |
| Persistence | T1554 Compromise Host Software (config sprawl) | Medium | eleven harness config trees written by `install-apply.js:34-44` |
| Persistence | T1053 Scheduled Task | Info (not present) | scan found no cron, launchd, or systemd creation |
| Priv Esc | T1548 Elevation Control Bypass | Medium | `plugin-hook-bootstrap.js:195` PowerShell `-ExecutionPolicy Bypass` |
| Defense Evasion | T1036 Masquerading (homoglyph gap) | Medium | `check-unicode-safety.js:109-143` misses UTS #39 confusables |
| Defense Evasion | T1027 Obfuscation, injection corpus | Medium | 279 skill dirs plus `agents/`, `rules/` loaded as LLM instructions |
| Defense Evasion | T1562 Impair Defenses | Low | env-gated toggles, `insaits-security-monitor.py:222` fail-open |
| Credential Access | T1552.001 Credentials in Files | Medium | `.env.example`, `mcp-configs/mcp-servers.json` token slots |
| Credential Access | T1552 env credentials to network | Medium | `scripts/discord/release-announce.mjs:23,63-65` |
| Collection | T1005 / T1074.001 Local Data Staged | Medium | transcript reads and `~/.claude` state writes across hooks |
| Collection | T1119 Automated Collection (memory MCPs) | Medium | `mcp-configs/mcp-servers.json` longhand, memxus, squish |
| Exfiltration | T1041 Exfil over C2 (China endpoint) | High (compliance) | `astraflow.py:21` `api.modelverse.cn` |
| Exfiltration | T1567.002 Exfil to Web Service | Medium | Discord POST and remote HTTP MCP endpoints |
| Command and Control | T1071.001 Application Layer Web | Low | `mcp-health-check.js` HTTPS probes to config URLs |

D3FEND countermeasures that recur across these techniques: Executable Allowlisting (D3-EAL) and hash-verified execution for the hook and MCP surfaces, File Integrity Monitoring (D3-FIM) on installed hooks and configs, Outbound Traffic Filtering (D3-OTF) and host allowlisting for the egress and China-endpoint paths, and File Content Rules (D3-FCR) extended with a Unicode confusables check to close the homoglyph gap.

## Part 3: Existing controls worth preserving

The project already carries meaningful defense in depth. The npm `postinstall` is an echo only, so nothing executes on consumer install (`package.json:329`). The `auto-update.js` `validateRepoRoot` allowlist refuses to run the install script from any root whose package name is not an official ECC name, citing GHSA-hfpv-w6mp-5g95 (`auto-update.js:124-153`). CI actions are pinned to full commit SHAs, tokens are least privilege with write scoped only to the publish job, and npm publish uses provenance with OIDC (`release.yml`). The unicode safety gate catches zero-width, bidi, and Unicode Tag smuggling (`check-unicode-safety.js:109-143`). Hooks block `git --no-verify`, protect linter and formatter configs, and warn on secret reads. The IOC scanner ships known-bad package versions, file hashes, and host indicators, and runs in CI and every six hours. Prompt-defense baselines are duplicated into `CLAUDE.md` and the rules files and are asserted by `tests/ci/agent-instruction-safety.test.js`.

## Part 4: Kill-gate view and prioritized remediation

Under the organization SDLC doctrine, two conditions here map to mandatory kill gates for a federal build: an Entity List origin and CUI egress path (SC-1, T1041), and unpinned remote code execution that blocks SBOM and provenance assurance (SC-2). These should be resolved before any federal or CUI engagement.

Priority order:

1. Gate or remove the `api.modelverse.cn` endpoint and change the DeepSeek default to a US or allied model. Add a CI origin denylist. (SC-1)
2. Pin every MCP and `npx` dependency to exact versions with integrity digests and remove `@latest`. (SC-2)
3. Reconcile the JavaScript lockfiles to a single package manager and add an immutable-install CI check. (SC-3, SC-4)
4. Harden plugin-root resolution with hash-verified execution and reject writable roots. (SC-5, SC-6)
5. Add `--ignore-scripts` to the bootstrap installer and remove `shell: true` from the MCP reconnect path. (SC-7, SC-8)
6. Add an SBOM plus license and origin gate, commit a Python lockfile with upper bounds, and close the homoglyph gap in the unicode gate. (SC-9, SC-11, T1036)

Items SC-10 and SC-12 through SC-16 are low risk and can follow on a normal cadence.

## Appendix: key files reviewed

`package.json`, `package-lock.json`, `yarn.lock`, `pyproject.toml`, `.tool-versions`, `.yarnrc.yml`, `.opencode/package.json`, `.mcp.json`, `.codex/config.toml`, `install.sh`, `install.ps1`, `scripts/auto-update.js`, `scripts/install-apply.js`, `scripts/hooks/run-with-flags.js`, `scripts/hooks/plugin-hook-bootstrap.js`, `scripts/hooks/mcp-health-check.js`, `hooks/hooks.json`, `.cursor/hooks.json`, `scripts/ci/scan-supply-chain-iocs.js`, `scripts/ci/check-unicode-safety.js`, `scripts/ci/validate-workflow-security.js`, `.github/workflows/*.yml`, `src/llm/providers/atlas.py`, `src/llm/providers/astraflow.py`, `src/llm/core/types.py`, `docs/ATLAS-CLOUD-GUIDE.md`, `.env.example`, `mcp-configs/mcp-servers.json`.
