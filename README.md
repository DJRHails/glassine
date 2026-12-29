# glassine

Transparent [sops](https://github.com/getsops/sops)-backed encryption for git.

Glassine is the translucent archival paper used to protect valuable documents.
This tool keeps sops envelopes in your git history while your working tree
holds plaintext: **opaque to the remote, transparent to anyone holding a key.**
It is a single bash script that wires git's clean, smudge, diff and merge
hooks to sops.

```text
              ┌────────── repository / GitHub ──────────┐
              │   sops envelopes (AES-256-GCM + MAC)    │
              └─────────────────────────────────────────┘
                   ▲ clean (encrypt)      │ smudge (decrypt)
                   │ git add / status     ▼ checkout / clone
              ┌────────── working tree ─────────────────┐
              │   plaintext you edit, grep, and source  │
              └─────────────────────────────────────────┘
```

Like [transcrypt](https://github.com/elasticdog/transcrypt), but with sops
underneath: per-host post-quantum age keys instead of one shared password,
real recipient management, revocation that doesn't orphan history, and a
maintained crypto engine — glassine itself contains **zero cryptographic
decisions**, beyond refusing classical keys unless you ask for them.

Status: in daily use on my own repositories. It has not had an external
security review; see [Limitations](#limitations).

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/DJRHails/glassine/main/glassine \
  -o ~/.local/bin/glassine && chmod +x ~/.local/bin/glassine
```

Requires `git` ≥ 2.25, [`sops`](https://github.com/getsops/sops) ≥ 3.12 and
[`age`](https://github.com/FiloSottile/age) ≥ 1.4.0 (`brew install sops age`).
`perl`, where present, speeds up `glassine init` on a fresh clone; without it
init behaves the same, only slower.

## Quickstart

In any repository:

```bash
glassine init                 # wires filters + merge driver; creates .sops.yaml
                              # with this host's post-quantum age key
glassine protect 'secrets/**' # choose what to protect (writes .gitattributes;
                              # encrypts any already-tracked matches)
```

Then just work: files under `secrets/` are plaintext in your tree and
envelopes in every commit. `git diff` shows plaintext, merges happen in
plaintext.

Each host decrypts with its own age identity, in the keys file sops already
reads (`SOPS_AGE_KEY_FILE`, else `~/.config/sops/age/keys.txt`;
`~/Library/Application Support/sops/age/keys.txt` on macOS). If the host has
no `age1pq1` identity yet, `init` mints one there with `age-keygen` (mode
0600) — back that file up. Without age ≥ 1.4.0, `init` stops and says so.

## Post-quantum by default

Since 0.10, glassine only grants **post-quantum** recipients: age's hybrid
ML-KEM-768 + X25519 keys (`age1pq1…`, the default from `age-keygen` 1.4.0).
SSH keys and X25519 `age1…` keys rest on elliptic curves or RSA, which a
large enough quantum computer breaks, and envelopes committed today are
there to be harvested. sops wraps each data key to every recipient of a
rule, so **a rule is only as strong as its weakest recipient**.

- `allow` refuses `ssh-ed25519`, `ssh-rsa`, X25519 `age1…` and
  `github:<user>` (GitHub publishes only SSH keys) with a message saying how
  to get an `age1pq1` key. `--classical` grants them anyway, with a warning.
- `init --classical` bootstraps from `~/.ssh/id_ed25519.pub` as before 0.10.
- `check`, `status`, `allow` and `revoke` warn about every rule that still
  holds a classical recipient. To migrate an existing repository: `allow`
  each reader's `age1pq1` key, check that every host decrypts, then
  `revoke` the old SSH keys.

SSH identities still decrypt as before: sops probes `~/.ssh/id_ed25519` and
`~/.ssh/id_rsa` itself, and for keys under any other name (`id_github`, …)
glassine scans `~/.ssh` for the pair matching the envelope's recipients and
pins the winner as `git config glassine.identity` (override with
`SOPS_AGE_SSH_PRIVATE_KEY_FILE`). Age keys files are matched the same way, by
the `# public key:` line `age-keygen` writes above each identity, so a keys
file that opens nothing costs no sops call.

On a fresh clone, `glassine init` decrypts the working tree in place — only
the envelopes one of your keys can open; the rest are left as they are and
listed, never re-smudged for nothing. Keyless clones simply see envelopes —
they round-trip safely and can never corrupt or leak anything.

## Sharing and revoking access

```bash
glassine allow 'age1pq1… alice'          # a literal key, with a comment
glassine allow alice.txt                 # a file of keys: `age-keygen -y` output,
                                         # or the `# public key:` lines of a keys.txt
glassine revoke alice                    # forward-only; rotates data keys

glassine allow --path 'infra/**' bob.txt # bob reads infra/** only
glassine revoke --path 'infra/**' bob    # …and loses just that again

glassine allow --classical github:carol  # SSH keys: allowed, but classical-strength
```

A reader gets a key with `age-keygen >> ~/.config/sops/age/keys.txt` (age ≥
1.4.0) and sends you the `# public key: age1pq1…` line — public, safe to
paste anywhere.

`allow` and `revoke` edit `.sops.yaml` and immediately re-encrypt managed
files with fresh data keys (`sops rotate` semantics), so access changes take
effect in the next commit. `revoke` refuses to remove the last recipient.

Revocation is forward-only, like every client-side encryption scheme: the
revoked key keeps the history it could already read, loses everything after
the rotation. Surviving hosts keep **full** history — unlike a transcrypt
rekey, nothing is orphaned. If you revoke because of compromise, rotate the
secret *values* too.

Scope (`.gitattributes`, via `protect`) decides **which** files are
encrypted; `.sops.yaml` (via `allow`/`revoke`) decides **who** can read them
— repo-wide by default, per path with `--path`. A scoped grant creates a
creation rule for that glob ahead of the repo-wide catch-all (sops takes the
first match), seeded with the catch-all's recipients so it only ever widens
access; global `allow`s propagate into every scoped rule, and `check`/
`rotate` verify each envelope against the rule that actually covers it. On
overlapping globs the oldest rule wins. glassine only ever auto-edits a
`.sops.yaml` carrying its `managed by glassine` marker — hand-written
policies are left alone.

## Commands

| Command | Purpose |
|---|---|
| `init [--classical]` | configure filters + merge driver; bootstrap `.sops.yaml` with this host's `age1pq1` key (`--classical`: its SSH key); decrypt any still-encrypted worktree files |
| `protect <glob>…` | protect paths: write `.gitattributes` lines, encrypt already-tracked matches |
| `allow [--path <glob>] [--classical] <recipient>…` | add recipients (literal `age1pq1…` key or a file of them; with `--classical` also SSH keys, `.pub` files, X25519 keys, `github:user`) and rotate; `--path` scopes them to one glob |
| `revoke [--path <glob>] <pattern>` | remove matching recipients and rotate (every rule keeps ≥1 recipient); `--path` scopes the removal |
| `status` | list managed files and their index state; warn about classical-strength rules |
| `check` | fail if any staged managed file is unencrypted or drifted — use as a pre-commit hook; warn (non-fatally) about classical-strength rules |
| `rotate [files…]` | force re-encryption with fresh data keys under current `.sops.yaml` |
| `uninstall` | remove filter config from the repository |

`clean` / `smudge` / `textconv` / `merge` are internal hooks invoked by git.

## Merging

Encrypted files merge **in plaintext**: the merge driver decrypts base, ours,
and theirs, runs git's standard three-way merge, and re-encrypts clean
results. Conflicts surface as ordinary plaintext conflict markers in your
working tree; resolve and `git add` as usual (the add re-encrypts). Rebase,
cherry-pick, revert, and stash all ride the same machinery and work.

One caveat: if a merge brings in a **`.sops.yaml` change** (someone ran
`allow`/`revoke` on the other branch), merged envelopes are re-encrypted
under the *pre-merge* policy — a newly-allowed key silently can't read, a
newly-revoked one still can. `glassine check` detects this **recipient
drift**; fix it with `glassine rotate` and commit. Running `check` as a
pre-commit hook closes the gap entirely.

## How it works

git requires `clean` to be a **pure function** — the same plaintext must
yield byte-identical output, or every `git status` re-dirties the file. sops
output is deliberately randomised (fresh data key, IVs, MAC). glassine
reconciles the two by memoising against the index: if the staged envelope
decrypts to exactly the incoming plaintext, it is re-emitted unchanged.
Ciphertext changes **iff** plaintext changes.

This is also why transcrypt can never modernise its crypto: its determinism
comes from the cipher itself (HMAC-derived salts), freezing the scheme.
glassine gets determinism above the crypto layer, so the engine can evolve.

Safety properties:

- `filter.glassine.required=true` — a failing encrypt **aborts** the
  operation; git can never silently stage plaintext
- already-encrypted input passes through `clean` untouched — keyless
  checkouts round-trip envelopes losslessly
- `glassine check` catches the classic footgun where `.gitattributes`
  references a filter that isn't configured, so plaintext slips through —
  and flags recipient drift (envelopes whose key set no longer matches
  `.sops.yaml`, e.g. after a merge)
- empty files pass through unencrypted (sops refuses empty input, and there
  is nothing to protect); `check` and `status` treat them accordingly
- `git worktree add` works — secrets decrypt in new worktrees (filters are
  plain config, unlike transcrypt's per-worktree crypt directory)

## Performance

glassine is built for dotfiles-sized repositories. On a fresh clone holding
525 envelopes, `glassine init` decrypts the working tree in about 5 seconds,
and in 1 to 2 seconds with `perl` on the `PATH`. Envelopes that none of your keys can
open are skipped, so the same clone on a host with no matching key
initialises in under a second. `init` decrypts one file per core in
parallel; set `GLASSINE_JOBS` to change that.

These figures come from a few runs on one machine, so treat them as rough.
Day-to-day filter cost is listed under [Limitations](#limitations).

## Limitations

- A revoked-but-formerly-authorized host retains access to old history
  (inherent to all client-side schemes — rotate the secret values on
  compromise).
- `rotate` and `clean`'s comparison need a decryption identity; run them from
  an authorized host.
- Passphrase-protected SSH keys are unsupported by sops' age integration
  (ssh-agent can't perform X25519); use a passphrase-less per-host key or
  `SOPS_AGE_SSH_PRIVATE_KEY_CMD`.
- Merging encrypted files needs a decryption identity; keyless hosts fall
  back to ciphertext-level conflicts.
- **`git archive` exports plaintext on a keyed host** (smudge is applied to
  archive contents; keyless hosts get ciphertext). Don't tarball a checkout
  to share it.
- **Symlinks are never encrypted** — git bypasses filters for them; the link
  target is stored raw.
- Filters spawn one process per file: a mass-`touch` of ~100 secrets costs
  ~10s on the next `git status`. Fine at dotfiles scale; a long-running
  filter-process protocol is the known fix if it ever matters.
- Remote-side diffs of secrets are opaque churn (every real change mints a
  fresh data key). Local diffs are plaintext via textconv.
- No external security review. sops and age do the cryptography; glassine's
  own code is git plumbing and recipient bookkeeping, covered by integration
  tests but not fuzzed or audited.
- glassine matches age keys files by their `# public key:` comments. A
  hand-edited file whose comments name the wrong keys can make glassine skip
  an envelope that file would open; a file with any uncommented identity is
  always tried.
- CI runs on Ubuntu and macOS with sops 3.13.1 and age 1.4.0; Windows is
  untested. The script does not check the `git` and `sops` minimum versions
  above (for `age` it checks that `age-keygen` mints post-quantum keys), and
  CI does not test at them.

## Running the tests

```bash
# requires git, sops, ssh-keygen, age-keygen >= 1.4.0 (and shellcheck)
bash test/run.sh
shellcheck -x glassine test/run.sh
```

Each scenario in `test/run.sh` builds throwaway repositories, fresh ed25519
keys and age identities in a temp directory and drives real `git` and
`sops`. CI runs
the suite on every push to `main` and every PR, on Ubuntu and macOS, plus
`shellcheck` on Linux.

The suite isolates itself from your global git config and from your sops/age
identity: it unsets every `SOPS_*` variable and `XDG_CONFIG_HOME` before
running, so an exported `SOPS_AGE_SSH_PRIVATE_KEY_FILE` (or similar) cannot
override the throwaway keys each scenario uses. CI checks this by running
the suite a second time with a deliberately leaked sops/age environment.

## License

MIT
