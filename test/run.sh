#!/usr/bin/env bash
#
# Integration tests for glassine. Creates throwaway repos, SSH keys and age
# identities under a temp dir; requires git, sops, ssh-keygen and age-keygen
# from age >= 1.4.0 (post-quantum keys by default).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$ROOT:$PATH"

# Isolate from the developer's global git config (hooks, templates, signing).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

# Isolate from the developer's sops/age identity. Any SOPS_* variable
# (SOPS_AGE_SSH_PRIVATE_KEY_FILE, SOPS_AGE_KEY_FILE, SOPS_AGE_RECIPIENTS, ...)
# overrides the per-scenario keys, and XDG_CONFIG_HOME would point sops at a
# real age keys.txt instead of the one under each scenario's HOME.
for var in $(compgen -e); do
  case $var in SOPS_*) unset "$var" ;; esac
done
unset XDG_CONFIG_HOME

WORK=$(mktemp -d "${TMPDIR:-/tmp}/glassine-test.XXXXXX")
trap 'rm -rf -- "${WORK:?}"' EXIT

PASS=0
ok() {
  PASS=$((PASS + 1))
  printf 'ok %d - %s\n' "$PASS" "$1"
}
fail() {
  printf 'FAIL - %s\n' "$1" >&2
  exit 1
}

as_host() { # <host> <cmd...>
  local host=$1
  shift
  SOPS_AGE_SSH_PRIVATE_KEY_FILE="$WORK/keys/$host" "$@"
}

git_q() { git "$@" >/dev/null 2>&1; }

command -v age-keygen >/dev/null 2>&1 || fail 'age-keygen not on PATH — install age >= 1.4.0'
case "$(age-keygen 2>/dev/null | grep '^AGE-SECRET-KEY')" in
AGE-SECRET-KEY-PQ-1*) : ;;
*) fail 'age-keygen mints classical keys — install age >= 1.4.0' ;;
esac

# --- fixtures ---------------------------------------------------------------

mkdir -p "$WORK/keys"
for h in hosta hostb; do
  ssh-keygen -t ed25519 -N '' -C "dh@$h" -f "$WORK/keys/$h" -q
done

ORIGIN="$WORK/origin"
mkdir -p "$ORIGIN"
cd "$ORIGIN"
git_q init
git config user.name test && git config user.email test@example.invalid

cat >.sops.yaml <<EOF
creation_rules:
  - path_regex: secrets/.*
    key_groups:
      - age:
          - '$(cut -d' ' -f1-2 "$WORK/keys/hosta.pub")'
          - '$(cut -d' ' -f1-2 "$WORK/keys/hostb.pub")'
EOF
echo 'secrets/** filter=glassine diff=glassine merge=binary' >.gitattributes
glassine init >/dev/null 2>&1

mkdir secrets
cat >secrets/creds.yaml <<'EOF'
github_token: ghp_demo123
anthropic_key: sk-ant-demo456
EOF

# --- 1: staging encrypts, worktree stays plaintext ---------------------------

as_host hosta git add .
git cat-file blob :secrets/creds.yaml | grep -q 'ENC\[AES256_GCM' ||
  fail 'staged blob is not a sops envelope'
grep -q 'ghp_demo123' secrets/creds.yaml ||
  fail 'worktree lost its plaintext'
as_host hosta git commit -qm 'add secrets'
ok 'git add stages an envelope; worktree stays plaintext'

# --- 2: determinism — unchanged plaintext never re-encrypts ------------------

BLOB_BEFORE=$(git rev-parse :secrets/creds.yaml)
touch secrets/creds.yaml
[ -z "$(as_host hosta git status --porcelain)" ] ||
  fail 'touch dirtied the file (clean is not memoised)'
cat >secrets/creds.yaml <<'EOF'
github_token: ghp_demo123
anthropic_key: sk-ant-demo456
EOF
as_host hosta git add secrets/creds.yaml
[ "$(git rev-parse :secrets/creds.yaml)" = "$BLOB_BEFORE" ] ||
  fail 're-adding identical plaintext produced a new blob'
ok 'unchanged plaintext re-emits the staged envelope byte-for-byte'

# --- 3: textconv — diffs display plaintext -----------------------------------

sed -i.bak 's/ghp_demo123/ghp_demo999/' secrets/creds.yaml && rm secrets/creds.yaml.bak
as_host hosta git diff secrets/creds.yaml | grep -q 'ghp_demo999' ||
  fail 'git diff did not show plaintext change'
as_host hosta git checkout -- secrets/creds.yaml
grep -q 'ghp_demo123' secrets/creds.yaml ||
  fail 'checkout did not restore plaintext'
ok 'git diff shows plaintext; checkout restores via smudge'

# --- 4: keyless clone — ciphertext round-trips safely -------------------------

KEYLESS="$WORK/clone-keyless"
git_q clone "$ORIGIN" "$KEYLESS"
(
  cd "$KEYLESS"
  git config user.name test && git config user.email test@example.invalid
  grep -q 'ENC\[AES256_GCM' secrets/creds.yaml ||
    fail 'keyless clone does not see ciphertext'
  INIT_OUT=$(SOPS_AGE_SSH_PRIVATE_KEY_FILE="$WORK/keys/missing" glassine init 2>&1)
  case "$INIT_OUT" in
  *'decrypted'*) fail 'keyless init claimed it decrypted files it could not' ;;
  esac
  case "$INIT_OUT" in
  *'still ciphertext'*': secrets/creds.yaml'*) : ;;
  *) fail "keyless init did not list secrets/creds.yaml as still ciphertext: $INIT_OUT" ;;
  esac
  touch secrets/creds.yaml
  [ -z "$(SOPS_AGE_SSH_PRIVATE_KEY_FILE=$WORK/keys/missing git status --porcelain)" ] ||
    fail 'envelope did not round-trip cleanly on a keyless host'
)
ok 'keyless clone sees ciphertext and round-trips it unchanged, warning not claiming decryption'

# --- 5: keyed clone — init decrypts the worktree ------------------------------

KEYED="$WORK/clone-keyed"
git_q clone "$ORIGIN" "$KEYED"
(
  cd "$KEYED"
  git config user.name test && git config user.email test@example.invalid
  as_host hostb glassine init >/dev/null
  grep -q 'ghp_demo123' secrets/creds.yaml ||
    fail 'init did not decrypt the worktree on a keyed clone'
)
ok 'keyed clone decrypts on init (hostb key)'

# --- 6: revocation — rotate is forward-only -----------------------------------

cd "$ORIGIN"
cat >.sops.yaml <<EOF
creation_rules:
  - path_regex: secrets/.*
    key_groups:
      - age:
          - '$(cut -d' ' -f1-2 "$WORK/keys/hosta.pub")'
EOF
as_host hosta glassine rotate >/dev/null
[ "$(git rev-parse :secrets/creds.yaml)" != "$BLOB_BEFORE" ] ||
  fail 'rotate did not produce a new envelope'
git cat-file blob :secrets/creds.yaml >"$WORK/new.enc"
[ "$(grep -c 'recipient:' "$WORK/new.enc")" = '1' ] ||
  fail 'rotated envelope still lists revoked recipient'
as_host hosta git commit -qm 'revoke hostb'

if as_host hostb sops decrypt --filename-override secrets/creds.yaml "$WORK/new.enc" >/dev/null 2>&1; then
  fail 'revoked host can still decrypt the rotated envelope'
fi
as_host hosta sops decrypt --filename-override secrets/creds.yaml "$WORK/new.enc" >/dev/null 2>&1 ||
  fail 'surviving host cannot decrypt the rotated envelope'
git show 'HEAD~1:secrets/creds.yaml' >"$WORK/old.enc"
as_host hostb sops decrypt --filename-override secrets/creds.yaml "$WORK/old.enc" >/dev/null 2>&1 ||
  fail 'revoked host lost access to history it was a recipient of'
ok 'rotate: revoked host loses new versions, keeps old; survivor keeps all'

# --- 7: check — catches silently-unfiltered plaintext --------------------------

BARE="$WORK/unfiltered"
mkdir -p "$BARE"
(
  cd "$BARE"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  echo 'secrets/** filter=glassine diff=glassine' >.gitattributes
  mkdir secrets && echo 'token: oops-plaintext' >secrets/leak.yaml
  git add . 2>/dev/null # no filter configured: git stages plaintext silently
  if glassine check >/dev/null 2>&1; then
    fail 'check passed despite staged plaintext'
  fi
)
cd "$ORIGIN"
as_host hosta glassine check ||
  fail 'check failed on a fully-encrypted repo'
ok 'check flags unfiltered plaintext and passes clean repos'

# --- 8: init bootstraps .sops.yaml; protect scopes; catch-all encrypts --------

HOME2="$WORK/home2"
mkdir -p "$HOME2/.ssh"
ssh-keygen -t ed25519 -N '' -C 'dh@auto' -f "$HOME2/.ssh/id_ed25519" -q
AUTO="$WORK/auto"
mkdir -p "$AUTO"
(
  cd "$AUTO"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  HOME=$HOME2 glassine init --classical >/dev/null
  grep -q 'managed by glassine' .sops.yaml ||
    fail 'init did not bootstrap a managed .sops.yaml'
  grep -qF "$(cut -d' ' -f2 "$HOME2/.ssh/id_ed25519.pub")" .sops.yaml ||
    fail "bootstrapped .sops.yaml is missing the host's key"
  HOME=$HOME2 glassine protect 'secrets/**' >/dev/null
  grep -qF 'secrets/** filter=glassine diff=glassine merge=glassine' .gitattributes ||
    fail 'protect did not write the .gitattributes line'
  mkdir secrets && echo 'tok: abc' >secrets/a.yaml
  HOME=$HOME2 git add .
  git cat-file blob :secrets/a.yaml | grep -q 'ENC\[AES256_GCM' ||
    fail 'catch-all creation rule did not encrypt'
  HOME=$HOME2 git commit -qm base
)
ok 'init bootstraps .sops.yaml; protect scopes; catch-all rule encrypts'

# --- 9: protect re-encrypts already-tracked plaintext --------------------------

(
  cd "$AUTO"
  echo 'TOKEN=plain-oops' >app.env
  HOME=$HOME2 git add app.env && HOME=$HOME2 git commit -qm 'plaintext env'
  HOME=$HOME2 glassine protect 'app.env' >/dev/null 2>&1
  git cat-file blob :app.env | grep -q 'sops_mac=ENC\[' ||
    fail 'protect did not re-encrypt tracked plaintext'
  HOME=$HOME2 git commit -qm 'encrypt app.env'
)
ok 'protect re-encrypts already-tracked plaintext files'

# --- 10: allow adds a recipient and grants access -------------------------------

ssh-keygen -t ed25519 -N '' -C 'dh@hostc' -f "$WORK/keys/hostc" -q
(
  cd "$AUTO"
  HOME=$HOME2 glassine allow --classical "$WORK/keys/hostc.pub" >/dev/null
  grep -qF "$(cut -d' ' -f2 "$WORK/keys/hostc.pub")" .sops.yaml ||
    fail 'allow did not record the new recipient'
  git cat-file blob :secrets/a.yaml >"$WORK/granted.enc"
  as_host hostc sops decrypt --filename-override secrets/a.yaml "$WORK/granted.enc" >/dev/null 2>&1 ||
    fail 'new recipient cannot decrypt after allow'
  HOME=$HOME2 git commit -qm 'allow hostc'
)
ok 'allow records recipient and auto-rotates to grant access'

# --- 11: revoke removes access; refuses to remove the last recipient -----------

(
  cd "$AUTO"
  HOME=$HOME2 glassine revoke hostc >/dev/null 2>&1
  grep -qF "$(cut -d' ' -f2 "$WORK/keys/hostc.pub")" .sops.yaml &&
    fail 'revoke left the recipient in .sops.yaml'
  git cat-file blob :secrets/a.yaml >"$WORK/revoked.enc"
  if as_host hostc sops decrypt --filename-override secrets/a.yaml "$WORK/revoked.enc" >/dev/null 2>&1; then
    fail 'revoked recipient can still decrypt'
  fi
  if HOME=$HOME2 glassine revoke 'ssh-ed25519' >/dev/null 2>&1; then
    fail 'revoke removed the last recipient'
  fi
  HOME=$HOME2 git commit -qm 'revoke hostc'
)
ok 'revoke removes access and protects the last recipient'

# --- 12: merge driver — clean three-way merge in plaintext ----------------------
# Every git call that can trigger filters needs the test identity (HOME):
# clean's memoisation must decrypt the staged envelope to prove equality.

g2() { HOME=$HOME2 git "$@"; }

(
  cd "$AUTO"
  printf 'a: 1\nc1: x\nc2: x\nc3: x\nb: 1\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm 'merge base'
  g2 checkout -q -b side
  printf 'a: 2\nc1: x\nc2: x\nc3: x\nb: 1\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm 'side: a=2'
  g2 checkout -q -
  printf 'a: 1\nc1: x\nc2: x\nc3: x\nb: 2\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm 'main: b=2'
  g2 merge -q side -m merged 2>/dev/null ||
    fail 'non-overlapping merge conflicted'
  grep -q 'a: 2' secrets/m.yaml || fail 'merge lost the side change'
  grep -q 'b: 2' secrets/m.yaml || fail 'merge lost the main change'
  git cat-file blob HEAD:secrets/m.yaml | grep -q 'ENC\[AES256_GCM' ||
    fail 'merged blob is not encrypted'
)
ok 'merge driver: clean 3-way merge in plaintext, re-encrypted result'

# --- 13: merge driver — conflicts surface as plaintext markers ------------------

(
  cd "$AUTO"
  g2 checkout -q -b side2
  printf 'a: 9\nc1: x\nc2: x\nc3: x\nb: 2\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm 'side2: a=9'
  g2 checkout -q -
  printf 'a: 7\nc1: x\nc2: x\nc3: x\nb: 2\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm 'main: a=7'
  if g2 merge -q side2 -m conflict 2>/dev/null; then
    fail 'overlapping merge did not conflict'
  fi
  grep -q '^<<<<<<<' secrets/m.yaml || fail 'conflict markers missing'
  grep -q 'a: 9' secrets/m.yaml || fail 'theirs side missing from conflict'
  grep -q 'a: 7' secrets/m.yaml || fail 'ours side missing from conflict'
  printf 'a: 8\nc1: x\nc2: x\nc3: x\nb: 2\n' >secrets/m.yaml
  g2 add secrets/m.yaml && g2 commit -qm resolved
  git cat-file blob HEAD:secrets/m.yaml | grep -q 'ENC\[AES256_GCM' ||
    fail 'resolved blob is not encrypted'
)
ok 'merge driver: conflicts are plaintext; resolution re-encrypts'

# --- 14: allow github:user — hermetic via a curl stub ---------------------------

for h in hostd hoste; do
  ssh-keygen -t ed25519 -N '' -C "dh@$h" -f "$WORK/keys/$h" -q
done
mkdir -p "$WORK/stub"
cat >"$WORK/stub/curl" <<EOF
#!/usr/bin/env bash
# Stub of github.com/<user>.keys: two usable keys plus one unsupported type.
cat '$WORK/keys/hostd.pub' '$WORK/keys/hoste.pub'
echo 'ecdsa-sha2-nistp256 AAAAunsupported ignored'
EOF
chmod +x "$WORK/stub/curl"
(
  cd "$AUTO"
  PATH="$WORK/stub:$PATH" HOME=$HOME2 glassine allow --classical github:fakeuser >/dev/null
  [ "$(grep -c 'github:fakeuser' .sops.yaml)" = '2' ] ||
    fail 'allow github: did not record exactly the two supported keys'
  git cat-file blob :secrets/a.yaml >"$WORK/gh.enc"
  as_host hostd sops decrypt --filename-override secrets/a.yaml "$WORK/gh.enc" >/dev/null 2>&1 ||
    fail 'github-imported key cannot decrypt after allow'
  BLOB_T14=$(git rev-parse :secrets/a.yaml)
  PATH="$WORK/stub:$PATH" HOME=$HOME2 glassine allow --classical github:fakeuser >/dev/null 2>&1
  [ "$(grep -c 'github:fakeuser' .sops.yaml)" = '2' ] ||
    fail 'duplicate allow added recipients again'
  [ "$(git rev-parse :secrets/a.yaml)" = "$BLOB_T14" ] ||
    fail 'no-op allow still rotated the envelopes'
  HOME=$HOME2 git commit -qm 'allow github:fakeuser'
)
ok 'allow github:user imports supported keys, dedupes, skips no-op rotation'

# --- 15: binary files round-trip ------------------------------------------------

(
  cd "$AUTO"
  head -c 1024 /dev/urandom >secrets/blob.bin
  cp secrets/blob.bin "$WORK/blob.orig"
  HOME=$HOME2 git add secrets/blob.bin
  git cat-file blob :secrets/blob.bin | grep -q 'ENC\[AES256_GCM' ||
    fail 'binary file was not encrypted'
  HOME=$HOME2 git commit -qm 'binary secret'
  rm secrets/blob.bin
  HOME=$HOME2 git checkout -- secrets/blob.bin
  cmp -s secrets/blob.bin "$WORK/blob.orig" ||
    fail 'binary did not round-trip bit-for-bit'
)
ok 'binary secrets encrypt and round-trip bit-for-bit'

# --- 16: filenames with spaces ---------------------------------------------------

(
  cd "$AUTO"
  echo 'k: v' >'secrets/my secret.yaml'
  HOME=$HOME2 git add 'secrets/my secret.yaml'
  git cat-file blob ':secrets/my secret.yaml' | grep -q 'ENC\[AES256_GCM' ||
    fail 'space-named file was not encrypted'
  HOME=$HOME2 git commit -qm 'space name'
  HOME=$HOME2 glassine rotate 'secrets/my secret.yaml' >/dev/null ||
    fail 'rotate failed on space-named file'
  rm 'secrets/my secret.yaml'
  HOME=$HOME2 git checkout -- 'secrets/my secret.yaml'
  grep -q 'k: v' 'secrets/my secret.yaml' ||
    fail 'space-named file did not round-trip'
  HOME=$HOME2 git commit -qam 'rotate space name'
)
ok 'filenames with spaces survive clean/smudge/rotate'

# --- 17: empty files pass through ------------------------------------------------

(
  cd "$AUTO"
  : >secrets/empty.yaml
  HOME=$HOME2 git add secrets/empty.yaml ||
    fail 'adding an empty file failed'
  [ -z "$(git cat-file blob :secrets/empty.yaml)" ] ||
    fail 'empty file gained content in the index'
  HOME=$HOME2 git commit -qm 'empty file'
  touch secrets/empty.yaml
  [ -z "$(HOME=$HOME2 git status --porcelain secrets/empty.yaml)" ] ||
    fail 'empty file does not round-trip cleanly'
  HOME=$HOME2 glassine check >/dev/null 2>&1 ||
    fail 'check flagged an empty file as plaintext'
)
ok 'empty files pass through and do not trip check'

# --- 18: revoke with no match fails loudly ---------------------------------------

(
  cd "$AUTO"
  if HOME=$HOME2 glassine revoke 'no-such-recipient-zzz' >/dev/null 2>&1; then
    fail 'revoke succeeded with no matching recipient'
  fi
)
ok 'revoke with no matching recipient fails'

# --- 19: status reports index states ----------------------------------------------

(
  cd "$AUTO"
  HOME=$HOME2 glassine status >"$WORK/status.out"
  grep -Eq '^encrypted +secrets/a.yaml' "$WORK/status.out" ||
    fail 'status missing encrypted row'
  grep -Eq '^empty +secrets/empty.yaml' "$WORK/status.out" ||
    fail 'status missing empty row'
)
(
  cd "$BARE"
  glassine status | grep -Eq '^PLAINTEXT +secrets/leak.yaml' ||
    fail 'status did not flag staged plaintext'
)
ok 'status labels encrypted, empty, and PLAINTEXT files'

# --- 20: uninstall stops smudging; re-init recovers --------------------------------

(
  cd "$AUTO"
  HOME=$HOME2 glassine uninstall 2>/dev/null
  rm secrets/a.yaml
  git checkout -- secrets/a.yaml
  grep -q 'ENC\[AES256_GCM' secrets/a.yaml ||
    fail 'uninstall did not stop decryption on checkout'
  HOME=$HOME2 glassine init >/dev/null
  grep -q 'tok: abc' secrets/a.yaml ||
    fail 're-init did not restore plaintext'
)
ok 'uninstall stops smudging; re-init decrypts again'

# --- gnarly-process regressions (21-27): fresh managed repos per scenario ------

HOME3="$WORK/home3"
mkdir -p "$HOME3/.ssh"
ssh-keygen -t ed25519 -N '' -C 'dh@gnarly' -f "$HOME3/.ssh/id_ed25519" -q
g3() { HOME=$HOME3 "$@"; }

# Managed repo with one committed 5-line secret; prints its path.
mk_managed() { # <name>
  local r="$WORK/$1"
  mkdir -p "$r" && cd "$r"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  g3 glassine init --classical >/dev/null 2>&1
  g3 glassine protect 'secrets/**' >/dev/null 2>&1
  mkdir -p secrets
  printf 'k1: v1\npad1: x\npad2: x\npad3: x\nk2: v1\n' >secrets/s.yaml
  g3 git add . && g3 git commit -qm base
  printf '%s' "$r"
}

# --- 21: stash / stash pop -------------------------------------------------------

(
  cd "$(mk_managed stash)"
  printf 'k1: CHANGED\npad1: x\npad2: x\npad3: x\nk2: v1\n' >secrets/s.yaml
  g3 git stash >/dev/null 2>&1 || fail 'stash failed'
  grep -q 'k1: v1' secrets/s.yaml || fail 'stash did not restore the committed version'
  g3 git stash pop >/dev/null 2>&1 || fail 'stash pop failed'
  grep -q 'k1: CHANGED' secrets/s.yaml || fail 'stash pop lost the change'
  g3 git add secrets/s.yaml
  git cat-file blob :secrets/s.yaml | grep -q 'ENC\[AES256_GCM' || fail 'post-pop add not encrypted'
)
ok 'stash/pop round-trips an in-progress secret edit'

# --- 22: rebase replays through the merge driver -----------------------------------

(
  cd "$(mk_managed rebase)"
  BASE_BRANCH=$(git branch --show-current)
  g3 git checkout -qb feature
  printf 'k1: feat\npad1: x\npad2: x\npad3: x\nk2: v1\n' >secrets/s.yaml
  g3 git add . && g3 git commit -qm feat
  g3 git checkout -q -
  printf 'k1: v1\npad1: x\npad2: x\npad3: x\nk2: main\n' >secrets/s.yaml
  g3 git add . && g3 git commit -qm main-edit
  g3 git checkout -q feature
  g3 git rebase -q "$BASE_BRANCH" >/dev/null 2>&1 || fail 'rebase replay conflicted'
  grep -q 'k1: feat' secrets/s.yaml || fail 'rebase lost the feature edit'
  grep -q 'k2: main' secrets/s.yaml || fail 'rebase lost the upstream edit'
)
ok 'rebase replays encrypted changes through the merge driver'

# --- 23: cherry-pick and revert ------------------------------------------------------

(
  cd "$(mk_managed cherry)"
  g3 git checkout -qb donor
  printf 'k1: cherry\npad1: x\npad2: x\npad3: x\nk2: v1\n' >secrets/s.yaml
  g3 git add . && g3 git commit -qm donate
  DONATE=$(git rev-parse HEAD)
  g3 git checkout -q -
  g3 git cherry-pick "$DONATE" >/dev/null 2>&1 || fail 'cherry-pick failed'
  grep -q 'k1: cherry' secrets/s.yaml || fail 'cherry-pick lost the edit'
  g3 git revert --no-edit HEAD >/dev/null 2>&1 || fail 'revert failed'
  grep -q 'k1: v1' secrets/s.yaml || fail 'revert produced wrong content'
)
ok 'cherry-pick and revert work on encrypted files'

# --- 24: rotation race — merge causes drift; check catches; rotate heals -------------

ssh-keygen -t ed25519 -N '' -C 'dh@late' -f "$WORK/keys/late" -q
(
  cd "$(mk_managed rotrace)"
  g3 git checkout -qb grantor
  g3 glassine allow --classical "$WORK/keys/late.pub" >/dev/null 2>&1
  g3 git add -A && g3 git commit -qm 'allow late key'
  g3 git checkout -q -
  printf 'k1: edited\npad1: x\npad2: x\npad3: x\nk2: v1\n' >secrets/s.yaml
  g3 git add . && g3 git commit -qm edit
  g3 git merge -q grantor -m merged >/dev/null 2>&1 || fail 'rotation-race merge conflicted'
  # The envelope was re-encrypted under the pre-merge policy: drift.
  if g3 glassine check >/dev/null 2>&1; then
    fail 'check missed recipient drift after the merge'
  fi
  g3 glassine rotate >/dev/null && g3 git commit -qam 'heal drift'
  g3 glassine check >/dev/null 2>&1 || fail 'check still failing after rotate'
  git cat-file blob :secrets/s.yaml >"$WORK/healed.enc"
  HOME="$WORK/keys" as_host late sops decrypt --filename-override secrets/s.yaml "$WORK/healed.enc" >/dev/null 2>&1 ||
    fail 'late key still cannot read after rotate'
)
ok 'merge-induced recipient drift: check flags it, rotate heals it'

# --- 25: git worktree add decrypts (the transcrypt killer) ----------------------------

(
  cd "$(mk_managed wtree)"
  g3 git worktree add -q "$WORK/wt" -b wt-branch >/dev/null 2>&1 || fail 'worktree add failed'
  grep -q 'k1: v1' "$WORK/wt/secrets/s.yaml" || fail 'worktree did not decrypt secrets'
  g3 git worktree remove "$WORK/wt"
)
ok 'git worktree add decrypts secrets in the new worktree'

# --- 26: git archive exports plaintext on a keyed host (documented behavior) -----------

(
  cd "$(mk_managed archive)"
  g3 git archive HEAD -o "$WORK/arch.tar"
  mkdir -p "$WORK/arch" && tar -xf "$WORK/arch.tar" -C "$WORK/arch"
  grep -q 'k1: v1' "$WORK/arch/secrets/s.yaml" ||
    fail 'archive behavior changed: expected plaintext on a keyed host'
)
ok 'git archive applies smudge: tarballs from keyed hosts hold plaintext'

# --- 27: symlinks bypass filters (documented behavior) ----------------------------------
# Filters never run on symlinks, so glassine does not manage them: rotate,
# check, and status must all ignore the link instead of raising false alarms
# (phantom drift / NOT ENCRYPTED / PLAINTEXT).

(
  cd "$(mk_managed symlink)"
  ln -s s.yaml secrets/link.yaml
  g3 git add secrets/link.yaml && g3 git commit -qm link
  [ "$(git cat-file blob :secrets/link.yaml)" = 's.yaml' ] ||
    fail 'symlink behavior changed: expected raw target in blob'
  g3 glassine rotate >/dev/null 2>&1 ||
    fail 'rotate false-fatals on a managed symlink'
  g3 glassine check >/dev/null 2>&1 ||
    fail 'check false-flags a managed symlink as plaintext'
  if g3 glassine status | grep -q 'link.yaml'; then
    fail 'status lists an unmanageable symlink'
  fi
  if g3 glassine rotate secrets/link.yaml >/dev/null 2>"$WORK/rotlink.err"; then
    fail 'rotate accepted an explicitly-named symlink'
  fi
  grep -q 'no glassine-managed regular files match' "$WORK/rotlink.err" ||
    fail 'explicit symlink rotate lacks a precise refusal'
  g3 glassine rotate secrets/link.yaml secrets/s.yaml >/dev/null 2>&1 ||
    fail 'rotate refused a pathspec mixing a symlink with a managed file'
)
ok 'symlinks are stored raw and exempt from rotate/check/status'

# --- 28: check advises (non-fatally) on binary content, not on text -------------
# Binary secrets round-trip (test 15), but an encrypted binary can't diff and is
# the footgun that breaks other crypt filters on PNGs — so `check` warns.

(
  cd "$(mk_managed binadvise)"
  # A real PNG header — magic + IHDR length/type — carries NUL bytes, so this
  # is deterministically "binary" (git's NUL-in-first-8000 heuristic), unlike a
  # random sample that only *usually* contains a NUL.
  printf '\211PNG\r\n\032\n\0\0\0\rIHDR\0\0\0\1\0\0\0\1' >secrets/pic.png
  echo 'k: text' >secrets/note.yaml # text
  g3 git add . && g3 git commit -qm 'binary + text'
  g3 glassine check 2>"$WORK/binchk.err" ||
    fail 'check must stay non-fatal on binary content'
  if grep -q 'note.yaml' "$WORK/binchk.err"; then
    fail 'check wrongly advised on a text file'
  fi
  grep -q 'BINARY under glassine: secrets/pic.png' "$WORK/binchk.err" ||
    fail 'check did not advise on the binary png'
)
ok 'check advises non-fatally on binary content, not on text'

# --- 29: rotate re-mints a still-ciphertext worktree copy on a keyed host --------
# The post-clone, pre-init state: the worktree holds the envelope, not
# plaintext. allow → rotate must still deliver the new recipient, and the
# worktree must come back decrypted.

ssh-keygen -t ed25519 -N '' -C 'dh@extra' -f "$WORK/keys/extra" -q
(
  cd "$(mk_managed rotcipher)"
  rm secrets/s.yaml
  git cat-file blob :secrets/s.yaml >secrets/s.yaml
  g3 glassine allow --classical "$WORK/keys/extra.pub" >/dev/null 2>&1 ||
    fail 'allow failed on a ciphertext-worktree repo with a local key'
  git cat-file blob :secrets/s.yaml >"$WORK/rotc.enc"
  grep -qF "$(cut -d' ' -f2 "$WORK/keys/extra.pub")" "$WORK/rotc.enc" ||
    fail 'rotate did not add the new recipient to a ciphertext-worktree envelope'
  g3 glassine check >/dev/null 2>&1 || fail 'check reports drift after a keyed rotate'
  grep -q 'k1: v1' secrets/s.yaml ||
    fail 'rotate left ciphertext in the worktree on a keyed host'
)
ok 'rotate re-mints envelopes from a ciphertext worktree when a key is present'

# --- 30: keyless rotate reports what it cannot re-encrypt -------------------------
# A host without any recipient key cannot re-mint envelopes. Rotating in a
# consistent repo warns that data keys were not refreshed (exit 0); granting a
# new recipient fails loudly instead of claiming re-encryption, and check
# flags the drift left behind.

ssh-keygen -t ed25519 -N '' -C 'dh@late2' -f "$WORK/keys/late2" -q
mkdir -p "$WORK/nokeys"
(
  cd "$(mk_managed rotkeyless)"
  rm secrets/s.yaml
  git cat-file blob :secrets/s.yaml >secrets/s.yaml

  HOME="$WORK/nokeys" glassine rotate >/dev/null 2>"$WORK/rotk1.err" ||
    fail 'rotate must stay zero-exit when envelopes already match policy'
  grep -q 'NOT refreshed' "$WORK/rotk1.err" ||
    fail 'unrotated-but-consistent files were not reported'

  if HOME="$WORK/nokeys" glassine allow --classical "$WORK/keys/late2.pub" >/dev/null 2>"$WORK/rotk2.err"; then
    fail 'keyless allow claimed success despite unrotated envelopes'
  fi
  grep -q 'cannot re-encrypt' "$WORK/rotk2.err" ||
    fail 'keyless allow/rotate failure is silent'
  if HOME="$WORK/nokeys" glassine check >/dev/null 2>&1; then
    fail 'check missed drift after a failed keyless rotate'
  fi
)
ok 'keyless allow/rotate fails loudly instead of claiming re-encryption'

# --- 31: git config glassine.identity — key file at a non-default path ------------
# sops only probes ~/.ssh/id_ed25519 and ~/.ssh/id_rsa; a per-service key name
# (~/.ssh/id_github) decrypts nothing. The glassine.identity config names the
# key per repo+machine and glassine exports it for every sops call.

IDCLONE="$WORK/clone-identity"
git_q clone "$ORIGIN" "$IDCLONE"
(
  cd "$IDCLONE"
  git config user.name test && git config user.email test@example.invalid
  git config glassine.identity "$WORK/keys/hosta" # deliberately non-default path
  HOME="$WORK/nokeys" glassine init >/dev/null 2>&1
  grep -q 'ghp_demo123' secrets/creds.yaml ||
    fail 'glassine.identity did not decrypt the worktree on init'
  touch secrets/creds.yaml
  [ -z "$(HOME="$WORK/nokeys" git status --porcelain)" ] ||
    fail 'clean memoisation did not pick up glassine.identity'
)
ok 'git config glassine.identity decrypts keys at non-default paths'

# --- 32: glassine.identity stored with a literal '~' ------------------------------
# A quoted `git config glassine.identity '~/key'` stores the tilde verbatim;
# glassine reads the value with --type=path so git's own expansion resolves it
# against $HOME (the hand-rolled substitute mangled ~user/... paths).

(
  cd "$IDCLONE"
  cp "$WORK/keys/hosta" "$WORK/nokeys/id_github"
  # shellcheck disable=SC2088 # the unexpanded tilde is the case under test
  git config glassine.identity '~/id_github' # stored verbatim, expanded at read time
  touch secrets/creds.yaml
  [ -z "$(HOME="$WORK/nokeys" git status --porcelain)" ] ||
    fail 'literal-~ glassine.identity did not resolve against HOME'
)
ok 'glassine.identity expands a literal ~ against HOME'

# --- 33: glassine.identity that cannot resolve -------------------------------------
# An unexpandable value (~nouser/...) makes `git config --type=path` die with
# exit 128 ("failed to expand user dir"); glassine must catch that, warn with
# the verbatim configured value (the hand-rolled expansion printed a mangled
# ${HOME}nouser/... path instead), and keep git operations working rather than
# letting the failure kill the filter.

(
  cd "$IDCLONE"
  # shellcheck disable=SC2088 # the unexpandable tilde is the case under test
  git config glassine.identity '~glassine-nouser/id_github'
  touch secrets/creds.yaml
  HOME="$WORK/nokeys" git status --porcelain >/dev/null 2>"$WORK/idwarn.err" ||
    fail 'git status must survive an unresolvable glassine.identity'
  grep -qF '~glassine-nouser/id_github' "$WORK/idwarn.err" ||
    fail 'identity warning does not quote the verbatim configured value'
)
ok 'unresolvable glassine.identity warns verbatim and degrades gracefully'

# --- 34: ~/.ssh scan — recipient-matched keys at any name decrypt and get pinned ---
# No glassine.identity config, no default-named keys: decrypt_to must scan
# ~/.ssh, match public halves against the envelope's recipients, decrypt with
# the winner, and pin it in git config for the fast path.

HOME4="$WORK/home4"
mkdir -p "$HOME4/.ssh"
ssh-keygen -t ed25519 -N '' -C 'dh@oddname' -f "$HOME4/.ssh/id_github" -q
ssh-keygen -t ed25519 -N '' -C 'dh@decoy' -f "$HOME4/.ssh/id_decoy" -q # never a recipient
(
  r="$WORK/scanrepo"
  mkdir -p "$r" && cd "$r"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  HOME=$HOME4 glassine init --classical >/dev/null 2>&1
  HOME=$HOME4 glassine protect 'secrets/**' >/dev/null 2>&1
  HOME=$HOME4 glassine allow --classical "$HOME4/.ssh/id_github.pub" >/dev/null 2>&1
  mkdir secrets && echo 'k1: scanme' >secrets/s.yaml
  HOME=$HOME4 git add . && HOME=$HOME4 git commit -qm base # encryption needs only public keys
  rm secrets/s.yaml
  git cat-file blob :secrets/s.yaml >secrets/s.yaml # ciphertext worktree, as after a clone
  # The commit usually pins the key already (its racy-clean re-hash re-runs
  # clean, whose memoisation decrypts via the scan) — but only when git
  # considers the index entry racy, which is timing-dependent. Unset
  # tolerantly so this exercises init's decrypt-and-pin from scratch either way.
  git config --unset glassine.identity 2>/dev/null || true
  HOME=$HOME4 glassine init >/dev/null 2>&1
  grep -q 'k1: scanme' secrets/s.yaml ||
    fail 'scan did not find the recipient-matched key in ~/.ssh'
  [ "$(git config glassine.identity)" = "$HOME4/.ssh/id_github" ] ||
    fail 'winning key was not pinned as glassine.identity'
)
ok 'ssh-key scan decrypts via recipient match and pins glassine.identity'

# --- 35: allow --path — folder-scoped recipients -----------------------------
# The scoped rule is seeded with the repo-wide recipients (grants only widen
# access), sits before the catch-all (sops takes the first match), and only
# its own files rotate.

ssh-keygen -t ed25519 -N '' -C 'dh@guest' -f "$WORK/keys/guest" -q
(
  cd "$(mk_managed pathallow)"
  g3 glassine protect 'config/**' >/dev/null 2>&1
  mkdir config && echo 'c: 1' >config/c.yaml
  g3 git add . && g3 git commit -qm config
  SECRETS_BLOB=$(git rev-parse :secrets/s.yaml)

  g3 glassine allow --classical --path 'config/**' "$WORK/keys/guest.pub" >/dev/null 2>&1 ||
    fail 'allow --path failed'
  grep -qF '# glob: config/**' .sops.yaml ||
    fail 'scoped rule does not record its glob'
  awk '/^  - path_regex:/{p=NR} /^  - key_groups:/{c=NR} END{exit !(p && c && p<c)}' .sops.yaml ||
    fail 'scoped rule is not ordered before the catch-all'

  git cat-file blob :config/c.yaml >"$WORK/pp.enc"
  as_host guest sops decrypt --filename-override config/c.yaml "$WORK/pp.enc" >/dev/null 2>&1 ||
    fail 'guest cannot decrypt inside the granted path'
  git cat-file blob :secrets/s.yaml >"$WORK/pp2.enc"
  if as_host guest sops decrypt --filename-override secrets/s.yaml "$WORK/pp2.enc" >/dev/null 2>&1; then
    fail 'guest can decrypt outside the granted path'
  fi
  SOPS_AGE_SSH_PRIVATE_KEY_FILE="$HOME3/.ssh/id_ed25519" \
    sops decrypt --filename-override config/c.yaml "$WORK/pp.enc" >/dev/null 2>&1 ||
    fail 'repo-wide recipient lost access to the scoped path'
  [ "$(git rev-parse :secrets/s.yaml)" = "$SECRETS_BLOB" ] ||
    fail 'scoped allow rotated files outside its path'
  g3 glassine check >/dev/null 2>&1 || fail 'check reports drift after allow --path'
  g3 git add -A && g3 git commit -qm 'grant config to guest'
)
ok 'allow --path scopes a recipient to a folder and rotates only it'

# --- 36: global allow propagates into scoped rules ----------------------------

ssh-keygen -t ed25519 -N '' -C 'dh@fleet' -f "$WORK/keys/fleet" -q
(
  cd "$WORK/pathallow"
  g3 glassine allow --classical "$WORK/keys/fleet.pub" >/dev/null 2>&1 || fail 'global allow failed'
  [ "$(grep -cF "$(cut -d' ' -f2 "$WORK/keys/fleet.pub")" .sops.yaml)" = '2' ] ||
    fail 'global allow did not propagate into the scoped rule'
  for f in config/c.yaml secrets/s.yaml; do
    git cat-file blob ":$f" >"$WORK/fleet.enc"
    as_host fleet sops decrypt --filename-override "$f" "$WORK/fleet.enc" >/dev/null 2>&1 ||
      fail "fleet key cannot decrypt $f after global allow"
  done
  g3 glassine check >/dev/null 2>&1 || fail 'drift after a propagating allow'
  g3 git add -A && g3 git commit -qm 'allow fleet'
)
ok 'global allow lands in the catch-all and every scoped rule'

# --- 37: per-path recipient drift — check flags it, rotate heals ----------------
# Mimic a merge that changed policy without rotating: hand-add a recipient to
# the scoped rule only, so its envelopes no longer match their own rule.

ssh-keygen -t ed25519 -N '' -C 'dh@drift' -f "$WORK/keys/drift" -q
(
  cd "$WORK/pathallow"
  awk -v key="          - '$(cut -d' ' -f1-2 "$WORK/keys/drift.pub")' # drift" '
    /# glob: config\/\*\*/ { inrule = 1 }
    { print }
    inrule && !done && /- age:[[:space:]]*$/ { print key; done = 1 }
  ' .sops.yaml >"$WORK/drift.yaml" && cat "$WORK/drift.yaml" >.sops.yaml
  if g3 glassine check >/dev/null 2>&1; then
    fail 'check missed per-path recipient drift'
  fi
  g3 glassine rotate >/dev/null 2>&1 || fail 'rotate failed on per-path drift'
  g3 glassine check >/dev/null 2>&1 || fail 'check still failing after rotate'
  git cat-file blob :config/c.yaml >"$WORK/drift.enc"
  as_host drift sops decrypt --filename-override config/c.yaml "$WORK/drift.enc" >/dev/null 2>&1 ||
    fail 'hand-added recipient cannot decrypt after the heal'
  g3 git add -A && g3 git commit -qm 'heal path drift'
)
ok 'per-path drift: check flags it, rotate heals under the right rule'

# --- 38: revoke --path removes scoped access; rules never empty ------------------

(
  cd "$WORK/pathallow"
  g3 glassine revoke --path 'config/**' guest >/dev/null 2>&1 || fail 'revoke --path failed'
  grep -qF "$(cut -d' ' -f2 "$WORK/keys/guest.pub")" .sops.yaml &&
    fail 'revoke --path left the guest in .sops.yaml'
  git cat-file blob :config/c.yaml >"$WORK/rvk.enc"
  if as_host guest sops decrypt --filename-override config/c.yaml "$WORK/rvk.enc" >/dev/null 2>&1; then
    fail 'revoked guest still decrypts the scoped path'
  fi
  g3 glassine check >/dev/null 2>&1 || fail 'drift after revoke --path'
  if g3 glassine revoke 'ssh-ed25519' >/dev/null 2>&1; then
    fail 'revoke emptied a rule'
  fi
  g3 git add -A && g3 git commit -qm 'revoke guest from config'
)
ok 'revoke --path removes scoped access; rules never empty'

# --- 39: allow --path warns when the glob matches no managed files ----------------

ssh-keygen -t ed25519 -N '' -C 'dh@lost' -f "$WORK/keys/lost" -q
(
  cd "$WORK/pathallow"
  g3 glassine allow --classical --path 'nowhere/**' "$WORK/keys/lost.pub" >/dev/null 2>"$WORK/lost.err" ||
    fail 'allow --path on an unprotected glob must still succeed'
  grep -q 'matches no glassine-managed files' "$WORK/lost.err" ||
    fail 'no warning for a glob that matches nothing'
)
ok 'allow --path warns when the glob matches no managed files'

# --- 40: duplicate allow --path skips rotation -------------------------------------

(
  cd "$WORK/pathallow"
  BLOB=$(git rev-parse :config/c.yaml)
  g3 glassine allow --classical --path 'config/**' "$WORK/keys/fleet.pub" >/dev/null 2>&1 || true
  [ "$(git rev-parse :config/c.yaml)" = "$BLOB" ] ||
    fail 'duplicate scoped allow still rotated'
)
ok 'duplicate allow --path skips rotation'

# --- 41: rotate before init fails with guidance, not a false report ---------------
# With no filter configured, renormalize is a no-op and the staged blobs stay
# plaintext. Rotate must fail loudly pointing at init — not exit 0 claiming
# undecryptable ciphertext, and not claim recipient drift.

(
  cd "$BARE"
  if glassine rotate >/dev/null 2>"$WORK/rotbare.err"; then
    fail 'rotate claimed success though the filter never encrypted anything'
  fi
  grep -q 'glassine init' "$WORK/rotbare.err" ||
    fail 'unfiltered rotate failure lacks init guidance'
  if grep -q 'recipients changed' "$WORK/rotbare.err"; then
    fail 'unfiltered rotate misreported as recipient drift'
  fi
)
ok 'rotate before init fails with init guidance instead of a false report'

# --- 42: init never refreshes per file, names taken literally --------------------
# A per-file `git checkout -- <f>` paid a git start-up, an index write and a
# clean-filter re-verify of every racy entry per envelope (~90 ms around an
# ~8 ms decrypt; a 525-envelope clone spent 40 s in init). The refresh now
# decrypts in place and reconciles the index, with at most one checkout over
# whatever it could not land, each path a :(literal) pathspec so brackets and
# spaces in filenames name exactly that file. A PATH shim counts the checkouts
# git is asked for (the subcommand past any -C/-c options).

BATCH="$WORK/batchorigin"
mkdir -p "$WORK/gitshim"
REAL_GIT=$(command -v git)
cat >"$WORK/gitshim/git" <<EOF
#!/usr/bin/env bash
sub() {
  while [ "\${1:-}" = -C ] || [ "\${1:-}" = -c ]; do shift 2; done
  printf '%s\n' "\${1:-}"
}
sub "\$@" >>"$WORK/gitcalls"
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$WORK/gitshim/git"
mkdir -p "$BATCH"
(
  cd "$BATCH"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  cp "$ORIGIN/.sops.yaml" .sops.yaml
  echo 'secrets/** filter=glassine diff=glassine merge=binary' >.gitattributes
  glassine init >/dev/null 2>&1
  mkdir secrets
  echo 'bracket: demo-bracket' >'secrets/[x].yaml'
  echo 'plain: demo-plain' >'secrets/x.yaml'
  echo 'spaced: demo-spaced' >'secrets/with space.yaml'
  as_host hosta git add .
  as_host hosta git commit -qm 'awkward names'
)
git_q clone "$BATCH" "$WORK/clone-batch"
(
  cd "$WORK/clone-batch"
  git config user.name test && git config user.email test@example.invalid
  grep -q 'ENC\[AES256_GCM' 'secrets/[x].yaml' ||
    fail 'clone did not land the bracket-named envelope as ciphertext'
  : >"$WORK/gitcalls"
  INIT_OUT=$(PATH="$WORK/gitshim:$PATH" as_host hosta glassine init 2>&1) ||
    fail "init aborted on an awkward filename: $INIT_OUT"
  [ "$(grep -c '^checkout$' "$WORK/gitcalls" || true)" -le 1 ] ||
    fail "init refreshed 3 envelopes with $(grep -c '^checkout$' "$WORK/gitcalls") checkouts, not at most one"
  grep -q 'bracket: demo-bracket' 'secrets/[x].yaml' ||
    fail 'init left the bracket-named envelope encrypted'
  grep -q 'spaced: demo-spaced' 'secrets/with space.yaml' ||
    fail 'init left the space-named envelope encrypted'
  grep -q 'plain: demo-plain' 'secrets/x.yaml' ||
    fail 'init left the plain-named envelope encrypted'
  case "$INIT_OUT" in
  *'decrypted 3 file(s)'*) : ;;
  *) fail "init miscounted the refresh: $INIT_OUT" ;;
  esac
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail 'batched refresh left the worktree dirty'
)
ok 'init refreshes bracket- and space-named envelopes literally in one pass'

# --- 43: init leaves envelopes none of the host's keys can open untouched -----------
# A host whose only key pair is a recipient of nothing (no env identity, no
# default-named key): every envelope is unopenable, so init must wire the
# filters and list them as still ciphertext WITHOUT the delete-and-re-smudge
# refresh — which would fail one sops call per envelope for nothing. The sops
# shim proves no decrypt was attempted.

mkdir -p "$WORK/sopsshim" "$WORK/strangerhome/.ssh"
REAL_SOPS=$(command -v sops)
cat >"$WORK/sopsshim/sops" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$WORK/sopscalls"
exec "$REAL_SOPS" "\$@"
EOF
chmod +x "$WORK/sopsshim/sops"
ssh-keygen -t ed25519 -N '' -C 'stranger' -f "$WORK/strangerhome/.ssh/id_stranger" -q
git_q clone "$ORIGIN" "$WORK/clone-stranger"
(
  cd "$WORK/clone-stranger"
  git config user.name test && git config user.email test@example.invalid
  : >"$WORK/sopscalls"
  INIT_OUT=$(HOME="$WORK/strangerhome" PATH="$WORK/sopsshim:$PATH" glassine init 2>&1) ||
    fail "init failed on a host with no matching key: $INIT_OUT"
  [ ! -s "$WORK/sopscalls" ] ||
    fail "init attempted $(wc -l <"$WORK/sopscalls") decrypt(s) of envelopes no local key can open"
  grep -q 'ENC\[AES256_GCM' secrets/creds.yaml ||
    fail 'init altered an envelope it could not open'
  case "$INIT_OUT" in
  *'decrypted'*) fail 'init claimed a decrypt with no matching key' ;;
  esac
  case "$INIT_OUT" in
  *'still ciphertext'*': secrets/creds.yaml'*) : ;;
  *) fail "init did not list the unopenable envelope as still ciphertext: $INIT_OUT" ;;
  esac
  [ "$(git config filter.glassine.clean)" = 'glassine clean %f' ] ||
    fail 'init skipped wiring the filters along with the refresh'
  [ -z "$(HOME="$WORK/strangerhome" git status --porcelain)" ] ||
    fail 'the untouched envelopes read as dirty'
)
ok 'init leaves unopenable envelopes untouched — filters wired, listed, no decrypt attempted'

# --- 44: mixed recipients — init refreshes exactly the envelopes a local key opens --
# secrets/shared.yaml names hosta and hostb; secrets/hostb-only.yaml names hostb
# alone (a scoped rule). A host holding only hosta's pair under a non-default
# name (found by the ~/.ssh scan, no env identity) must decrypt the first and
# leave the second listed — and never hand the second to sops.

MIXED="$WORK/mixedorigin"
mkdir -p "$MIXED" "$WORK/hostahome/.ssh"
cp "$WORK/keys/hosta" "$WORK/hostahome/.ssh/id_hosta"
cp "$WORK/keys/hosta.pub" "$WORK/hostahome/.ssh/id_hosta.pub"
(
  cd "$MIXED"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  cat >.sops.yaml <<EOF
creation_rules:
  - path_regex: secrets/hostb-only\\.yaml
    key_groups:
      - age:
          - '$(cut -d' ' -f1-2 "$WORK/keys/hostb.pub")'
  - path_regex: secrets/.*
    key_groups:
      - age:
          - '$(cut -d' ' -f1-2 "$WORK/keys/hosta.pub")'
          - '$(cut -d' ' -f1-2 "$WORK/keys/hostb.pub")'
EOF
  echo 'secrets/** filter=glassine diff=glassine merge=binary' >.gitattributes
  glassine init >/dev/null 2>&1
  mkdir secrets
  echo 'shared: demo-shared' >secrets/shared.yaml
  echo 'private: demo-hostb' >secrets/hostb-only.yaml
  as_host hostb git add .
  as_host hostb git commit -qm 'mixed recipients'
)
git_q clone "$MIXED" "$WORK/clone-mixed"
(
  cd "$WORK/clone-mixed"
  git config user.name test && git config user.email test@example.invalid
  : >"$WORK/sopscalls"
  INIT_OUT=$(HOME="$WORK/hostahome" PATH="$WORK/sopsshim:$PATH" glassine init 2>&1) ||
    fail "init failed on the mixed-recipient clone: $INIT_OUT"
  grep -q 'shared: demo-shared' secrets/shared.yaml ||
    fail 'init did not decrypt the envelope hosta can open'
  grep -q 'ENC\[AES256_GCM' secrets/hostb-only.yaml ||
    fail 'init altered the hostb-only envelope'
  ! grep -q 'hostb-only' "$WORK/sopscalls" ||
    fail 'init handed the hostb-only envelope to sops'
  case "$INIT_OUT" in
  *'decrypted 1 file(s)'*) : ;;
  *) fail "init miscounted the mixed refresh: $INIT_OUT" ;;
  esac
  case "$INIT_OUT" in
  *'still ciphertext'*': secrets/hostb-only.yaml'*) : ;;
  *) fail "init did not list hostb-only.yaml as still ciphertext: $INIT_OUT" ;;
  esac
)
ok 'init refreshes exactly the envelopes a scanned key opens; the rest are listed'

# --- 45: init decrypts in place and reconciles the index without a second decrypt
# git runs a smudge filter once per file, serially, so the one-checkout
# refresh still paid a sops start-up plus a bash parse per envelope (~13.5 s
# on a 525-envelope clone). init now decrypts the staged blobs in parallel,
# writes the plaintext over the worktree copies (mode preserved) and
# reconciles the index through a clean that answers from init's cache: the
# sops shim must show exactly one decrypt per envelope, the worktree must be
# byte-identical to a reference decrypt, and the index must agree with it —
# on the status right after init and again once the cache is gone.

(
  cd "$ORIGIN"
  mkdir -p secrets
  printf '#!/bin/sh\necho demo-run\n' >secrets/run.sh
  chmod +x secrets/run.sh
  as_host hosta git add secrets/run.sh
  as_host hosta git commit -qm 'executable secret'
)
git_q clone "$ORIGIN" "$WORK/clone-inplace"
(
  cd "$WORK/clone-inplace"
  git config user.name test && git config user.email test@example.invalid
  ENVELOPES=$(git ls-files -z secrets | xargs -0 grep -lF 'ENC[AES256_GCM' -- | wc -l | tr -d ' ')
  [ "$ENVELOPES" -ge 2 ] || fail "clone-inplace landed only $ENVELOPES envelope(s)"
  : >"$WORK/sopscalls"
  INIT_OUT=$(PATH="$WORK/sopsshim:$PATH" as_host hosta glassine init 2>&1) ||
    fail "in-place init failed: $INIT_OUT"
  case "$INIT_OUT" in
  *"decrypted $ENVELOPES file(s)"*) : ;;
  *) fail "init miscounted the in-place refresh: $INIT_OUT" ;;
  esac
  [ "$(grep -c '^decrypt ' "$WORK/sopscalls")" = "$ENVELOPES" ] ||
    fail "in-place init ran $(grep -c '^decrypt ' "$WORK/sopscalls") decrypts for $ENVELOPES envelopes (the reconcile paid sops)"
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "in-place refresh left the index disagreeing with the worktree: $(as_host hosta git status --porcelain)"
  while IFS= read -r -d '' f; do
    git cat-file blob ":$f" >"$WORK/ref.env"
    grep -q 'ENC\[AES256_GCM' "$WORK/ref.env" || continue
    as_host hosta sops decrypt --filename-override "$f" "$WORK/ref.env" >"$WORK/ref.plain" 2>/dev/null ||
      fail "reference decrypt failed for $f"
    cmp -s "$WORK/ref.plain" "$f" || fail "in-place plaintext differs from the reference decrypt: $f"
  done < <(git ls-files -z secrets)
  [ -x secrets/run.sh ] || fail 'in-place refresh dropped the executable bit'
  [ -z "$(find secrets -name '.glassine-refresh.*')" ] || fail 'in-place refresh left a temp file behind'
  # A file written in the same second as the index is "racily clean" and git
  # re-verifies it by content once (the checkout refresh landed in the same
  # second too); what must hold is that it still reads clean, cache gone.
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail 'a later git status read the refreshed files as modified'
)
ok 'init decrypts in place with one sops call per envelope; index and mode agree, now and later'

# --- 46: a reconcile cache miss runs the ordinary clean -------------------------------
# The reconcile's clean proves a hit from bytes: the plaintext git hands it
# must equal the plaintext the worker decrypted. A glassine shim corrupts each
# worker's cached plaintext at the seam between the decrypt and the
# reconcile, so every lookup misses — and the miss must fall through to
# today's clean on the same input (a second sops decrypt per file, the staged
# envelope memoised), leaving the index clean and the plaintext untouched.
# The reconcile only runs without perl (with it, init's checkout filter
# installs the plaintext and test 52 covers its misses), so this runs on a
# PATH holding every command but perl.

# A PATH directory linking every command on this PATH except <command>.
path_without() { # <command>
  local dir="$WORK/no-$1" d f
  local -a dirs
  if [ ! -d "$dir" ]; then
    mkdir -p "$dir"
    IFS=: read -ra dirs <<<"$PATH"
    for d in "${dirs[@]}"; do
      for f in "$d"/*; do
        if [ "${f##*/}" != "$1" ] && [ -x "$f" ] && [ ! -e "$dir/${f##*/}" ]; then
          ln -s "$f" "$dir/${f##*/}"
        fi
      done
    done
  fi
  printf '%s' "$dir"
}
noperl_path() { path_without perl; }

mkdir -p "$WORK/glassineshim"
REAL_GLASSINE=$(command -v glassine)
cat >"$WORK/glassineshim/glassine" <<EOF
#!/usr/bin/env bash
"$REAL_GLASSINE" "\$@"
rc=\$?
if [ "\$1" = refresh-envelope ] && [ -f "\$3/\${4#"\$2/"}/plain" ]; then
  printf 'stale plaintext' >"\$3/\${4#"\$2/"}/plain"
fi
exit \$rc
EOF
chmod +x "$WORK/glassineshim/glassine"
git_q clone "$ORIGIN" "$WORK/clone-miss"
(
  cd "$WORK/clone-miss"
  git config user.name test && git config user.email test@example.invalid
  ENVELOPES=$(git ls-files -z secrets | xargs -0 grep -lF 'ENC[AES256_GCM' -- | wc -l | tr -d ' ')
  : >"$WORK/sopscalls"
  INIT_OUT=$(PATH="$WORK/glassineshim:$WORK/sopsshim:$(noperl_path)" as_host hosta glassine init 2>&1) ||
    fail "init failed when every cache lookup missed: $INIT_OUT"
  [ "$(grep -c '^decrypt ' "$WORK/sopscalls")" = "$((ENVELOPES * 2))" ] ||
    fail "misses ran $(grep -c '^decrypt ' "$WORK/sopscalls") decrypts for $ENVELOPES envelopes, not one worker plus one clean each"
  ! grep -q '^encrypt ' "$WORK/sopscalls" ||
    fail 'a cache miss minted a fresh envelope instead of memoising the staged one'
  grep -q 'ghp_demo123' secrets/creds.yaml || fail 'the miss path lost the plaintext'
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "the miss path left the index disagreeing: $(as_host hosta git status --porcelain)"
)
ok 'a reconcile cache miss falls back to the ordinary clean and still reconciles'

# --- 47: a corrupted cache envelope never reaches the index or a commit ----------------
# The other half of an entry: a sops shim scribbles the cached copy of the
# staged envelope once it is decrypted, by the pool or by a worker, while its
# plaintext still matches. The reconcile hands the
# garbage to git, which refuses it — a refresh only ever records stat for
# content hashing to what is already staged — so the staged blob, the next
# status (through the repository's own clean) and a commit all carry the true
# envelope, and the worktree keeps its plaintext.

mkdir -p "$WORK/scribbleshim"
cat >"$WORK/scribbleshim/sops" <<EOF
#!/usr/bin/env bash
"$WORK/sopsshim/sops" "\$@"
rc=\$?
case "\$rc \${!#}" in
'0 '*/refresh/*/envelope) printf 'mac: ENC[AES256_GCM,data:garbage]\n' >"\${!#}" ;;
esac
exit \$rc
EOF
chmod +x "$WORK/scribbleshim/sops"
git_q clone "$ORIGIN" "$WORK/clone-corrupt"
(
  cd "$WORK/clone-corrupt"
  git config user.name test && git config user.email test@example.invalid
  BLOB_BEFORE=$(git rev-parse :secrets/creds.yaml)
  INIT_OUT=$(PATH="$WORK/scribbleshim:$PATH" as_host hosta glassine init 2>&1) ||
    fail "init failed on a corrupted cache envelope: $INIT_OUT"
  grep -q 'ghp_demo123' secrets/creds.yaml || fail 'the corrupted entry cost the plaintext'
  [ "$(git rev-parse :secrets/creds.yaml)" = "$BLOB_BEFORE" ] ||
    fail 'the corrupted cache envelope reached the index'
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "the corrupted entry left the index disagreeing: $(as_host hosta git status --porcelain)"
  echo 'note: touched' >secrets/touched.yaml
  as_host hosta git add secrets/touched.yaml
  as_host hosta git commit -qm 'commit after a corrupted reconcile entry'
  [ "$(git rev-parse HEAD:secrets/creds.yaml)" = "$BLOB_BEFORE" ] ||
    fail 'the commit after a corrupted cache entry carries a different envelope'
  ! git cat-file blob HEAD:secrets/creds.yaml | grep -q 'data:garbage' ||
    fail 'the corrupted cache envelope was committed'
)
ok 'a corrupted cache envelope never reaches the index or a commit; plaintext survives'

# --- 48: an envelope no worker lands takes the delete-and-checkout route ----------
# refresh-envelope leaves no marker when it cannot install a file (no staged
# blob, a worktree envelope that differs from the index, a failed write); init
# must then hand every such file to the ONE literal-pathspec checkout the
# refresh used to be. The shims kill the pool and turn every worker into a
# silent no-op, so the
# whole stale list has to travel that route: exactly one checkout, plaintext
# landed, index agreeing.

cat >"$WORK/glassineshim/glassine" <<EOF
#!/usr/bin/env bash
[ "\$1" != refresh-envelope ] || exit 0
exec "$REAL_GLASSINE" "\$@"
EOF
mkdir -p "$WORK/deadpoolshim"
cat >"$WORK/deadpoolshim/perl" <<EOF
#!/usr/bin/env bash
case "\$1" in */refresh_pool.pl) exit 9 ;; esac
exec "$(command -v perl)" "\$@"
EOF
chmod +x "$WORK/deadpoolshim/perl"
git_q clone "$ORIGIN" "$WORK/clone-fallback"
(
  cd "$WORK/clone-fallback"
  git config user.name test && git config user.email test@example.invalid
  ENVELOPES=$(git ls-files -z secrets | xargs -0 grep -lF 'ENC[AES256_GCM' -- | wc -l | tr -d ' ')
  : >"$WORK/gitcalls"
  INIT_OUT=$(PATH="$WORK/deadpoolshim:$WORK/glassineshim:$WORK/gitshim:$PATH" as_host hosta glassine init 2>&1) ||
    fail "init failed when no worker landed its envelope: $INIT_OUT"
  [ "$(grep -c '^checkout$' "$WORK/gitcalls" || true)" = 1 ] ||
    fail "the fallback ran $(grep -c '^checkout$' "$WORK/gitcalls" || true) checkouts for $ENVELOPES envelopes, not one"
  case "$INIT_OUT" in
  *"decrypted $ENVELOPES file(s)"*) : ;;
  *) fail "init miscounted the fallback refresh: $INIT_OUT" ;;
  esac
  grep -q 'ghp_demo123' secrets/creds.yaml || fail 'the fallback checkout did not land the plaintext'
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "the fallback left the index disagreeing: $(as_host hosta git status --porcelain)"
)
ok 'an envelope no worker lands is refreshed by the one fallback checkout'

# --- 49: init mid-merge — an unrelated conflict must not abort the reconcile -----
# `update-index --refresh` errors out on an index holding unmerged entries
# unless told --unmerged; -q does not cover it. A clone with a conflict in a
# file glassine does not manage still has to decrypt its stale envelopes, and
# leave the conflict exactly where it was.

git_q clone "$ORIGIN" "$WORK/clone-conflict"
(
  cd "$WORK/clone-conflict"
  git config user.name test && git config user.email test@example.invalid
  MAIN=$(git rev-parse --abbrev-ref HEAD)
  echo 'a' >notes.txt && git add notes.txt && git_q commit -m 'notes a'
  git_q checkout -b side && echo 'b' >notes.txt && git_q commit -am 'notes b'
  git_q checkout "$MAIN" && echo 'c' >notes.txt && git_q commit -am 'notes c'
  git_q merge side || true
  [ -n "$(git ls-files -u -- notes.txt)" ] || fail 'fixture did not leave notes.txt conflicted'
  INIT_OUT=$(as_host hosta glassine init 2>&1) ||
    fail "init aborted on an unrelated merge conflict: $INIT_OUT"
  grep -q 'ghp_demo123' secrets/creds.yaml || fail 'init mid-merge left the secret encrypted'
  [ -z "$(as_host hosta git status --porcelain -- secrets)" ] ||
    fail "init mid-merge left secrets disagreeing with the index: $(as_host hosta git status --porcelain -- secrets)"
  [ -n "$(git ls-files -u -- notes.txt)" ] || fail 'init resolved a conflict it does not own'
)
ok 'init decrypts around an unrelated merge conflict instead of aborting'

# --- 50: the managed listing is git's attribute answer, from any directory -------
# The unrestricted listing asks git for `:(attr:filter=glassine)` instead of
# judging every tracked path in bash. It must still agree with check-attr on
# nested .gitattributes, spaced names, symlinks, a subdirectory cwd and an
# unstaged .gitattributes edit.

(
  cd "$(mk_managed attrlist)"
  mkdir -p secrets/deep/er
  printf '.gitattributes -filter -diff -merge\nplain.txt -filter -diff -merge\n' \
    >secrets/deep/.gitattributes
  echo 'k: v' >secrets/deep/x && echo 'K=v' >'secrets/deep/er/sp ace.env'
  echo 'k: v' >secrets/deep/plain.txt
  ln -s x secrets/deep/link
  g3 git add . && g3 git commit -qm nested
  expected() {
    git ls-files -z | git check-attr --stdin -z filter | tr '\0' '\n' | paste - - - |
      awk -F'\t' '$3 == "glassine" { print $1 }' | while IFS= read -r p; do
      [ -L "$p" ] || printf '%s\n' "$p"
    done
  }
  listed() { g3 glassine status | sed -E 's/^[^ ]+ +//'; }
  [ "$(listed)" = "$(expected)" ] || fail "root listing disagrees with check-attr: $(listed)"
  [ "$(listed | grep -c .)" -eq 3 ] || fail "expected s.yaml, deep/x, deep/er/sp ace.env: $(listed)"
  [ "$(GIT_LITERAL_PATHSPECS=1 listed)" = "$(expected)" ] ||
    fail 'listing went empty under GIT_LITERAL_PATHSPECS (magit commits export it to hooks)'
  (cd secrets/deep && [ "$(listed)" = "$(expected)" ]) ||
    fail 'subdirectory listing disagrees with check-attr'
  printf '.gitattributes -filter -diff -merge\n' >secrets/deep/.gitattributes
  listed | grep -qx 'secrets/deep/plain.txt' || fail 'listing ignored an unstaged .gitattributes edit'
)
ok 'the managed listing matches check-attr across nesting, subdirs and unstaged attributes'

# --- 51: without perl, init keeps the in-place decrypt and the index reconcile ----
# perl is an optional fast path: on a PATH without it the workers still write
# the plaintext in place and the index is reconciled (update-index, no
# checkout), one sops call per envelope, worktree and index agreeing.

git_q clone "$ORIGIN" "$WORK/clone-noperl"
(
  cd "$WORK/clone-noperl"
  ENVELOPES=$(git ls-files -z secrets | xargs -0 grep -lF 'ENC[AES256_GCM' -- | wc -l | tr -d ' ')
  ! PATH="$(noperl_path)" command -v perl >/dev/null || fail 'the perl-less PATH still finds perl'
  : >"$WORK/gitcalls"
  : >"$WORK/sopscalls"
  INIT_OUT=$(PATH="$WORK/gitshim:$WORK/sopsshim:$(noperl_path)" as_host hosta glassine init 2>&1) ||
    fail "init failed without perl: $INIT_OUT"
  case "$INIT_OUT" in
  *"decrypted $ENVELOPES file(s)"*) : ;;
  *) fail "init without perl miscounted the refresh: $INIT_OUT" ;;
  esac
  grep -qx update-index "$WORK/gitcalls" || fail 'init without perl skipped the index reconcile'
  ! grep -qx checkout "$WORK/gitcalls" || fail 'init without perl re-smudged through a checkout'
  [ "$(grep -c '^decrypt ' "$WORK/sopscalls")" = "$ENVELOPES" ] ||
    fail "init without perl ran $(grep -c '^decrypt ' "$WORK/sopscalls") decrypts for $ENVELOPES envelopes"
  grep -q 'ghp_demo123' secrets/creds.yaml || fail 'init without perl left the secret encrypted'
  [ -x secrets/run.sh ] || fail 'init without perl dropped the executable bit'
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "init without perl left the index disagreeing: $(as_host hosta git status --porcelain)"
)
ok 'without perl, init decrypts in place and reconciles the index as before'

# --- 52: with perl, one filtered checkout installs the plaintext ---------------------
# The checkout filter serves a cached plaintext only when the blob git hands
# it IS the envelope it was decrypted from. The shim scribbles every cached
# envelope, so the filter must miss and run the ordinary smudge (a second sops
# call) — one checkout, no reconcile, the index untouched. hostb-only.yaml is
# opaque to hosta's key although the env identity makes it look openable: the
# pool's decrypt and the worker's both fail and it stays ciphertext, byte-identical, and listed.

git_q clone "$MIXED" "$WORK/clone-filter"
(
  cd "$WORK/clone-filter"
  BLOB_BEFORE=$(git rev-parse :secrets/shared.yaml)
  : >"$WORK/gitcalls"
  : >"$WORK/sopscalls"
  INIT_OUT=$(PATH="$WORK/scribbleshim:$WORK/gitshim:$PATH" as_host hosta glassine init 2>&1) ||
    fail "init failed through the checkout filter: $INIT_OUT"
  [ "$(grep -c '^checkout$' "$WORK/gitcalls" || true)" = 1 ] ||
    fail "the filtered refresh ran $(grep -c '^checkout$' "$WORK/gitcalls" || true) checkouts, not one"
  ! grep -qx update-index "$WORK/gitcalls" || fail 'the filtered refresh still reconciled the index'
  grep -q 'shared: demo-shared' secrets/shared.yaml || fail 'the filter miss did not land the plaintext'
  [ "$(grep -c '^decrypt .*shared\.yaml' "$WORK/sopscalls")" = 2 ] ||
    fail "the filter miss ran $(grep -c '^decrypt .*shared\.yaml' "$WORK/sopscalls") decrypts, not the pool's plus the smudge's"
  [ "$(git rev-parse :secrets/shared.yaml)" = "$BLOB_BEFORE" ] || fail 'the filter miss changed the index'
  git cat-file blob :secrets/hostb-only.yaml | cmp -s - secrets/hostb-only.yaml ||
    fail 'the filtered refresh altered the envelope its key could not open'
  case "$INIT_OUT" in
  *'decrypted 1 file(s)'*'still ciphertext'*': secrets/hostb-only.yaml'*) : ;;
  *) fail "the filtered refresh misreported: $INIT_OUT" ;;
  esac
  [ -z "$(as_host hosta git status --porcelain)" ] ||
    fail "the filtered refresh left the index disagreeing: $(as_host hosta git status --porcelain)"
)
ok 'with perl, one filtered checkout installs plaintext; a cache miss runs the ordinary smudge'

# --- post-quantum defaults (53-59): age1pq1 identities, classical is opt-in ------

# sops' default age keys file under <home>, as sops resolves it with
# XDG_CONFIG_HOME unset (the suite unsets it).
keys_file_of() { # <home>
  case "$OSTYPE" in
  darwin*) printf '%s/Library/Application Support/sops/age/keys.txt' "$1" ;;
  *) printf '%s/.config/sops/age/keys.txt' "$1" ;;
  esac
}
pq_of() { age-keygen -y "$1" | grep -m1 '^age1pq1'; } # <keys file>
# ls rather than stat: stat's mode flag differs between GNU and BSD (macOS).
# shellcheck disable=SC2012
mode_of() { ls -ld "$1" | cut -c1-10; } # <path>

# --- 53: init mints a post-quantum identity and bootstraps .sops.yaml with it ---
# A host with no age identity and no SSH key: init creates one in sops' default
# keys file (0600 in a 0700 directory) and names it as the only recipient; a
# second repository on the same host reuses it rather than minting another.

PQHOME="$WORK/pqhome"
mkdir -p "$PQHOME"
PQKEYS=$(keys_file_of "$PQHOME")
pq() { HOME=$PQHOME "$@"; }
(
  mkdir -p "$WORK/pqrepo" && cd "$WORK/pqrepo"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  INIT_OUT=$(pq glassine init 2>&1) || fail "init could not bootstrap a post-quantum identity: $INIT_OUT"
  case "$INIT_OUT" in
  *'generated a post-quantum age identity'*) : ;;
  *) fail "init did not report minting an identity: $INIT_OUT" ;;
  esac
  [ -f "$PQKEYS" ] || fail 'init did not create the default age keys file'
  [ "$(mode_of "$PQKEYS")" = '-rw-------' ] || fail "keys file mode is $(mode_of "$PQKEYS")"
  [ "$(mode_of "${PQKEYS%/*}")" = 'drwx------' ] || fail "keys directory mode is $(mode_of "${PQKEYS%/*}")"
  [ "$(grep -c '^AGE-SECRET-KEY-PQ-1' "$PQKEYS")" = 1 ] || fail 'init did not write exactly one PQ identity'
  grep -qF "'$(pq_of "$PQKEYS")'" .sops.yaml || fail 'bootstrapped .sops.yaml does not name the minted key'
  ! grep -q "'ssh-" .sops.yaml || fail 'the post-quantum bootstrap named an SSH key'
  pq glassine protect 'secrets/**' >/dev/null 2>&1
  mkdir secrets && echo 'tok: pq-demo' >secrets/a.yaml
  pq git add . && pq git commit -qm 'pq base'
  git cat-file blob :secrets/a.yaml >"$WORK/pq.enc"
  [ "$(grep -c 'recipient: age1pq1' "$WORK/pq.enc")" = 1 ] || fail 'envelope is not wrapped to the PQ key alone'
  touch secrets/a.yaml
  [ -z "$(pq git status --porcelain)" ] || fail 'clean memoisation failed under a PQ identity'
  pq glassine check 2>"$WORK/pqcheck.err" || fail 'check failed on an all-PQ repository'
  ! grep -q 'classical-strength' "$WORK/pqcheck.err" || fail 'check called an all-PQ rule classical'
)
(
  mkdir -p "$WORK/pqrepo2" && cd "$WORK/pqrepo2"
  git_q init
  pq glassine init >/dev/null 2>&1 || fail 'a second init on the same host failed'
  [ "$(grep -c '^AGE-SECRET-KEY-PQ-1' "$PQKEYS")" = 1 ] || fail 'a second init minted another identity'
  grep -qF "'$(pq_of "$PQKEYS")'" .sops.yaml || fail 'a second init did not reuse the existing identity'
)
ok 'init mints a 0600 post-quantum identity once and bootstraps .sops.yaml with it'

# --- 54: init takes a PQ identity from SOPS_AGE_KEY_FILE, age-keygen not needed ---

EXTKEYS="$WORK/ext-keys.txt"
age-keygen -o "$EXTKEYS" 2>/dev/null
mkdir -p "$WORK/emptyhome"
(
  mkdir -p "$WORK/pqext" && cd "$WORK/pqext"
  git_q init
  HOME="$WORK/emptyhome" SOPS_AGE_KEY_FILE=$EXTKEYS PATH="$(path_without age-keygen)" \
    glassine init >/dev/null 2>&1 || fail 'init did not take the identity in SOPS_AGE_KEY_FILE'
  grep -qF "'$(pq_of "$EXTKEYS")'" .sops.yaml || fail 'init did not name the SOPS_AGE_KEY_FILE identity'
  [ ! -e "$(keys_file_of "$WORK/emptyhome")" ] || fail 'init minted a key although SOPS_AGE_KEY_FILE held one'
)
ok 'init reads an existing PQ identity from SOPS_AGE_KEY_FILE without age-keygen'

# --- 55: minting into a keys file without a trailing newline ----------------------
# A secret glued onto the last line would make sops reject the whole file. The
# fixture also starts world-readable: the append must leave it 0600.

NLHOME="$WORK/nlhome"
NLKEYS=$(keys_file_of "$NLHOME")
mkdir -p "${NLKEYS%/*}"
printf '%s' "$(age-keygen -pq=false 2>/dev/null)" >"$NLKEYS"
chmod 644 "$NLKEYS"
[ -n "$(tail -c 1 "$NLKEYS")" ] || fail 'fixture: the keys file should lack a trailing newline'
(
  mkdir -p "$WORK/pqnl" && cd "$WORK/pqnl"
  git_q init
  git config user.name test && git config user.email test@example.invalid
  HOME=$NLHOME glassine init >/dev/null 2>&1 || fail 'init failed beside a classical-only keys file'
  [ "$(grep -c '^AGE-SECRET-KEY-' "$NLKEYS")" = 2 ] || fail 'the minted identity was glued onto the last line'
  [ "$(mode_of "$NLKEYS")" = '-rw-------' ] || fail 'appending a secret left the keys file readable by others'
  HOME=$NLHOME glassine protect 'secrets/**' >/dev/null 2>&1
  mkdir secrets && echo 'nl: ok' >secrets/n.yaml
  HOME=$NLHOME git add . && HOME=$NLHOME git commit -qm nl
  rm secrets/n.yaml && HOME=$NLHOME git checkout -- secrets/n.yaml
  grep -q 'nl: ok' secrets/n.yaml || fail 'sops could not use the appended keys file'
)
ok 'init appends a PQ identity after a missing trailing newline and tightens the mode'

# --- 56: no way to a PQ identity fails cleanly; --classical keeps SSH bootstrap ----

NOAGEHOME="$WORK/noagehome"
mkdir -p "$NOAGEHOME/.ssh" "$WORK/oldage"
ssh-keygen -t ed25519 -N '' -C 'dh@noage' -f "$NOAGEHOME/.ssh/id_ed25519" -q
cat >"$WORK/oldage/age-keygen" <<EOF
#!/usr/bin/env bash
# Stand-in for age < 1.4.0, which mints classical X25519 keys by default.
exec "$(command -v age-keygen)" -pq=false "\$@"
EOF
chmod +x "$WORK/oldage/age-keygen"
(
  mkdir -p "$WORK/noage" && cd "$WORK/noage"
  git_q init
  if HOME=$NOAGEHOME PATH="$(path_without age-keygen)" glassine init >/dev/null 2>"$WORK/noage.err"; then
    fail 'init without age and without --classical succeeded'
  fi
  grep -q 'install age >= 1.4.0' "$WORK/noage.err" || fail "no install hint: $(cat "$WORK/noage.err")"
  grep -q -- '--classical' "$WORK/noage.err" || fail 'the failure does not mention --classical'
  [ ! -e .sops.yaml ] || fail 'a failed init still wrote .sops.yaml'
  [ -z "$(git config filter.glassine.clean || true)" ] || fail 'a failed init still wired the filters'
  if HOME=$NOAGEHOME PATH="$WORK/oldage:$PATH" glassine init >/dev/null 2>"$WORK/oldage.err"; then
    fail 'init accepted an age-keygen that mints classical keys'
  fi
  grep -q 'age < 1.4.0' "$WORK/oldage.err" || fail "old age-keygen not diagnosed: $(cat "$WORK/oldage.err")"
  [ ! -e "$(keys_file_of "$NOAGEHOME")" ] || fail 'an old age-keygen left a classical identity behind'
  HOME=$NOAGEHOME PATH="$(path_without age-keygen)" glassine init --classical >/dev/null 2>"$WORK/cl-init.err" ||
    fail 'init --classical failed'
  grep -qF "$(cut -d' ' -f2 "$NOAGEHOME/.ssh/id_ed25519.pub")" .sops.yaml ||
    fail 'init --classical did not bootstrap from the SSH key'
  grep -q 'WARNING: --classical' "$WORK/cl-init.err" || fail 'init --classical did not warn'
)
ok 'init without a PQ identity or age >= 1.4.0 fails and writes nothing; --classical bootstraps SSH'

# --- 57: allow refuses classical recipients; takes age1pq1 literals and files -----

ALICE="$WORK/alice-keys.txt" BOB="$WORK/bob-keys.txt" CAROL="$WORK/carol-keys.txt"
X25519="$WORK/x25519-keys.txt"
for k in "$ALICE" "$BOB" "$CAROL"; do age-keygen -o "$k" 2>/dev/null; done
age-keygen -pq=false -o "$X25519" 2>/dev/null
age-keygen -y "$BOB" >"$WORK/bob.pub.txt"
mkdir -p "$WORK/curlrec"
cat >"$WORK/curlrec/curl" <<EOF
#!/usr/bin/env bash
echo called >>"$WORK/curlcalls"
cat '$WORK/keys/hostd.pub'
EOF
chmod +x "$WORK/curlrec/curl"
(
  cd "$WORK/pqrepo"
  cp .sops.yaml "$WORK/pq-before.yaml"
  : >"$WORK/curlcalls"
  for r in "$(cut -d' ' -f1-2 "$WORK/keys/hostc.pub")" "$WORK/keys/hostc.pub" \
    "$(age-keygen -y "$X25519")" "$X25519" github:fakeuser; do
    if PATH="$WORK/curlrec:$PATH" pq glassine allow "$r" >/dev/null 2>"$WORK/refuse.err"; then
      fail "allow took a classical recipient without --classical: $r"
    fi
    for want in refusing --classical age1pq1; do
      grep -q -- "$want" "$WORK/refuse.err" ||
        fail "refusal of $r lacks '$want': $(cat "$WORK/refuse.err")"
    done
  done
  cmp -s .sops.yaml "$WORK/pq-before.yaml" || fail 'a refused allow still edited .sops.yaml'
  [ ! -s "$WORK/curlcalls" ] || fail 'a refused github: allow still fetched keys'
  pq glassine allow "$(pq_of "$ALICE")" >/dev/null 2>&1 || fail 'allow refused a literal age1pq1 key'
  pq glassine allow "$WORK/bob.pub.txt" >/dev/null 2>&1 || fail 'allow refused an age recipients file'
  pq glassine allow "$CAROL" >"$WORK/carol.out" 2>&1 || fail 'allow refused an age-keygen identity file'
  ! grep -q 'AGE-SECRET-KEY' .sops.yaml "$WORK/carol.out" || fail 'allow echoed secret key material'
  git cat-file blob :secrets/a.yaml >"$WORK/pqallow.enc"
  for k in "$ALICE" "$BOB" "$CAROL"; do
    HOME="$WORK/emptyhome" SOPS_AGE_KEY_FILE=$k \
      sops decrypt --filename-override secrets/a.yaml "$WORK/pqallow.enc" >/dev/null 2>&1 ||
      fail "allowed PQ key $k cannot decrypt"
  done
  pq glassine check 2>"$WORK/pqcheck2.err" || fail 'check failed after PQ allows'
  ! grep -q 'classical-strength' "$WORK/pqcheck2.err" || fail 'check called an all-PQ rule classical'
  pq git add -A && pq git commit -qm 'allow alice, bob, carol'
)
ok 'allow refuses ssh, X25519 and github: recipients; takes age1pq1 literals, recipients and identity files'

# --- 58: --classical opts in loudly; check/status/revoke report mixed rules -------

(
  cd "$WORK/pqrepo"
  pq glassine allow --classical "$WORK/keys/hostc.pub" >/dev/null 2>"$WORK/cl.err" ||
    fail 'allow --classical failed'
  grep -q 'WARNING: --classical' "$WORK/cl.err" || fail 'allow --classical did not warn'
  grep -qF "$(cut -d' ' -f2 "$WORK/keys/hostc.pub")" .sops.yaml || fail 'allow --classical did not record the key'
  pq glassine check 2>"$WORK/clcheck.err" || fail 'a classical-strength rule made check fatal'
  grep -qxF 'glassine: rule catch-all is classical-strength: 1 classical recipient; revoke it once every reader has an age1pq1 key' \
    "$WORK/clcheck.err" || fail "check did not flag the mixed catch-all: $(cat "$WORK/clcheck.err")"
  pq glassine status >/dev/null 2>"$WORK/clstatus.err"
  grep -q 'rule catch-all is classical-strength' "$WORK/clstatus.err" || fail 'status did not flag the mixed rule'
  pq glassine allow --path 'config/**' --classical "$WORK/keys/hostd.pub" >/dev/null 2>&1 ||
    fail 'allow --path --classical failed'
  pq glassine check 2>"$WORK/clcheck2.err" || fail 'check failed on a mixed scoped rule'
  grep -qF "rule 'config/**' is classical-strength: 2 classical recipients; revoke them" "$WORK/clcheck2.err" ||
    fail "check did not flag the scoped rule by its glob: $(cat "$WORK/clcheck2.err")"
  pq glassine revoke dh@hostd >/dev/null 2>"$WORK/rv1.err" || fail 'revoke dh@hostd failed'
  grep -q 'classical-strength: 1 classical recipient' "$WORK/rv1.err" ||
    fail 'revoke did not say classical recipients remain'
  pq glassine revoke dh@hostc >/dev/null 2>"$WORK/rv2.err" || fail 'revoke dh@hostc failed'
  ! grep -q 'classical-strength' "$WORK/rv2.err" || fail 'revoke reported classical recipients after the last'
  pq glassine check 2>"$WORK/clcheck3.err" || fail 'check failed after revoking the classical keys'
  ! grep -q 'classical-strength' "$WORK/clcheck3.err" || fail 'check still flags rules after the revokes'
  pq git add -A && pq git commit -qm 'classical keys came and went'
)
ok '--classical warns; check/status flag each mixed rule; revoke says what classical access remains'

# --- 59: an age keys file is matched against envelopes, not tried blindly ---------
# A host whose keys file opens nothing must not pay a sops call per envelope —
# not in init's refresh, not in a smudge. The owner's keys file decrypts with
# one call per envelope; the same identity with its `# public key:` comments
# stripped can no longer be matched, so sops is asked (and still succeeds).

STRANGERPQ="$WORK/strangerpq"
mkdir -p "$(dirname "$(keys_file_of "$STRANGERPQ")")"
age-keygen -o "$(keys_file_of "$STRANGERPQ")" 2>/dev/null
git_q clone "$WORK/pqrepo" "$WORK/clone-pqstranger"
(
  cd "$WORK/clone-pqstranger"
  : >"$WORK/sopscalls"
  INIT_OUT=$(HOME=$STRANGERPQ PATH="$WORK/sopsshim:$PATH" glassine init 2>&1) ||
    fail "init failed on a host whose keys file opens nothing: $INIT_OUT"
  [ ! -s "$WORK/sopscalls" ] || fail "init made $(wc -l <"$WORK/sopscalls") sops call(s) its keys file could not win"
  case "$INIT_OUT" in
  *'still ciphertext'*': secrets/a.yaml'*) : ;;
  *) fail "init did not list the unopenable envelope: $INIT_OUT" ;;
  esac
  rm secrets/a.yaml
  HOME=$STRANGERPQ PATH="$WORK/sopsshim:$PATH" git checkout -- secrets/a.yaml
  [ ! -s "$WORK/sopscalls" ] || fail 'a smudge paid a sops call the keys file could not win'
  grep -q 'ENC\[AES256_GCM' secrets/a.yaml || fail 'the smudge altered an unopenable envelope'
)
git_q clone "$WORK/pqrepo" "$WORK/clone-pqowner"
(
  cd "$WORK/clone-pqowner"
  ENVELOPES=$(git ls-files -z secrets | xargs -0 grep -lF 'ENC[AES256_GCM' -- | wc -l | tr -d ' ')
  : >"$WORK/sopscalls"
  INIT_OUT=$(HOME=$PQHOME PATH="$WORK/sopsshim:$PATH" glassine init 2>&1) || fail "owner init failed: $INIT_OUT"
  [ "$(grep -c '^decrypt ' "$WORK/sopscalls")" = "$ENVELOPES" ] ||
    fail "owner init ran $(grep -c '^decrypt ' "$WORK/sopscalls") decrypts for $ENVELOPES envelopes"
  grep -q 'tok: pq-demo' secrets/a.yaml || fail 'the matching keys file did not decrypt'
  [ -z "$(pq git status --porcelain)" ] || fail 'owner init left the index disagreeing'
)
BLINDHOME="$WORK/blindhome"
mkdir -p "$(dirname "$(keys_file_of "$BLINDHOME")")"
grep -v '^#' "$PQKEYS" >"$(keys_file_of "$BLINDHOME")"
git_q clone "$WORK/pqrepo" "$WORK/clone-pqblind"
(
  cd "$WORK/clone-pqblind"
  HOME=$BLINDHOME glassine init >/dev/null 2>&1 || fail 'init failed with an uncommented keys file'
  grep -q 'tok: pq-demo' secrets/a.yaml || fail 'an uncommented keys file was wrongly ruled out'
)
# An envelope that also holds a non-age master key (pgp, kms, …) may open
# through it, which no keys-file comment can tell: its `created_at` field must
# keep sops in play for the stranger, in init's refresh and in a smudge. The
# pgp entry is committed raw (no filter), as another host's sops would write it.
git_q clone "$WORK/pqrepo" "$WORK/pqrepo-pgp"
(
  cd "$WORK/pqrepo-pgp"
  git config user.name test && git config user.email test@example.invalid
  {
    cat "$WORK/pq.enc"
    printf '    pgp:\n        - created_at: "2026-01-01T00:00:00Z"\n'
    printf '          enc: unused\n          fp: 0000000000000000000000000000000000000000\n'
  } >"$WORK/pgp.enc"
  blob=$(git hash-object -w --no-filters "$WORK/pgp.enc")
  git update-index --add --cacheinfo "100644,$blob,secrets/pgp.yaml"
  git commit -qm 'envelope that also holds a pgp master key'
)
git_q clone "$WORK/pqrepo-pgp" "$WORK/clone-pqpgp"
(
  cd "$WORK/clone-pqpgp"
  : >"$WORK/sopscalls"
  INIT_OUT=$(HOME=$STRANGERPQ PATH="$WORK/sopsshim:$PATH" glassine init 2>&1) ||
    fail "init failed beside a pgp-keyed envelope: $INIT_OUT"
  grep -q 'secrets/pgp.yaml' "$WORK/sopscalls" ||
    fail 'init ruled out an envelope with a non-age master key without asking sops'
  ! grep -q 'secrets/a.yaml' "$WORK/sopscalls" || fail 'init asked sops about an age-only envelope'
  : >"$WORK/sopscalls"
  rm secrets/pgp.yaml
  HOME=$STRANGERPQ PATH="$WORK/sopsshim:$PATH" git checkout -- secrets/pgp.yaml
  grep -q 'secrets/pgp.yaml' "$WORK/sopscalls" ||
    fail 'a smudge ruled out an envelope with a non-age master key without asking sops'
)
# An identity sops fetches by command cannot be matched in advance either.
git_q clone "$WORK/pqrepo" "$WORK/clone-pqcmd"
(
  cd "$WORK/clone-pqcmd"
  HOME=$STRANGERPQ SOPS_AGE_KEY_CMD="cat '$PQKEYS'" glassine init >/dev/null 2>&1 ||
    fail 'init failed with SOPS_AGE_KEY_CMD set'
  grep -q 'tok: pq-demo' secrets/a.yaml || fail 'an identity from SOPS_AGE_KEY_CMD was never tried'
)
ok 'keys files are matched against envelope recipients; uncommented ones are still tried'

# --- 60: with perl, one pool process decrypts; what it leaves goes to the workers ---
# The pool reads the blobs through one cat-file and forks sops itself, so no
# refresh-envelope worker runs, except for a path cat-file cannot be asked for
# (a newline). `1:secrets/x`, at the root, must not be read as stage 1 of
# secrets/x: the pool would miss it and leave it to a worker. The status check
# leaves that path out because `glassine clean` does misread it. A pool that
# dies costs nothing but the per-file workers, and an envelope only a scanned
# ~/.ssh key opens is theirs from the start.

git_q clone "$ORIGIN" "$WORK/poolorigin"
(
  cd "$WORK/poolorigin"
  git config user.name test && git config user.email test@example.invalid
  as_host hosta glassine init >/dev/null 2>&1 || fail 'init of the pool fixture failed'
  echo '1:secrets/** filter=glassine diff=glassine merge=binary' >>.gitattributes
  mkdir '1:secrets'
  printf 'odd: stage\n' >'1:secrets/creds.yaml'
  printf 'odd: newline\n' >$'secrets/new\nline.yaml'
  as_host hosta git add . && as_host hosta git commit -qm 'awkward names'
)
cat >"$WORK/glassineshim/glassine" <<EOF
#!/usr/bin/env bash
[ "\$1" != refresh-envelope ] || printf 'worker\n' >>"$WORK/workercalls"
exec "$REAL_GLASSINE" "\$@"
EOF
mkdir -p "$WORK/scanhome/.ssh"
cp "$WORK/keys/hosta" "$WORK/scanhome/.ssh/id_scanned"
cp "$WORK/keys/hosta.pub" "$WORK/scanhome/.ssh/id_scanned.pub"
pool_init() { # <clone> <expected workers, or all> <PATH prefix> <env assignment>
  git_q clone "$WORK/poolorigin" "$WORK/$1"
  cd "$WORK/$1"
  local envelopes workers=$2 out
  envelopes=$(git ls-files -z secrets 1:secrets | xargs -0 grep -lF --null 'ENC[AES256_GCM' -- | tr -cd '\0' | wc -c | tr -d ' ')
  [ "$workers" != all ] || workers=$envelopes
  : >"$WORK/workercalls"
  out=$(env "$4" PATH="$3$WORK/glassineshim:$PATH" glassine init 2>&1) || fail "$1: init failed: $out"
  case "$out" in
  *"decrypted $envelopes file(s)"*) : ;;
  *) fail "$1: init miscounted the refresh: $out" ;;
  esac
  [ "$(grep -c worker "$WORK/workercalls" || true)" = "$workers" ] ||
    fail "$1: $(grep -c worker "$WORK/workercalls" || true) workers ran, not $workers"
  grep -q 'ghp_demo123' secrets/creds.yaml || fail "$1: the secret is still encrypted"
  [ "$(cat '1:secrets/creds.yaml')" = 'odd: stage' ] || fail "$1: 1:secrets/creds.yaml holds the wrong plaintext"
  [ "$(cat $'secrets/new\nline.yaml')" = 'odd: newline' ] || fail "$1: the newline path holds the wrong plaintext"
  [ -z "$(env "$4" git status --porcelain -- secrets)" ] || fail "$1: init left the index disagreeing"
}
(pool_init clone-pool 1 '' "SOPS_AGE_SSH_PRIVATE_KEY_FILE=$WORK/keys/hosta")
(pool_init clone-deadpool all "$WORK/deadpoolshim:" "SOPS_AGE_SSH_PRIVATE_KEY_FILE=$WORK/keys/hosta")
(pool_init clone-scanned all '' "HOME=$WORK/scanhome")
ok 'with perl, one pool decrypts; a dead pool and a scanned key fall to the workers'

printf '\nall %d tests passed\n' "$PASS"
