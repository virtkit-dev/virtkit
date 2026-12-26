# shellcheck shell=bash
# shellcheck disable=SC2034 # SC_DETAIL is read by gitlab-e2e.sh
# Each scenario pushes a branch with its own .gitlab-ci.yml to the test project and checks
# GitLab's job status, failure_reason, trace and artifacts. Sourced by gitlab-e2e.sh, which runs
# every scenario but `restart` concurrently, each in a subshell.
#
# A scenario is a function `sc_<name>` that returns non-zero, after `bad` has said why, when an
# assertion fails; `SC_DETAIL` is the one-line detail shown in the summary on success.

# Every scenario's jobs: our runner's tag, the git-capable job image.
ci_header() {
  cat <<EOF
default:
  tags: [vk-e2e]
  image: $JOB_IMAGE
EOF
}

# A trace line's start: GitLab's own lines start with the text, a placed job's output with
# its timestamp and stream prefix (`2026-10-22T07:10:50.139347Z 01O `).
LINE="^([0-9TZ:.-]+ [0-9]{2}[OE]\\+? )?"

SC_ERRORS=0
bad() {
  log "  assertion: $*"
  SC_ERRORS=$((SC_ERRORS + 1))
}

# push_scenario <name> [suffix]: push README, e2e.txt, stdin as the CI file, and
# $PUSH_FILES directory contents (if set) to branch e2e/<name>; print the pipeline ID.
push_scenario() {
  local name=$1 suffix=${2:-} dir sha
  dir=$(mktemp -d "$RUN/tree.XXXXXX")
  [ -z "${PUSH_FILES:-}" ] || cp -R "$PUSH_FILES/." "$dir/"
  cat >"$dir/.gitlab-ci.yml"
  printf 'vk-gitlab e2e %s\n' "$name" >"$dir/README.md"
  printf 'e2e-marker-%s-%s%s\n' "$name" "$RUN_ID" "$suffix" >"$dir/e2e.txt"
  sha=$(gl_push "e2e/$name" "$dir") || {
    bad "git push of e2e/$name failed"
    return 1
  }
  rm -rf "$dir"
  gl_pipeline_for "$sha" || {
    bad "no pipeline for $name ($sha)"
    return 1
  }
}

# Save the job's trace and JSON under $RUN/jobs. A failed fetch preserves the last copy.
keep_job() {
  mkdir -p "$RUN/jobs"
  local f=$RUN/jobs/$1
  if gl_job "$1" >"$f.json.new" 2>/dev/null; then mv "$f.json.new" "$f.json"; fi
  if gl_trace "$1" >"$f.log.new" 2>/dev/null; then mv "$f.log.new" "$f.log"; fi
  rm -f "$f.json.new" "$f.log.new"
}

# trace_has <job> <fixed string>...
trace_has() {
  local j=$1 s
  shift
  [ -f "$RUN/jobs/$j.log" ] || keep_job "$j"
  for s in "$@"; do
    grep -qF -- "$s" "$RUN/jobs/$j.log" || bad "job $j's trace lacks '$s'"
  done
}
trace_lacks() {
  local j=$1 s
  shift
  [ -f "$RUN/jobs/$j.log" ] || keep_job "$j"
  for s in "$@"; do
    ! grep -qF -- "$s" "$RUN/jobs/$j.log" || bad "job $j's trace has '$s'"
  done
}
# job_field_is <job> <jq path> <value>
job_field_is() {
  local got
  [ -f "$RUN/jobs/$1.json" ] || keep_job "$1"
  got=$(jq -r "$2" "$RUN/jobs/$1.json")
  [ "$got" = "$3" ] || bad "job $1: $2 is '$got', want '$3'"
}

# keep_pipeline <pipeline>: save evidence for each listed job.
keep_pipeline() {
  local j
  for j in $(gl_pipeline_jobs "$1" | jq -r '.[].id'); do keep_job "$j"; done
}

# wait_pipeline <pipeline> <want status> [timeout]
# Save job evidence on completion or timeout.
wait_pipeline() {
  local p=$1 want=$2 status
  status=$(gl_wait_pipeline "$p" "${3:-900}") || {
    bad "pipeline $p still $status after ${3:-900}s"
    keep_pipeline "$p"
    return 1
  }
  keep_pipeline "$p"
  [ "$status" = "$want" ] || bad "pipeline $p ended $status, want $want"
}

# Wait for GitLab to create job $2 in pipeline $1 and print its ID.
job() {
  local id deadline=$(($(date +%s) + 120))
  until id=$(gl_job_id "$1" "$2") && [ -n "$id" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || return 1
    sleep 1
  done
  echo "$id"
}

sc_basic() {
  local p j
  p=$({
    ci_header
    cat <<'EOF'
basic:
  script:
    - echo "hello from $CI_JOB_NAME at $CI_COMMIT_SHA"
    - cat e2e.txt
    - git log -1 --format=commit-%H
EOF
  } | push_scenario basic) || return 1
  wait_pipeline "$p" success || return 1
  j=$(job "$p" basic)
  local sha
  sha=$(gl_pipeline "$p" | jq -r .sha)
  trace_has "$j" "hello from basic at $sha" "e2e-marker-basic-$RUN_ID" "commit-$sha" \
    "Job succeeded"
  job_field_is "$j" .status success
  SC_DETAIL="pipeline $p"
}

sc_scripts() {
  local p ok fail
  p=$({
    ci_header
    cat <<'EOF'
ok:
  before_script: [echo before-marker]
  script: [echo script-marker]
  after_script: ['echo "after-marker status=$CI_JOB_STATUS"']
fails:
  before_script: [echo before-marker]
  script: [echo script-marker, exit 1, echo never-marker]
  after_script: ['echo "after-marker status=$CI_JOB_STATUS"']
  allow_failure: true
EOF
  } | push_scenario scripts) || return 1
  wait_pipeline "$p" success || return 1
  ok=$(job "$p" ok)
  fail=$(job "$p" fails)
  trace_has "$ok" before-marker script-marker "after-marker status=success"
  # Order: before_script, script, after_script.
  local b s a
  b=$(grep -nE "${LINE}before-marker" "$RUN/jobs/$ok.log" | head -1 | cut -d: -f1)
  s=$(grep -nE "${LINE}script-marker" "$RUN/jobs/$ok.log" | head -1 | cut -d: -f1)
  a=$(grep -nE "${LINE}after-marker" "$RUN/jobs/$ok.log" | head -1 | cut -d: -f1)
  [ -n "$b" ] && [ -n "$s" ] && [ -n "$a" ] && [ "$b" -lt "$s" ] && [ "$s" -lt "$a" ] ||
    bad "job $ok: before/script/after out of order ($b/$s/$a)"
  trace_has "$fail" "after-marker status=failed"
  trace_lacks "$fail" never-marker
  job_field_is "$fail" .status failed
  job_field_is "$fail" .failure_reason script_failure
  SC_DETAIL="pipeline $p"
}

sc_variables() {
  local p j
  p=$({
    ci_header
    cat <<'EOF'
variables:
  PIPE_VAR: pipeline-value
vars:
  variables:
    JOB_VAR: "job+$PIPE_VAR"
  script:
    - echo "job_var=$JOB_VAR"
    - echo "masked=$E2E_MASKED"
    - echo "file_is_path=$(test -f "$E2E_FILE" && echo yes)"
    - echo "file_content=$(cat "$E2E_FILE")"
EOF
  } | push_scenario variables) || return 1
  wait_pipeline "$p" success || return 1
  j=$(job "$p" vars)
  trace_has "$j" "job_var=job+pipeline-value" "masked=[MASKED]" "file_is_path=yes" \
    "file_content=$E2E_FILE_VALUE"
  trace_lacks "$j" "$E2E_MASKED_VALUE"
  SC_DETAIL="masked + file variables"
}

sc_exit_codes() {
  local p a n
  p=$({
    ci_header
    cat <<'EOF'
allowed:
  script: [echo before-exit, exit 42]
  allow_failure:
    exit_codes: [42]
not-allowed:
  script: [exit 3]
EOF
  } | push_scenario exit_codes) || return 1
  wait_pipeline "$p" failed || return 1
  a=$(job "$p" allowed)
  n=$(job "$p" not-allowed)
  job_field_is "$a" .status failed
  job_field_is "$a" .allow_failure true
  job_field_is "$a" .failure_reason script_failure
  trace_has "$a" "exit code 42"
  job_field_is "$n" .status failed
  job_field_is "$n" .allow_failure false
  job_field_is "$n" .failure_reason script_failure
  trace_has "$n" "exit code 3"
  SC_DETAIL="exit 42 allowed, exit 3 fails"
}

sc_artifacts() {
  local p prod cons
  p=$({
    ci_header
    cat <<'EOF'
stages: [build, test]
produce:
  stage: build
  script:
    - mkdir -p out
    - echo "artifact-$CI_PIPELINE_ID" > out/a.txt
    - echo junk > out/skip.log
  artifacts:
    paths: [out/]
    exclude: [out/*.log]
consume:
  stage: test
  dependencies: [produce]
  script:
    - cat out/a.txt
    - test ! -e out/skip.log && echo no-excluded-file
EOF
  } | push_scenario artifacts) || return 1
  wait_pipeline "$p" success || return 1
  prod=$(job "$p" produce)
  cons=$(job "$p" consume)
  job_field_is "$prod" '.artifacts_file.filename' artifacts.zip
  if api GET "/projects/$GL_PROJECT_ID/jobs/$prod/artifacts/out/a.txt" >"$RUN/jobs/$prod.a.txt"; then
    grep -qx "artifact-$p" "$RUN/jobs/$prod.a.txt" || bad "out/a.txt holds $(cat "$RUN/jobs/$prod.a.txt")"
  else
    bad "out/a.txt is not in job $prod's artifacts"
  fi
  if api GET "/projects/$GL_PROJECT_ID/jobs/$prod/artifacts/out/skip.log" >/dev/null 2>&1; then
    bad "the excluded out/skip.log was uploaded"
  fi
  trace_has "$cons" "artifact-$p" no-excluded-file
  SC_DETAIL="upload + dependency download"
}

sc_cache() {
  local ci p1 p2 j1 j2
  ci=$({
    ci_header
    cat <<EOF
cached:
  cache:
    key: e2e-$RUN_ID
    paths: [cache/]
  script:
    - mkdir -p cache
    - if [ -f cache/stamp ]; then echo "cache-hit:\$(cat cache/stamp)"; else echo cache-miss; fi
    - echo "\$CI_PIPELINE_ID" > cache/stamp
EOF
  })
  p1=$(push_scenario cache <<<"$ci") || return 1
  wait_pipeline "$p1" success || return 1
  p2=$(push_scenario cache -second <<<"$ci") || return 1
  wait_pipeline "$p2" success || return 1
  j1=$(job "$p1" cached)
  j2=$(job "$p2" cached)
  trace_has "$j1" cache-miss
  trace_has "$j2" "cache-hit:$p1"
  SC_DETAIL="miss in $p1, hit in $p2"
}

# A job uses its hub-minted token through the guest registry proxy: pushes and locks succeed
# in its pipeline's namespace and fail under other prefixes. The token stays out of the trace.
# HTTP statuses computed at runtime keep echoed command lines from satisfying the checks.
sc_registry() {
  local ci p j
  ci=$({
    ci_header
    cat <<'EOF'
scoped:
  script:
    - echo "registry=$VK_REGISTRY"
    - echo "namespaces=$VK_REGISTRY_NAMESPACES"
    - P=ci-pipeline/e2e/$CI_PROJECT_ID/$CI_PIPELINE_ID
    - code() { wget -S -q -O /dev/null --post-data= "$VK_REGISTRY$1" 2>&1 | awk '/^ *HTTP\//{c=$2} END{print c}'; }
    - echo "push-own=$(code /v2/$P/probe/blobs/uploads/)"
    - echo "push-other=$(code /v2/images/probe/blobs/uploads/)"
    - echo "lock-own=$(code "/lock/acquire?name=$P:k&ttl=30&wait=0")"
    - echo "lock-other=$(code "/lock/acquire?name=images:k&ttl=30&wait=0")"
EOF
  })
  p=$(push_scenario registry <<<"$ci") || return 1
  wait_pipeline "$p" success || return 1
  j=$(job "$p" scoped)
  keep_job "$j"
  local want
  for want in "registry=http://registry.vk" "namespaces=.*ci-pipeline/e2e/$GL_PROJECT_ID/$p=rwl" \
    push-own=202 push-other=403 lock-own=200 lock-other=403; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$j.log" || bad "job $j's trace lacks a line '$want'"
  done
  trace_lacks "$j" vkt_
  SC_DETAIL="pipeline $p: own namespace writable and lockable, others refused"
}

# A job puts a 40 MiB "ISO" of deterministic contents into its pipeline's space, then a copy
# changed in one place, which uploads one or two chunks, those holding the change (the unit
# tests check exactly which), and seals the directory. A later job lists and downloads
# the directory, verifies the ISO's SHA-256 and removes the directory in one batch.
# It checks that the pipeline space is empty, publishes the ISO from the sealed export
# to the project's branch directory and verifies the published copy. Publishing to
# another branch's directory must fail.
sc_pipeline_artifacts() {
  local ci p b t got want
  ci=$({
    ci_header
    cat <<'EOF'
stages: [build, test]
build:
  stage: build
  script:
    - echo "space=$VK_ARTIFACTS"
    - seq 1 6000000 > numbers
    - head -c 41943040 numbers > product-1.0.iso
    - vk-agent cp product-1.0.iso pipeline/iso/
    - cp product-1.0.iso product-1.1.iso
    - printf changed | dd of=product-1.1.iso bs=1 seek=20971520 conv=notrunc 2>/dev/null
    - |
      vk-agent cp product-1.1.iso pipeline/iso/ 2>&1 | sed 's/^/second-put: /'
    - sha256sum product-1.1.iso | cut -d' ' -f1 > want
    - vk-agent cp want pipeline/iso/
    - vk-agent artifact seal pipeline/iso/ > export-id
    - vk-agent cp export-id pipeline/meta/
test:
  stage: test
  script:
    - vk-agent ls pipeline/iso/
    - vk-agent cp pipeline/iso/ got/
    - echo "got=$(sha256sum got/iso/product-1.1.iso | cut -d' ' -f1)"
    - echo "want=$(cat got/iso/want)"
    - vk-agent rm -r pipeline/iso
    - vk-agent cp pipeline/meta/export-id .
    - vk-agent rm -r pipeline/meta
    - vk-agent ls > left
    - echo "left=$(wc -l < left)"
    - export="export:$(cat export-id)"
    - name="product-$CI_PIPELINE_ID.iso"
    - vk-agent artifact publish product:ci/e2e/ add "$name" "$export/product-1.1.iso"
    - vk-agent ls product:ci/e2e/
    - vk-agent cp "product:ci/e2e/$name" published.iso
    - echo "published=$(sha256sum published.iso | cut -d' ' -f1)"
    - rc=0; vk-agent artifact publish "product:ci-iso/$SHARE_TARGET/" add "$name" "$export/product-1.1.iso" || rc=$?; echo "ungranted-rc=$rc"
    - |
      u=$(vk-agent artifact url "$export/"); p=vk; p="${p}c"
      case "$u" in https://localhost:*/c/"$p"_*/) echo "url-form=ok";; *) echo "url-form=bad";; esac
EOF
  })
  p=$(push_scenario pipeline_artifacts <<<"${ci//\$SHARE_TARGET/$SHARE_TARGET}") || return 1
  wait_pipeline "$p" success || return 1
  b=$(job "$p" build)
  t=$(job "$p" test)
  keep_job "$b"
  keep_job "$t"
  grep -qE "${LINE}space=space/[0-9a-f]+/$GL_PROJECT_ID/$p\$" "$RUN/jobs/$b.log" ||
    bad "job $b was not told its pipeline's space"
  grep -qE "${LINE}second-put: .*uploaded [1-2] of [0-9]+ chunks" "$RUN/jobs/$b.log" ||
    bad "job $b's second put uploaded other than the one or two chunks holding the change"
  got=$(sed -nE "s/${LINE}got=//p" "$RUN/jobs/$t.log")
  want=$(sed -nE "s/${LINE}want=//p" "$RUN/jobs/$t.log")
  [ -n "$got" ] && [ "$got" = "$want" ] || bad "job $t got '$got', want '$want'"
  trace_has "$t" product-1.0.iso product-1.1.iso
  grep -qE "${LINE}left=0\$" "$RUN/jobs/$t.log" || bad "job $t's rm left entries"
  got=$(sed -nE "s/${LINE}published=//p" "$RUN/jobs/$t.log")
  [ -n "$got" ] && [ "$got" = "$want" ] ||
    bad "job $t published '$got' from the export, want '$want'"
  trace_has "$t" "product-$p.iso"
  grep -qE "${LINE}ungranted-rc=[1-9][0-9]*\$" "$RUN/jobs/$t.log" ||
    bad "job $t published into a directory the hub grants another branch"
  trace_lacks "$b" vkt_
  trace_lacks "$t" vkt_
  # Check the distribution URL's form without logging the capability handle.
  grep -qE "${LINE}url-form=ok\$" "$RUN/jobs/$t.log" ||
    bad "job $t's capability URL is not the distribution listener's"
  trace_lacks "$t" vkc_
  SC_DETAIL="pipeline $p: a changed ISO uploads one or two chunks; read back, removed, published from its export, and lent by a URL on the distribution listener"
}

# pipeline_of_ref <sha> <ref> [timeout] returns the pipeline ID for this commit and ref.
# gl_pipeline_for returns the commit's newest pipeline across all refs.
pipeline_of_ref() {
  local sha=$1 ref=$2 id='' deadline=$(($(date +%s) + ${3:-120}))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    id=$(api GET "/projects/$GL_PROJECT_ID/pipelines?sha=$sha&ref=$ref" |
      jq -r '.[0].id // empty') || id=
    [ -n "$id" ] && {
      echo "$id"
      return
    }
    sleep 2
  done
  return 1
}

# The integration branch builds an ISO and an image. Only push-commits can share them, and only with
# the target branch of the hub's rule. It passes the share token as a push variable. It pushes with a
# temporary project access token, masked in the project and revoked after the scenario.
# Both branches are protected. The push starts the target's pipeline, which finds the ISO among its
# own files and publishes it to a directory that accepts only promoted content. This pipeline can
# neither change the ISO nor publish a copy of it there, even from an export. It runs a job in the
# image, and cannot build another image with the same name. A pipeline started by the API on the same
# branch receives neither the ISO nor the image.
sc_share() {
  local token id rc=0
  token=$(api POST "/projects/$GL_PROJECT_ID/access_tokens" -d "name=vk-e2e-share-$RUN_ID" \
    -d 'scopes[]=write_repository' -d access_level=40 \
    -d "expires_at=$(date -u -d '+2 days' +%F)") || {
    bad "creating the push token failed"
    return 1
  }
  id=$(jq -r .id <<<"$token")
  token=$(jq -r .token <<<"$token")
  api DELETE "/projects/$GL_PROJECT_ID/variables/E2E_PUSH_TOKEN" >/dev/null 2>&1 || true
  if api POST "/projects/$GL_PROJECT_ID/variables" -d key=E2E_PUSH_TOKEN \
    --data-urlencode "value=$token" -d masked=true >/dev/null; then
    share_and_push "$token" || rc=$?
  else
    bad "creating E2E_PUSH_TOKEN failed"
    rc=1
  fi
  api DELETE "/projects/$GL_PROJECT_ID/variables/E2E_PUSH_TOKEN" >/dev/null 2>&1 ||
    bad "removing E2E_PUSH_TOKEN failed"
  api DELETE "/projects/$GL_PROJECT_ID/access_tokens/$id" >/dev/null 2>&1 ||
    bad "revoking the push token failed"
  return "$rc"
}

# share_and_push <push token>: the scenario, with the token in E2E_PUSH_TOKEN.
share_and_push() {
  local token=$1 target=$SHARE_TARGET from dir base sha p t j p2 j2 share got want
  from="integration/$target/fix-$RUN_ID"
  dir=$(mktemp -d "$RUN/tree.XXXXXX")
  {
    ci_header
    cat <<'EOF'
stages: [build, push, publish]
build:
  stage: build
  rules:
    - if: $CI_COMMIT_BRANCH =~ /^integration\//
  script:
    - seq 1 400000 > product.iso
    - sha256sum product.iso | cut -d' ' -f1 > product.iso.sha256sum
    - vk-agent cp product.iso product.iso.sha256sum pipeline/out/
    - mkdir ctx && echo "shared-image-of-$CI_PIPELINE_ID" > ctx/marker.txt
    - printf 'FROM %s\nCOPY marker.txt /shared-marker.txt\n' "$E2E_JOB_IMAGE" > runner.Dockerfile
    - vk-agent build -f runner.Dockerfile --as pipeline/runner ctx
    - 'rc=0; why=$(vk-agent share pipeline/out/ 2>&1 > /dev/null) || rc=$?; echo "not-issuer-rc=$rc"'
    - 'case $why in *issuer*) echo "not-issuer-why=issuer" ;; esac'
push-commits:
  stage: push
  rules:
    - if: $CI_COMMIT_BRANCH =~ /^integration\//
  needs: [build]
  script:
    - remote="http://$CI_SERVER_HOST:$CI_SERVER_PORT/$CI_PROJECT_PATH.git"
    - auth=$(printf 'push:%s' "$E2E_PUSH_TOKEN" | base64 -w0)
    - 'rc=0; why=$(vk-agent share --to "$E2E_TARGET-other" pipeline/out/ 2>&1 > /dev/null) || rc=$?; echo "other-target-rc=$rc"'
    - 'case $why in *"not with"*) echo "other-target-why=target" ;; esac'
    - token=$(vk-agent share --to "$E2E_TARGET" pipeline/out/product.iso pipeline/out/product.iso.sha256sum pipeline/runner)
    - 'git -c safe.directory="$CI_PROJECT_DIR" -c http.extraHeader="Authorization: Basic $auth" push -q -o ci.variable="VK_SHARE_TOKEN=$token" "$remote" "HEAD:refs/heads/$E2E_TARGET"'
publish:
  stage: publish
  rules:
    - if: $CI_COMMIT_BRANCH == $E2E_TARGET && $VK_SHARE_TOKEN
  script:
    - vk-agent ls --json pipeline/out/
    - name="product-$CI_PIPELINE_ID.iso"
    - vk-agent artifact publish "product:ci-iso/$E2E_TARGET/" add "$name" pipeline/out/product.iso add "$name.sha256sum" pipeline/out/product.iso.sha256sum
    - vk-agent cp "product:ci-iso/$E2E_TARGET/$name" got.iso
    - vk-agent cp "product:ci-iso/$E2E_TARGET/$name.sha256sum" want
    - echo "got=$(sha256sum got.iso | cut -d' ' -f1)"
    - echo "want=$(cat want)"
    - vk-agent cp got.iso pipeline/mine/
    - 'rc=0; why=$(vk-agent cp want pipeline/out/product.iso 2>&1 > /dev/null) || rc=$?; echo "received-rc=$rc"'
    - 'case $why in *"is read-only"*) echo "received-why=received" ;; esac'
    - rc=0; vk-agent artifact publish "product:ci-iso/$E2E_TARGET/" add "rebuilt-$name" pipeline/mine/got.iso || rc=$?; echo "unpromoted-rc=$rc"
    - mine=$(vk-agent artifact seal pipeline/mine/)
    - 'rc=0; why=$(vk-agent artifact publish "product:ci-iso/$E2E_TARGET/" add "rebuilt-$name" "export:$mine/got.iso" 2>&1 > /dev/null) || rc=$?; echo "$why"; echo "own-export-rc=$rc"'
    - 'case $why in *"trusts this source"*) echo "own-export-why=trust" ;; esac'
run-shared:
  stage: publish
  rules:
    - if: $CI_COMMIT_BRANCH == $E2E_TARGET && $VK_SHARE_TOKEN
  variables:
    MICROVM_IMAGE: pipeline/runner
  script:
    - cat /shared-marker.txt
    - mkdir ctx && printf 'FROM %s\nRUN echo rebuild-ran\n' "$E2E_JOB_IMAGE" > runner.Dockerfile
    - 'rc=0; why=$(vk-agent build -f runner.Dockerfile --as pipeline/runner ctx 2>&1) || rc=$?; echo "$why"; echo "rebuild-rc=$rc"'
    - 'case $why in *rebuild-ran*) echo "rebuild-why=late" ;; *"shared pipeline/runner with this pipeline"*) echo "rebuild-why=received" ;; esac'
EOF
    printf 'variables:\n  E2E_TARGET: %s\n  E2E_JOB_IMAGE: %s\n' "$target" "$JOB_IMAGE"
  } >"$dir/.gitlab-ci.yml"
  # Remove protection so the force-push can replace the previous run's branch.
  api DELETE "/projects/$GL_PROJECT_ID/protected_branches/$target" >/dev/null 2>&1 || true
  printf 'e2e-marker-share-%s-base\n' "$RUN_ID" >"$dir/e2e.txt"
  base=$(gl_push "$target" "$dir") || {
    bad "git push of $target failed"
    return 1
  }
  api POST "/projects/$GL_PROJECT_ID/protected_branches" -d "name=$target" \
    -d push_access_level=40 -d merge_access_level=40 >/dev/null || {
    bad "protecting $target failed"
    return 1
  }
  # The integration branch must be protected too. It holds one commit on the target's head.
  api DELETE "/projects/$GL_PROJECT_ID/protected_branches/integration%2F$target%2F%2A" \
    >/dev/null 2>&1 || true
  api POST "/projects/$GL_PROJECT_ID/protected_branches" --data-urlencode \
    "name=integration/$target/*" -d push_access_level=40 -d merge_access_level=40 >/dev/null || {
    bad "protecting the integration branches of $target failed"
    return 1
  }
  printf 'e2e-marker-share-%s\n' "$RUN_ID" >"$dir/e2e.txt"
  sha=$(gl_push "$from" "$dir") || {
    bad "git push of $from failed"
    return 1
  }
  rm -rf "$dir"
  p=$(pipeline_of_ref "$sha" "$from") || {
    bad "no pipeline for $from ($sha)"
    return 1
  }
  wait_pipeline "$p" success || return 1
  j=$(job "$p" build)
  grep -qE "${LINE}not-issuer-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" ||
    bad "job $j, which the rule does not name as issuer, shared files"
  grep -qE "${LINE}not-issuer-why=issuer\$" "$RUN/jobs/$j.log" ||
    bad "job $j was refused, but not because the rule does not name it as issuer"
  j=$(job "$p" push-commits)
  grep -qE "${LINE}other-target-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" &&
    grep -qE "${LINE}other-target-why=target\$" "$RUN/jobs/$j.log" ||
    bad "job $j was not refused when sharing with a branch the rule does not name"
  trace_lacks "$j" vks_ vksi_ vkc_ vkt_ "$token" "$(printf 'push:%s' "$token" | base64 -w0)"
  t=$(pipeline_of_ref "$sha" "$target") || {
    bad "the push to $target started no pipeline ($sha)"
    return 1
  }
  [ "$(gl_pipeline "$t" | jq -r .before_sha)" = "$base" ] ||
    bad "pipeline $t did not start from $base"
  wait_pipeline "$t" success || return 1
  j=$(job "$t" publish)
  got=$(sed -nE "s/${LINE}got=//p" "$RUN/jobs/$j.log")
  want=$(sed -nE "s/${LINE}want=//p" "$RUN/jobs/$j.log")
  [ -n "$got" ] && [ "$got" = "$want" ] || bad "job $j published '$got', want '$want'"
  grep -qE "${LINE}received-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" &&
    grep -qE "${LINE}received-why=received\$" "$RUN/jobs/$j.log" ||
    bad "job $j was not refused when changing a file its pipeline received"
  grep -qE "${LINE}unpromoted-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" ||
    bad "job $j published what its own pipeline built where only promoted content goes"
  grep -qE "${LINE}own-export-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" &&
    grep -qE "${LINE}own-export-why=trust\$" "$RUN/jobs/$j.log" ||
    bad "job $j was not refused its own pipeline's export where only promoted content goes"
  trace_lacks "$j" vks_ vksi_ vkc_ vkt_
  j=$(job "$t" run-shared)
  grep -qE "${LINE}shared-image-of-$p\$" "$RUN/jobs/$j.log" ||
    bad "job $j did not run the image that pipeline $p built"
  # The node refuses the name before it builds. The registry would refuse the push after the build.
  grep -qE "${LINE}rebuild-rc=[1-9][0-9]*\$" "$RUN/jobs/$j.log" &&
    grep -qE "${LINE}rebuild-why=received\$" "$RUN/jobs/$j.log" ||
    bad "job $j was not refused, before the build, the name of an image its pipeline received"
  trace_lacks "$j" vks_ vksi_ vkc_ vkt_
  # Present the same token in a pipeline started by the API at the same commit.
  share=$(api GET "/projects/$GL_PROJECT_ID/pipelines/$t/variables" |
    jq -r '[.[] | select(.key == "VK_SHARE_TOKEN")][0].value // empty')
  case $share in
    vksi_*) ;;
    *)
      bad "pipeline $t carries no token in VK_SHARE_TOKEN"
      return 1
      ;;
  esac
  p2=$(api POST "/projects/$GL_PROJECT_ID/pipeline" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg ref "$target" --arg share "$share" \
      '{ref: $ref, variables: [{key: "VK_SHARE_TOKEN", value: $share}]}')" |
    jq -r .id) || {
    bad "creating a second pipeline of $target failed"
    return 1
  }
  wait_pipeline "$p2" failed || return 1
  j2=$(job "$p2" publish)
  trace_has "$j2" "only the pipeline started by a push to"
  trace_lacks "$j2" vks_ vksi_ vkc_ vkt_
  j2=$(job "$p2" run-shared)
  trace_has "$j2" "image pipeline/runner is not in this pipeline"
  SC_DETAIL="pipeline $p shared its build with $target: pipeline $t published it and ran its image, pipeline $p2 was refused"
}

# A job shares a file and an image with the child pipeline, and lets it write to `qa/`. The trigger
# job passes the token. The child pipeline reads the file, runs the image, and writes to and lists
# `parent/qa/`. It cannot change the file or use any other path of the parent. A forged token is
# refused, and so is the real token in the pipeline that shared. The parent reads the report. Then
# the trigger job is retried and starts another child pipeline with the same token: the parent reads
# the report of that pipeline.
sc_child_pipeline_artifacts() {
  local p c d r k files want b c2 k2 deadline
  files=$(mktemp -d "$RUN/files.XXXXXX")
  {
    ci_header
    cat <<'EOF'
report:
  script:
    - echo "child-space=$VK_ARTIFACTS"
    - vk-agent cp pipeline/out/build.log .
    - echo "read=$(cat build.log)"
    - echo "passed in $CI_PIPELINE_ID" > report.txt
    - vk-agent cp report.txt parent/qa/
    - vk-agent ls parent/qa/
    - rc=0; vk-agent cp report.txt pipeline/out/build.log || rc=$?; echo "change-rc=$rc"
    - rc=0; vk-agent cp report.txt parent/out/ || rc=$?; echo "write-outside-rc=$rc"
    - rc=0; vk-agent cp parent/out/build.log . || rc=$?; echo "read-outside-rc=$rc"
    - forged="${VK_SHARE_TOKEN%????????}00000000"
    - rc=0; VK_SHARE_TOKEN=$forged vk-agent ls parent/qa/ || rc=$?; echo "forged-rc=$rc"
    - rc=0; VK_SHARE_TOKEN= vk-agent ls parent/qa/ || rc=$?; echo "none-rc=$rc"
run-shared:
  variables:
    MICROVM_IMAGE: pipeline/runner
  script: [cat /shared-marker.txt]
EOF
  } >"$files/child.yml"
  p=$({
    ci_header
    cat <<'EOF'
stages: [build, qa, check]
share:
  stage: build
  script:
    - echo "built in $CI_PIPELINE_ID" > build.log
    - vk-agent cp build.log pipeline/out/
    - mkdir ctx && echo "shared-image-of-$CI_PIPELINE_ID" > ctx/marker.txt
    - printf 'FROM %s\nCOPY marker.txt /shared-marker.txt\n' "$E2E_JOB_IMAGE" > runner.Dockerfile
    - vk-agent build -f runner.Dockerfile --as pipeline/runner ctx
    - token=$(vk-agent share --to child --write pipeline/qa/ pipeline/out/ pipeline/runner)
    - echo "E2E_CHILD_TOKEN=$token" > share.env
    - rc=0; VK_SHARE_TOKEN=$token vk-agent ls parent/qa/ || rc=$?; echo "own-rc=$rc"
    - grep -q '^E2E_CHILD_TOKEN=vk[s]ci_' share.env
  artifacts:
    reports:
      dotenv: share.env
qa:
  stage: qa
  needs: [share]
  variables:
    VK_SHARE_TOKEN: $E2E_CHILD_TOKEN
  trigger:
    include: child.yml
    strategy: depend
check:
  stage: check
  script:
    - vk-agent ls pipeline/qa/
    - vk-agent cp pipeline/qa/report.txt .
    - echo "report=$(cat report.txt)"
EOF
    printf 'variables:\n  E2E_JOB_IMAGE: %s\n' "$JOB_IMAGE"
  } | PUSH_FILES=$files push_scenario child_pipeline_artifacts) || return 1
  rm -rf "$files"
  wait_pipeline "$p" success || return 1
  c=$(api GET "/projects/$GL_PROJECT_ID/pipelines/$p/bridges" |
    jq -r '[.[] | select(.name == "qa")][0].downstream_pipeline.id // empty')
  [ -n "$c" ] && [ "$c" != "$p" ] || {
    bad "pipeline $p's bridge qa names no child pipeline"
    return 1
  }
  d=$(job "$p" share)
  k=$(job "$p" check)
  r=$(job "$c" report)
  keep_job "$r"
  grep -qE "${LINE}child-space=space/[0-9a-f]+/$GL_PROJECT_ID/$c\$" "$RUN/jobs/$r.log" ||
    bad "job $r, of the child pipeline $c, was not told that pipeline's own space"
  trace_has "$r" report.txt
  for want in "read=built in $p" "change-rc=[1-9][0-9]*" "write-outside-rc=[1-9][0-9]*" \
    "read-outside-rc=[1-9][0-9]*" "forged-rc=[1-9][0-9]*" "none-rc=[1-9][0-9]*"; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$r.log" || bad "job $r's trace lacks a line '$want'"
  done
  grep -qE "${LINE}report=passed in $c\$" "$RUN/jobs/$k.log" ||
    bad "job $k did not read, in its pipeline's space, what the child pipeline $c wrote"
  grep -qE "${LINE}own-rc=[1-9][0-9]*\$" "$RUN/jobs/$d.log" ||
    bad "job $d, of the pipeline that shared, received its own share"
  trace_lacks "$d" vksc_ vksci_ vkt_
  trace_lacks "$r" vksc_ vksci_ vkt_
  r=$(job "$c" run-shared)
  keep_job "$r"
  grep -qE "${LINE}shared-image-of-$p\$" "$RUN/jobs/$r.log" ||
    bad "job $r, of the child pipeline $c, did not run its parent's image"
  # Retry the trigger job: the child pipeline it starts receives the same share.
  b=$(api GET "/projects/$GL_PROJECT_ID/pipelines/$p/bridges" |
    jq -r '[.[] | select(.name == "qa")] | max_by(.id).id // empty')
  api POST "/projects/$GL_PROJECT_ID/jobs/$b/retry" >/dev/null || {
    bad "pipeline $p's bridge $b was not retried"
    keep_job "$b"
    return 1
  }
  deadline=$(($(date +%s) + 120))
  until c2=$(api GET "/projects/$GL_PROJECT_ID/pipelines/$p/bridges" |
    jq -r --argjson c "$c" '[.[] | select(.name == "qa") | .downstream_pipeline.id // empty
      | select(. != $c)] | max // empty') && [ -n "$c2" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || {
      bad "pipeline $p's retried bridge triggered no second child pipeline"
      keep_pipeline "$p"
      return 1
    }
    sleep 2
  done
  wait_pipeline "$c2" success || return 1
  wait_pipeline "$p" success || return 1
  # `check` again, unless GitLab ran it again after the bridge.
  k2=$(gl_pipeline_jobs "$p" | jq -r '[.[] | select(.name == "check")] | max_by(.id).id')
  if [ "$k2" = "$k" ]; then
    k2=$(api POST "/projects/$GL_PROJECT_ID/jobs/$k/retry" | jq -r .id) || {
      bad "job $k was not retried"
      keep_job "$k"
      return 1
    }
    gl_wait_job_state "$k2" 600 success failed canceled || bad "job $k2 did not end"
  fi
  keep_job "$k2"
  grep -qE "${LINE}report=passed in $c2\$" "$RUN/jobs/$k2.log" ||
    bad "job $k2 did not read what the retried bridge's child pipeline $c2 wrote"
  SC_DETAIL="pipeline $p: its children $c and $c2 read what it shared, and wrote only to the path it chose"
}

# A job builds an image from a context it made (`vk-agent build`) and later jobs of its
# pipeline boot it, by the full reference passed on as a dotenv variable and as
# pipeline/<name>. Refused: a second build of the name in the job, a symlink in a
# context, a symlinked Dockerfile, a reference written straight into the pipeline namespace,
# and the image from another pipeline by either form.
sc_pipeline_build() {
  local p1 p2 b j ref want
  p1=$({
    ci_header
    cat <<EOF
stages: [build, test]
build:
  stage: build
  script:
    - mkdir -p ctx bad
    - echo "pipeline-marker-\$CI_PIPELINE_ID" > ctx/marker.txt
    - printf 'FROM %s\nCOPY marker.txt /pipeline-marker.txt\n' "$JOB_IMAGE" > runner.Dockerfile
    - ref=\$(vk-agent build -f runner.Dockerfile --as pipeline/runner ctx)
    - echo "built=\$ref"
    - echo "RUNNER_IMAGE=\$ref" > build.env
    - rc=0; vk-agent build -f runner.Dockerfile --as runner ctx || rc=\$?; echo "again-rc=\$rc"
    - echo x > bad/file && ln -s file bad/link
    - rc=0; vk-agent build -f runner.Dockerfile --as bad bad || rc=\$?; echo "symlink-rc=\$rc"
    - ln -s runner.Dockerfile link.Dockerfile
    - rc=0; vk-agent build -f link.Dockerfile --as linked ctx || rc=\$?; echo "link-rc=\$rc"
  artifacts:
    reports:
      dotenv: build.env
use:
  stage: test
  needs: [build]
  variables:
    MICROVM_IMAGE: \$RUNNER_IMAGE
  script: [cat /pipeline-marker.txt]
use-current:
  stage: test
  needs: [build]
  variables:
    MICROVM_IMAGE: pipeline/runner
  script: [cat /pipeline-marker.txt]
direct:
  stage: build
  variables:
    MICROVM_IMAGE: 127.0.0.1:$REG_PORT/ci-pipeline/e2e/$GL_PROJECT_ID/1/images/runner:current
  script: [echo never-marker]
  allow_failure: true
EOF
  } | push_scenario pipeline_build) || return 1
  wait_pipeline "$p1" success || return 1
  b=$(job "$p1" build)
  ref=$(grep -oE "${LINE}built=pipeline/runner:job-$b@sha256:[0-9a-f]{64}\$" \
    "$RUN/jobs/$b.log" | sed 's/.*built=//')
  [ -n "$ref" ] || bad "job $b's trace lacks a line 'built=pipeline/runner:job-$b@sha256:…'"
  for want in "again-rc=2" "symlink-rc=[1-9][0-9]*" "link-rc=[1-9][0-9]*"; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$b.log" || bad "job $b's trace lacks a line '$want'"
  done
  trace_has "$b" "a job publishes a name once" "bad/link: a symlink" \
    "link.Dockerfile (a symlink is not sent"
  for j in "$(job "$p1" use)" "$(job "$p1" use-current)"; do
    job_field_is "$j" .status success
    grep -qE "${LINE}pipeline-marker-$p1\$" "$RUN/jobs/$j.log" ||
      bad "job $j's trace lacks a line 'pipeline-marker-$p1'"
  done
  j=$(job "$p1" direct)
  job_field_is "$j" .status failed
  trace_has "$j" "is in the pipeline namespace (ci-pipeline/)"
  trace_lacks "$j" never-marker
  [ -n "$ref" ] || return 1

  p2=$({
    ci_header
    cat <<EOF
full:
  variables:
    MICROVM_IMAGE: "$ref"
  script: [echo never-marker]
current:
  variables:
    MICROVM_IMAGE: pipeline/runner
  script: [echo never-marker]
EOF
  } | push_scenario pipeline_build -second) || return 1
  wait_pipeline "$p2" failed || return 1
  j=$(job "$p2" full)
  job_field_is "$j" .status failed
  trace_has "$j" "image $ref is not in this pipeline" "rerun job $b"
  trace_lacks "$j" never-marker
  j=$(job "$p2" current)
  job_field_is "$j" .status failed
  trace_has "$j" "image pipeline/runner is not in this pipeline"
  trace_lacks "$j" never-marker
  SC_DETAIL="built in $p1 ($ref), refused in $p2"
}

# A job builds a `FROM iso:` service, changes it, captures it (`vk-agent snapshot`) and goes on
# without it; a later job of the pipeline starts the service from pipeline/box and finds the
# change. Refused: a second capture of the service, one of the job's container service, which
# keeps running, and the capture from another pipeline. The system installed is
# E2E_CAPTURE_DIR's: a directory whose Dockerfile makes a Linux guest with `FROM iso:`.
sc_pipeline_capture() {
  local p1 p2 b j ref want files
  files=$(mktemp -d "$RUN/capture.XXXXXX")
  mkdir "$files/ci"
  cp -R "$E2E_CAPTURE_DIR" "$files/box"
  cat >"$files/ci/make.compose.yaml" <<EOF
services:
  job: { image: "$JOB_IMAGE" }
  web: { image: "$SERVICE_IMAGE" }
  box:
    build: ../box
    x-virtkit: { cpus: 2, mem: 4G }
EOF
  cat >"$files/ci/use.compose.yaml" <<EOF
services:
  job: { image: "$JOB_IMAGE" }
  box:
    image: pipeline/box
    x-virtkit: { cpus: 2, mem: 4G }
EOF
  p1=$({
    ci_header
    cat <<EOF
stages: [build, test]
capture:
  stage: build
  variables:
    MICROVM_IMAGE: compose:ci/make.compose.yaml#job
  script:
    - vk-agent exec --service box -- sh -c "echo capture-marker-\$CI_PIPELINE_ID > /etc/vk-e2e-marker"
    - rc=0; vk-agent snapshot web --offline --as web || rc=\$?; echo "web-rc=\$rc"
    - wget -qO /tmp/page http://web/ && echo web-still-runs
    - ref=\$(vk-agent snapshot box --offline --as pipeline/box)
    - echo "captured=\$ref"
    - rc=0; vk-agent snapshot box --offline --as again || rc=\$?; echo "again-rc=\$rc"
    - sleep 5; echo job-goes-on
use:
  stage: test
  variables:
    MICROVM_IMAGE: compose:ci/use.compose.yaml#job
  script:
    - vk-agent exec --service box -- cat /etc/vk-e2e-marker
EOF
  } | PUSH_FILES=$files push_scenario pipeline_capture) || return 1
  wait_pipeline "$p1" success 3600 || return 1
  b=$(job "$p1" capture)
  ref=$(grep -oE "${LINE}captured=pipeline/box:job-$b@sha256:[0-9a-f]{64}\$" \
    "$RUN/jobs/$b.log" | sed 's/.*captured=//')
  [ -n "$ref" ] || bad "job $b's trace lacks a line 'captured=pipeline/box:job-$b@sha256:…'"
  for want in web-rc=2 web-still-runs again-rc=2 job-goes-on; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$b.log" || bad "job $b's trace lacks a line '$want'"
  done
  j=$(job "$p1" use)
  grep -qE "${LINE}capture-marker-$p1\$" "$RUN/jobs/$j.log" ||
    bad "job $j's trace lacks a line 'capture-marker-$p1'"

  p2=$({
    ci_header
    cat <<EOF
other:
  variables:
    MICROVM_IMAGE: compose:ci/use.compose.yaml#job
  script: [echo never-marker]
EOF
  } | PUSH_FILES=$files push_scenario pipeline_capture -second) || return 1
  wait_pipeline "$p2" failed || return 1
  j=$(job "$p2" other)
  trace_has "$j" "image pipeline/box is not in this pipeline"
  trace_lacks "$j" never-marker
  SC_DETAIL="captured in $p1 ($ref), refused in $p2"
}

# A job uploads an ISO to its pipeline's files, and a later job installs its service from it, with
# `FROM iso:pipeline/iso/box.iso`. The first job downloads the ISO from the URL in E2E_CAPTURE_DIR's
# Dockerfile, then appends a line to it, so that its digest is not one the node approves. In a
# second pipeline, which does not have the file, the job fails.
sc_pipeline_iso() {
  local p1 p2 j files url sha256
  files=$(mktemp -d "$RUN/iso.XXXXXX")
  mkdir "$files/ci"
  cp -R "$E2E_CAPTURE_DIR" "$files/box"
  read -r url sha256 < <(sed -nE 's/^FROM iso:(https?:[^@ ]+)@sha256:([0-9a-f]{64}).*/\1 \2/p' \
    "$files/box/Dockerfile") || {
    bad "E2E_CAPTURE_DIR's Dockerfile must name its ISO by URL: FROM iso:https://…@sha256:…"
    return 1
  }
  sed -i -E 's|^FROM iso:[^ ]+|FROM iso:pipeline/iso/box.iso|' "$files/box/Dockerfile"
  cat >"$files/ci/box.compose.yaml" <<EOF
services:
  job: { image: "$JOB_IMAGE" }
  box:
    build: ../box
    x-virtkit: { cpus: 2, mem: 4G }
EOF
  p1=$({
    ci_header
    cat <<EOF
stages: [build, test]
medium:
  stage: build
  # The ISO is stored in the project directory, which can use 80% of the job's memory.
  variables:
    MICROVM_MEM: 3G
  script:
    - wget -q -O box.iso "$url"
    - echo "$sha256  box.iso" | sha256sum -c -
    - echo "vk-e2e" >> box.iso
    - vk-agent cp box.iso pipeline/iso/
install:
  stage: test
  variables:
    MICROVM_IMAGE: compose:ci/box.compose.yaml#job
  script:
    - vk-agent exec --service box -- sh -c "echo installed-marker-\$CI_PIPELINE_ID"
EOF
  } | PUSH_FILES=$files push_scenario pipeline_iso) || return 1
  wait_pipeline "$p1" success 5400 || return 1
  j=$(job "$p1" install)
  grep -qE "${LINE}installed-marker-$p1\$" "$RUN/jobs/$j.log" ||
    bad "job $j's trace lacks a line 'installed-marker-$p1'"

  p2=$({
    ci_header
    cat <<EOF
other:
  variables:
    MICROVM_IMAGE: compose:ci/box.compose.yaml#job
  script: [echo never-marker]
EOF
  } | PUSH_FILES=$files push_scenario pipeline_iso -second) || return 1
  wait_pipeline "$p2" failed || return 1
  j=$(job "$p2" other)
  trace_has "$j" "pipeline/iso/box.iso: no such file in this pipeline"
  trace_lacks "$j" never-marker
  SC_DETAIL="installed from the ISO of $p1, refused in $p2"
}

# A job's builds are cached per project, protection and scope: a second pipeline of a branch
# boots the layer the first built (`vk-agent build`), and a branch the ci-build namespace
# isolates builds its own, though the Dockerfile is the same. The RUN step writes a random
# stamp, which a later job of the pipeline prints: one stamp is one build. With one node, the
# reuse may come from its local tier; each build job also checks that its scope's build-cache
# in the registry holds a tag, and that its token reads and locks its own scope but not the
# other. The hub's ci-build namespace stays replaced for the rest of the run; it keeps the
# path, so every other branch's jobs still build in scope `all`.
sc_build_cache() {
  local files ci p1 p2 p3 b1 b3 s1 s2 s3 p want shared iso
  shared="ci-build/e2e/$GL_PROJECT_ID/unprotected/all"
  iso="ci-build/e2e/$GL_PROJECT_ID/unprotected/ref-e2e-build-cache-iso-$(
    printf 'branch:e2e/build_cache_iso' | sha256sum | cut -c1-32
  )"
  hub namespaces add "$REG_ID" ci-build \
    --path 'ci-build/{gitlab}/{project_id}/{protection}/{scope}' \
    --retention-days 14 --isolate e2e/build_cache_iso --grant 'rwl:own project' \
    >>"$LOGS/hub-cli.log" 2>&1 || {
    bad "vk-hub namespaces add ci-build --isolate failed (see $LOGS/hub-cli.log)"
    return 1
  }
  files=$(mktemp -d "$RUN/files.XXXXXX")
  mkdir "$files/ctx"
  printf 'FROM %s\nRUN head -c 8 /dev/urandom | od -An -tx1 | tr -d " \\n" > /build-stamp\n' \
    "$JOB_IMAGE" >"$files/stamp.Dockerfile"
  touch "$files/ctx/.keep"
  # Each build job probes both scopes: its HTTP status reading and locking each scope's
  # build-cache, and whether that repository holds a tag (the layers its build pushed).
  ci=$({
    ci_header
    cat <<EOF
stages: [build, test]
build:
  stage: build
  script:
    - vk-agent build -f stamp.Dockerfile --as stamp ctx
    - code() { wget -S -q -O /dev/null "\$@" 2>&1 | awk '/^ *HTTP\//{c=\$2} END{print c}'; }
    - tagged() { wget -q -O - "\$VK_REGISTRY/v2/\$1/build-cache/tags/list" 2>/dev/null | grep -c '"tags":\["'; }
    - echo "read-shared=\$(code "\$VK_REGISTRY/v2/$shared/build-cache/tags/list")"
    - echo "lock-shared=\$(code --post-data= "\$VK_REGISTRY/lock/acquire?name=$shared/build-cache:k&ttl=30&wait=0")"
    - echo "tagged-shared=\$(tagged $shared)"
    - echo "read-iso=\$(code "\$VK_REGISTRY/v2/$iso/build-cache/tags/list")"
    - echo "lock-iso=\$(code --post-data= "\$VK_REGISTRY/lock/acquire?name=$iso/build-cache:k&ttl=30&wait=0")"
    - echo "tagged-iso=\$(tagged $iso)"
use:
  stage: test
  needs: [build]
  variables:
    MICROVM_IMAGE: pipeline/stamp
  script:
    - echo "stamp=\$(cat /build-stamp)"
EOF
  })
  p1=$(PUSH_FILES=$files push_scenario build_cache <<<"$ci") || return 1
  wait_pipeline "$p1" success || return 1
  p2=$(PUSH_FILES=$files push_scenario build_cache -second <<<"$ci") || return 1
  wait_pipeline "$p2" success || return 1
  p3=$(PUSH_FILES=$files push_scenario build_cache_iso <<<"$ci") || return 1
  wait_pipeline "$p3" success || return 1
  rm -rf "$files"
  s1=$(grep -oE "${LINE}stamp=[0-9a-f]{16}\$" "$RUN/jobs/$(job "$p1" use).log" | sed 's/.*=//')
  s2=$(grep -oE "${LINE}stamp=[0-9a-f]{16}\$" "$RUN/jobs/$(job "$p2" use).log" | sed 's/.*=//')
  s3=$(grep -oE "${LINE}stamp=[0-9a-f]{16}\$" "$RUN/jobs/$(job "$p3" use).log" | sed 's/.*=//')
  if [ -z "$s1" ] || [ -z "$s2" ] || [ -z "$s3" ]; then
    bad "a use job's trace lacks its 'stamp=' line ($s1/$s2/$s3)"
    return 1
  fi
  [ "$s1" = "$s2" ] || bad "pipeline $p2 built again ($s2) instead of taking $p1's build ($s1)"
  [ "$s3" != "$s1" ] || bad "the isolated branch took the shared scope's build ($s3)"
  b1=$(job "$p1" build)
  b3=$(job "$p3" build)
  for want in read-shared=200 lock-shared=200 tagged-shared=1 read-iso=403 lock-iso=403; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$b1.log" || bad "job $b1's trace lacks a line '$want'"
  done
  for want in read-shared=403 lock-shared=403 read-iso=200 lock-iso=200 tagged-iso=1; do
    grep -qE "${LINE}${want}\$" "$RUN/jobs/$b3.log" || bad "job $b3's trace lacks a line '$want'"
  done
  for p in "$b1" "$b3"; do
    trace_lacks "$p" "building with no build cache" "not cached"
  done
  SC_DETAIL="built once for $p1 and $p2 ($s1), apart for the isolated branch ($s3)"
}

sc_services() {
  local p j
  p=$({
    ci_header
    cat <<EOF
with-service:
  services:
    - name: $SERVICE_IMAGE
      alias: web
  script:
    - for i in \$(seq 1 30); do wget -qO /tmp/page http://web/ && break; sleep 2; done
    - grep -i "welcome to nginx" /tmp/page && echo service-reached
EOF
  } | push_scenario services) || return 1
  wait_pipeline "$p" success || return 1
  j=$(job "$p" with-service)
  trace_has "$j" service-reached
  SC_DETAIL="nginx as web"
}

sc_timeout() {
  local p j
  p=$({
    ci_header
    cat <<'EOF'
times-out:
  timeout: 1m
  script: [echo timeout-start, sleep 600, echo never-marker]
EOF
  } | push_scenario timeout) || return 1
  wait_pipeline "$p" failed 600 || return 1
  j=$(job "$p" times-out)
  job_field_is "$j" .failure_reason job_execution_timeout
  trace_has "$j" timeout-start
  trace_lacks "$j" never-marker
  local d
  d=$(jq -r '.duration | floor' "$RUN/jobs/$j.json")
  [ "$d" -ge 55 ] && [ "$d" -lt 240 ] || bad "job $j took ${d}s for a 1m timeout"
  SC_DETAIL="ended after ${d}s"
}

sc_cancel() {
  local p j
  p=$({
    ci_header
    cat <<'EOF'
canceled:
  script: [echo cancel-start, sleep 600, echo never-marker]
  after_script: ['echo "after-cancel status=$CI_JOB_STATUS"']
EOF
  } | push_scenario cancel) || return 1
  j=$(job "$p" canceled)
  wait_for 600 eval "gl_trace $j 2>/dev/null | grep -E '${LINE}cancel-start' >/dev/null" || {
    bad "job $j never printed cancel-start"
    keep_job "$j"
    return 1
  }
  local t0
  t0=$(date +%s)
  api POST "/projects/$GL_PROJECT_ID/jobs/$j/cancel" >/dev/null || bad "cancel request failed"
  gl_wait_job_state "$j" 120 canceled || bad "job $j not canceled 120s after the request"
  local took=$(($(date +%s) - t0))
  wait_pipeline "$p" canceled 60
  trace_lacks "$j" never-marker
  SC_DETAIL="canceled in ${took}s"
}

# Runs alone: it restarts vk-gitlab under the job.
sc_restart() {
  local p j
  p=$({
    ci_header
    cat <<'EOF'
survives:
  script: [echo restart-start, sleep 45, echo restart-done]
EOF
  } | push_scenario restart) || return 1
  j=$(job "$p" survives)
  wait_for 600 eval "gl_trace $j 2>/dev/null | grep -E '${LINE}restart-start' >/dev/null" || {
    bad "job $j never printed restart-start"
    keep_job "$j"
    return 1
  }
  log "  restart: killing vk-gitlab (SIGKILL) under job $j"
  stop_bg vk-gitlab KILL 5
  sleep 5
  vk_gitlab_up
  wait_pipeline "$p" success 600 || return 1
  trace_has "$j" restart-done "Job succeeded"
  local n
  n=$(grep -cE "${LINE}restart-start" "$RUN/jobs/$j.log")
  [ "$n" = 1 ] || bad "restart-start appears $n times in job $j's trace"
  SC_DETAIL="resumed after SIGKILL"
}
