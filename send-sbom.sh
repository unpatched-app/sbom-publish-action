#!/usr/bin/env bash
# Scans an image or a folder and sends the SBOM to Unpatched. Fails when Unpatched cannot process it.
#
#   UNPATCHED_TOKEN=... send-sbom.sh <image> <artifact> <track> <version> <commit> [lockfile...]
#   UNPATCHED_TOKEN=... send-sbom.sh dir:<folder> <artifact> <track> <version> <commit>
#
# Lockfiles are for packages that leave no trace in the image, such as those of a compiled frontend.
# Only needs Docker, curl and jq, so pipelines outside GitHub can use it too.
set -euo pipefail

image=$1 artifact=$2 track=$3 version=$4 commit=$5
lockfiles=("${@:6}")
url=${UNPATCHED_URL:-https://unpatched.app}
url=${url%/}
# The digest makes sure that nobody can replace this version by something else.
syft=anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
folder=$(mktemp -d)
copy=
clean_up() {
  rm -rf "$folder"
  if [[ $copy ]]; then docker image rm --force "$copy" > /dev/null 2>&1 || true; fi
}
trap clean_up EXIT

# Leaving out the file entries keeps the SBOM small.
run=(docker run --rm --env SYFT_FILE_METADATA_SELECTION=none --env SYFT_CHECK_FOR_APP_UPDATE=false)
options=()
if [[ $image == dir:* ]]; then
  source=lockfile
  if [[ ! -d ${image#dir:} ]]; then
    echo "There is no folder ${image#dir:}" >&2
    exit 1
  fi
  path=$(cd "${image#dir:}" && pwd)
  scanned=dir:/source
  # Syft can only read the folder, and has no network.
  run+=(--network none --mount "type=bind,source=$path,target=/source,readonly")
  # Dependencies can bring lockfiles of their own, which say nothing about this application.
  options=(--source-name "$artifact" --exclude '**/vendor/**')
  # A lockfile tells production packages from development packages, so node_modules is second best.
  lockfile=$(find "$path" \( -name node_modules -o -name vendor \) -prune -o -type f \
    \( -name package-lock.json -o -name pnpm-lock.yaml -o -name yarn.lock \) -print -quit)
  if [[ ! $lockfile ]]; then
    options+=(--select-catalogers +javascript-package-cataloger)
  fi
else
  source=image
  scanned=$image
  run+=(--volume /var/run/docker.sock:/var/run/docker.sock)
  # Pulls with the login of the pipeline, which Syft does not have.
  docker image inspect "$image" > /dev/null 2>&1 || docker pull --quiet "$image"
fi

if [[ $source == image ]] && (( ${#lockfiles[@]} )); then
  # Scans a temporary copy of the image that also has the lockfiles. The image itself stays as it is.
  mkdir "$folder/context"
  for lockfile in "${lockfiles[@]}"; do
    if [[ ! -f $lockfile ]]; then
      echo "There is no lockfile $lockfile" >&2
      exit 1
    fi
    # Keeps the folders, because two lockfiles can have the same name.
    cp --parents "$lockfile" "$folder/context"
  done
  copy=unpatched-scan:$(basename "$folder" | tr -dc '[:alnum:]' | tr '[:upper:]' '[:lower:]')
  printf 'FROM %s\nCOPY . /unpatched-lockfiles/\n' "$image" > "$folder/Dockerfile"
  docker build --quiet --file "$folder/Dockerfile" --tag "$copy" "$folder/context" > /dev/null
  scanned=$copy
  # Syft ignores lockfiles in an image by default.
  options=(--select-catalogers +javascript-lock-cataloger)
fi

if [[ $source == image ]]; then scanned=docker:$scanned; fi
"${run[@]}" "$syft" "$scanned" "${options[@]}" --output cyclonedx-json > "$folder/sbom.json"
count=$(jq '.components | length' "$folder/sbom.json")
echo "Found $count components in $image"
# An empty list would look like an application without problems.
if [[ $source == lockfile && $count == 0 ]]; then
  echo 'There are no packages in this folder. Does it have a lockfile, and is the code checked out?' >&2
  exit 1
fi

# Reads the token from a file, so it is not in the list of processes.
printf 'Authorization: Bearer %s\n' "$UNPATCHED_TOKEN" > "$folder/headers"

query=$(jq -rn --arg source "$source" --arg artifact "$artifact" --arg track "$track" --arg version "$version" --arg commit "$commit" \
  '$ARGS.named | to_entries | map("\(.key)=\(.value | @uri)") | join("&")')
# Checks the status here, because some versions of curl succeed after a refusal when they may retry.
request() {
  local status
  status=$(curl --silent --show-error --retry 3 --header @"$folder/headers" \
    --output "$folder/answer.json" --write-out '%{http_code}' "$@")
  if [[ $status != 2* ]]; then
    echo "Unpatched answered $status: $(cat "$folder/answer.json")" >&2
    exit 1
  fi
}

request --max-time 120 --header 'Content-Type: application/vnd.cyclonedx+json' \
  --data-binary @"$folder/sbom.json" "$url/api/v1/sboms?$query"
status_url=$url$(jq -r .statusUrl "$folder/answer.json")

for _ in $(seq 30); do
  request --max-time 30 "$status_url"
  case $(jq -r .state "$folder/answer.json") in
    processed) echo "Processed: $(jq .components "$folder/answer.json") packages"; exit 0 ;;
    failed) echo "Failed: $(jq -r .error "$folder/answer.json")" >&2; exit 1 ;;
  esac
  sleep 5
done
echo 'Unpatched received the SBOM, but has not processed it after 150 seconds.' >&2
exit 1
