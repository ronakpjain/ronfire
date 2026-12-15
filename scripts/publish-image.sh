#!/bin/sh
# Build the public ronfire image from the standard Dockerfile and push it.
set -eu

usage() {
  cat <<'EOF'
usage: scripts/publish-image.sh [--repo OWNER/NAME] [--no-latest] [--build-only] [--cleanup]

Requires a clean checkout whose HEAD is tagged vX.Y.Z and a logged-in Docker
CLI. Builds the standard image without private plugins, pushes vX.Y.Z and
:latest, and verifies the pushed digest. --build-only skips the push;
--cleanup removes the local tags after a successful push.
EOF
}

repo=ironic06/ronfire
latest=1
build_only=0
cleanup=0
while [ "$#" -gt 0 ]; do
  case $1 in
    --repo)
      [ "$#" -ge 2 ] || { echo "--repo requires OWNER/NAME" >&2; exit 2; }
      repo=$2
      shift 2
      ;;
    --no-latest) latest=0; shift ;;
    --build-only) build_only=1; shift ;;
    --cleanup) cleanup=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ -n "$(git status --porcelain)" ]; then
  echo "working tree is not clean; publish from the tagged commit" >&2
  exit 1
fi

tag=$(git describe --tags --exact-match HEAD 2>/dev/null) || {
  echo "HEAD must be tagged vX.Y.Z before publishing" >&2
  exit 1
}
if ! printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "release tag must look like vX.Y.Z (got: $tag)" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required" >&2
  exit 1
fi

version=${tag#v}
revision=$(git rev-parse HEAD)
image="$repo:$tag"

echo "Building $image from $revision"
docker build -f Dockerfile \
  --build-arg RONFIRE_VERSION="$version" \
  --build-arg RONFIRE_REVISION="$revision" \
  -t "$image" .
if [ "$latest" = 1 ]; then
  docker tag "$image" "$repo:latest"
fi

if [ "$build_only" = 1 ]; then
  echo "Built $image (push skipped)"
  exit 0
fi

docker push "$image"
if [ "$latest" = 1 ]; then
  docker push "$repo:latest"
fi

digest_ref=$(docker image inspect "$image" \
  --format '{{range .RepoDigests}}{{println .}}{{end}}' |
  grep "^$repo@sha256:" | head -n 1 || true)
if [ -z "$digest_ref" ]; then
  echo "could not read the pushed digest for $image" >&2
  exit 1
fi
docker manifest inspect "$image" >/dev/null
if [ "$latest" = 1 ]; then
  docker manifest inspect "$repo:latest" >/dev/null
fi

echo "Published $digest_ref"
if [ "$latest" = 1 ]; then
  echo "Tagged $repo:latest"
fi

if [ "$cleanup" = 1 ]; then
  docker image rm "$image" >/dev/null 2>&1 || true
  if [ "$latest" = 1 ]; then
    docker image rm "$repo:latest" >/dev/null 2>&1 || true
  fi
fi
