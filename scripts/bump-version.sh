#!/bin/sh
# Bump the CMake project version, commit it, and tag the release.
set -eu

usage() {
  cat <<'EOF'
usage: scripts/bump-version.sh <patch|minor|major|X.Y.Z> [--push]

Updates project(ronfire VERSION ...) in CMakeLists.txt, creates the
chore(build) bump commit, and creates an annotated vX.Y.Z tag. With --push,
pushes the current branch and tag atomically.
EOF
}

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cmake_file=$root/CMakeLists.txt

bump=
push=0
for arg in "$@"; do
  case $arg in
    --push) push=1 ;;
    -h|--help) usage; exit 0 ;;
    -*)
      echo "unknown option: $arg" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$bump" ]; then
        echo "only one version argument is allowed" >&2
        usage >&2
        exit 2
      fi
      bump=$arg
      ;;
  esac
done

if [ -z "$bump" ]; then
  usage >&2
  exit 2
fi

cd "$root"
if [ -n "$(git status --porcelain)" ]; then
  echo "working tree is not clean; commit or stash changes first" >&2
  exit 1
fi

current=$(sed -n 's/^project(ronfire VERSION \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\) LANGUAGES CXX)$/\1/p' "$cmake_file")
if [ -z "$current" ]; then
  echo "could not read project(ronfire VERSION ...) from CMakeLists.txt" >&2
  exit 1
fi

IFS=. read -r major minor patch <<EOF
$current
EOF

case $bump in
  patch) next="$major.$minor.$((patch + 1))" ;;
  minor) next="$major.$((minor + 1)).0" ;;
  major) next="$((major + 1)).0.0" ;;
  *)
    if ! printf '%s\n' "$bump" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
      echo "expected patch, minor, major, or X.Y.Z (got: $bump)" >&2
      exit 2
    fi
    next=$bump
    ;;
esac

if ! awk -v new="$next" -v old="$current" '
  BEGIN {
    split(new, n, ".")
    split(old, o, ".")
    for (i = 1; i <= 3; i++) {
      if (n[i] != o[i]) {
        exit n[i] < o[i]
      }
    }
    exit 1
  }
'; then
  echo "new version $next must be greater than $current" >&2
  exit 1
fi

tag="v$next"
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  echo "tag $tag already exists" >&2
  exit 1
fi

if [ "$push" = 1 ]; then
  branch=$(git symbolic-ref --quiet --short HEAD) || {
    echo "--push requires a checked-out branch" >&2
    exit 1
  }
fi

tmp=$(mktemp "$cmake_file.XXXXXX")
trap 'rm -f "$tmp"' EXIT
sed "s/^project(ronfire VERSION [0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]* LANGUAGES CXX)$/project(ronfire VERSION $next LANGUAGES CXX)/" "$cmake_file" > "$tmp"
cat "$tmp" > "$cmake_file"
if ! grep -q "^project(ronfire VERSION $next LANGUAGES CXX)\$" "$cmake_file"; then
  echo "failed to update CMakeLists.txt" >&2
  exit 1
fi

git add CMakeLists.txt
git commit -m "chore(build): bump version to $next"
git tag -a "$tag" -m "ronfire $next"

if [ "$push" = 1 ]; then
  git push --atomic origin "$branch" "refs/tags/$tag"
  echo "Pushed $branch and $tag"
else
  echo "Created $tag (push with: git push --atomic origin <branch> $tag)"
fi
echo "Bumped ronfire $current -> $next"
