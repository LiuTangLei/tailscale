#!/usr/bin/env sh
# Copy a published multi-platform AWG release without rebuilding it.
# Usage: scripts/mirror-docker-awg.sh v1.106.7 v1.106 latest
# Authenticate to ghcr.io first; the public package is set up once by its owner.
set -eu

SOURCE=docker.io/ltlei/tailscale-awg
DEST=ghcr.io/liutanglei/tailscale-awg
version=${1:-}
if ! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9_.-]+)?$'; then
    echo 'First argument must be an immutable release version (vX.Y.Z).' >&2
    exit 2
fi
shift
inspect_digest() {
    docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$1"
}
check_digest() {
    actual=$(inspect_digest "$1")
    if [ "$actual" != "$digest" ]; then
        echo "Digest mismatch: $1 ($actual != $digest)" >&2
        exit 1
    fi
}

digest=$(inspect_digest "$SOURCE:$version")
if ! printf '%s\n' "$digest" | grep -Eq '^sha256:[a-f0-9]{64}$'; then
    echo 'Invalid source manifest digest.' >&2
    exit 1
fi
# Only mirror a multi-platform index; never promote a partial platform build.
children=$(docker buildx imagetools inspect --format '{{range .Manifest.Manifests}}{{println .Digest}}{{end}}' "$SOURCE@$digest")
if [ "$(printf '%s\n' "$children" | grep -c '^sha256:')" -lt 2 ]; then
    echo 'Expected a multi-platform source manifest.' >&2
    exit 1
fi
# Aliases must already refer to this exact source version: do not advance an
# alias on GHCR if another release changed Docker Hub in the meantime.
for alias in "$@"; do
    if ! printf '%s\n' "$alias" | grep -Eq '^(latest|v[0-9]+\.[0-9]+)$'; then
        echo "Invalid moving release alias: $alias" >&2
        exit 2
    fi
    check_digest "$SOURCE:$alias"
done
if existing=$(inspect_digest "$DEST:$version" 2>&1); then
    if [ "$existing" != "$digest" ]; then
        echo "Refusing to overwrite immutable GHCR version $version ($existing)." >&2
        exit 1
    fi
else
    case "$existing" in
        *'not found'*|*'manifest unknown'*|*'MANIFEST_UNKNOWN'*) ;;
        *)
            printf '%s\n' "$existing" >&2
            echo 'Cannot establish destination state. Check credentials/package before copying.' >&2
            exit 1
            ;;
    esac
    docker buildx imagetools create --tag "$DEST:$version" "$SOURCE@$digest"
fi
check_digest "$DEST:$version"
for child in $children; do
    if [ "$(inspect_digest "$DEST@$child")" != "$child" ]; then
        echo "Missing or changed platform manifest: $child" >&2
        exit 1
    fi
done
for alias in "$@"; do
    check_digest "$SOURCE:$version"
    check_digest "$SOURCE:$alias"
    docker buildx imagetools create --tag "$DEST:$alias" "$DEST@$digest"
    check_digest "$DEST:$alias"
done
printf 'Verified mirror %s:%s %s (%s platform manifests)\n' "$DEST" "$version" "$digest" "$(printf '%s\n' "$children" | grep -c '^sha256:')"
