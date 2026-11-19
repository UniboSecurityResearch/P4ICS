#!/usr/bin/env bash
# Build the images of this repository for linux/amd64 and linux/arm64 and
# push them to Docker Hub (docker login first):
#
#   Dockerfile/publish.sh v2.1.0              # all of them (list below)
#   Dockerfile/publish.sh v2.1.0 dnp3 enip    # some of them
#
# Each image gets <tag>; dnp3, enip, mqtt-client, mqtt-broker and
# p4ics-controller also get latest. loriringhio97/p4:latest and
# loriringhio97/modbus:latest are left as published: they are the images the
# testbed was validated with (testbed/lab.conf).
#
# Needs QEMU for the arm64 half (docker run --privileged --rm tonistiigi/binfmt
# --install arm64) and a builder that can push multi-platform images: the
# default one with the containerd image store, or `docker buildx create --use`.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -ge 1 ] || { echo "usage: $0 TAG [IMAGE...]" >&2; exit 2; }
tag=$1
shift
[ $# -gt 0 ] || set -- p4 dnp3 enip modbus mqtt-client mqtt-broker p4ics-controller

for image; do
    case $image in
        p4|modbus)                         file=$image     latest=0 ;;
        dnp3|enip|mqtt-client|mqtt-broker) file=$image     latest=1 ;;
        p4ics-controller)                  file=controller latest=1 ;;
        *) echo "unknown image $image" >&2; exit 2 ;;
    esac
    tags=(-t "loriringhio97/$image:$tag")
    [ "$latest" = 1 ] && tags+=(-t "loriringhio97/$image:latest")
    echo "== loriringhio97/$image ($tag$([ "$latest" = 1 ] && echo ', latest'))"
    docker buildx build --platform linux/amd64,linux/arm64 -f "$ROOT/Dockerfile/$file.Dockerfile" \
        "${tags[@]}" --push "$ROOT"
done
