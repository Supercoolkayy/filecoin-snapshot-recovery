#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run as the SSH user on the dedicated Debian 13 VM.
tools_dir="$HOME/recovery-tools"
mkdir -p "$tools_dir"
cd "$tools_dir"
sudo apt-get update
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl unzip python3 podman libhwloc15 libnuma1 libltdl7 ocl-icd-libopencl1

lotus_image='docker.io/filecoin/lotus-all-in-one@sha256:b082c8a2251ceeb1db3efe230ddbce5b23661ada52d4b28ef0f05f5a328fa3e4'
sudo podman pull "$lotus_image"
container=$(sudo podman create --network=none "$lotus_image" /bin/true)
trap 'sudo podman rm -v "$container" >/dev/null' EXIT
sudo podman cp "$container:/usr/local/bin/lotus" ./lotus.new
sudo chown "$(id -u):$(id -g)" ./lotus.new
chmod 700 ./lotus.new
./lotus.new --version | tee lotus-version.txt
grep -Fq '+calibnet' lotus-version.txt
mv ./lotus.new ./lotus

archive=forest-v0.40.0-linux-amd64.zip
curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 \
    --output "$archive" "https://github.com/ChainSafe/forest/releases/download/v0.40.0/$archive"
echo "92c89ad089ae289d730adf7b20af7328dd74a98631e099953258184cef19c2a3  $archive" | sha256sum -c -
mkdir -p forest-release
unzip -oq "$archive" -d forest-release
mapfile -t forest_files < <(find "$tools_dir/forest-release" -type f -name forest)
[[ ${#forest_files[@]} == 1 ]]
chmod u+x "${forest_files[0]}"
ln -sfn "${forest_files[0]}" forest
./forest --version | tee forest-version.txt
sha256sum ./lotus ./forest
