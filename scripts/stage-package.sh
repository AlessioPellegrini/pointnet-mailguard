#!/usr/bin/env bash
set -euo pipefail

variant=${1:?Specify github or wordpress-org}
destination=${2:?Specify a new staging directory}
[[ $variant == github || $variant == wordpress-org ]]
mkdir -- "$destination"
destination=$(cd -- "$destination" && pwd -P)

cd -- "$(dirname -- "$0")/.."
cp -R -- LICENSE README.md readme.txt pointnet-mailguard.php index.php uninstall.php assets includes languages "$destination/"

if [[ $variant == wordpress-org ]]; then
    rm -- "$destination/includes/class-updater.php" "$destination/README.md"
    sed -i '/^ \* Update URI:/d; /define.*PN_MAILGUARD_IS_WPORG/s/false/true/' "$destination/pointnet-mailguard.php"
    sed -i '/^- \*\*GitHub\*\*/d' "$destination/readme.txt"
fi