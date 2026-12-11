#!/bin/bash
set -e

if [[ -n $CARGO_TARGET_DIR ]]; then
  OUT="$CARGO_TARGET_DIR"
else
  OUT="./target"
fi

cargo build --release
sudo cp -v $OUT/release/{zr,zrh,zrc} /usr/bin

sudo mkdir -p /usr/lib/dracut/modules.d/91zirconium
sudo cp -v  dracut/module-setup.sh /usr/lib/dracut/modules.d/91zirconium

sudo cp -v services/zirconium.service /usr/lib/systemd/system

sudo cp -v config.toml /etc/zirconium.toml
