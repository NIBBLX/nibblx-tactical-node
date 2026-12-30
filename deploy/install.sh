#!/bin/sh
set -eu

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
    DRY_RUN=1
fi

PREFIX="${PREFIX:-/usr/local/bin}"
STATE_DIR="${STATE_DIR:-/var/lib/nibblx-tactical}"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
BIN_TACTICALD="tacticald/target/release/tacticald"
BIN_QEMU="core-vm-fabric/qemu-bridge/build/faultplane-qemu"

echo "[install] nibblx-tactical-node v1.3.1 installer (dry_run=${DRY_RUN})"

if [ ! -x "${BIN_TACTICALD}" ]; then
    echo "[install] ERROR: ${BIN_TACTICALD} not found. Run 'make all' first." >&2
    exit 1
fi

if [ ! -x "${BIN_QEMU}" ]; then
    echo "[install] ERROR: ${BIN_QEMU} not found. Run 'make all' first." >&2
    exit 1
fi

if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[install] DRY-RUN: would install ${BIN_TACTICALD} -> ${PREFIX}/tacticald"
    echo "[install] DRY-RUN: would install ${BIN_QEMU} -> ${PREFIX}/faultplane-qemu"
    echo "[install] DRY-RUN: would create ${STATE_DIR} (0750)"
    echo "[install] DRY-RUN: would install deploy/tacticald.service -> ${UNIT_DIR}/tacticald.service"
    echo "[install] DRY-RUN: PASS"
    exit 0
fi

install -d -m 0755 "${PREFIX}"
install -m 0755 "${BIN_TACTICALD}" "${PREFIX}/tacticald"
install -m 0755 "${BIN_QEMU}" "${PREFIX}/faultplane-qemu"
install -d -m 0750 "${STATE_DIR}"
install -m 0644 deploy/tacticald.service "${UNIT_DIR}/tacticald.service"

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    echo "[install] Installed. Run: sudo systemctl enable --now tacticald"
else
    echo "[install] Installed binaries to ${PREFIX} (systemd not active in container)."
fi
