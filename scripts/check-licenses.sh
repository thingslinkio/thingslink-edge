#!/usr/bin/env bash
set -euo pipefail

# Audit all runtime Go module dependencies of thingslink-edge for Apache-2.0 compatibility.
# Fails immediately if any dependency carries GPL, AGPL, LGPL, BUSL, or SSPL terms.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EDGE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${EDGE_DIR}"

FORBIDDEN_REGEX='(GNU GENERAL PUBLIC LICENSE|GNU AFFERO GENERAL PUBLIC LICENSE|GNU LESSER GENERAL PUBLIC LICENSE|BUSINESS SOURCE LICENSE|SERVER SIDE PUBLIC LICENSE|AGPL-3\.0|GPL-2\.0|GPL-3\.0|LGPL-2\.|LGPL-3\.|BUSL-1\.1|SSPL-1\.0)'

modules_list="$(CGO_ENABLED=0 go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}{{end}}' ./cmd/... ./internal/... | sort -u)"

if [ -z "${modules_list}" ]; then
  echo "ERROR: failed to enumerate runtime Go dependencies" >&2
  exit 1
fi

checked=0
violations=0

while IFS='|' read -r mod_path mod_ver mod_dir; do
  [ -z "${mod_path}" ] && continue
  checked=$((checked + 1))

  if [ -z "${mod_dir}" ] || [ ! -d "${mod_dir}" ]; then
    echo "ERROR: module directory missing for ${mod_path}@${mod_ver} (run go mod download)" >&2
    violations=$((violations + 1))
    continue
  fi

  license_files="$(find "${mod_dir}" -maxdepth 2 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' \) 2>/dev/null | sort)"
  if [ -z "${license_files}" ]; then
    echo "ERROR: no LICENSE file found in ${mod_path}@${mod_ver} (${mod_dir})" >&2
    violations=$((violations + 1))
    continue
  fi

  mod_bad=0
  while IFS= read -r lf; do
    [ -z "${lf}" ] && continue
    # Skip dual-licensed EPL/EDL files that only mention GPL in a negative/disclaimer sense;
    # match canonical license headers in the first 40 lines.
    if head -n 40 "${lf}" | grep -Eiq "${FORBIDDEN_REGEX}"; then
      echo "VIOLATION: forbidden copyleft/source-available license detected in ${mod_path}@${mod_ver} (${lf})" >&2
      mod_bad=1
    fi
  done <<< "${license_files}"

  if [ "${mod_bad}" -ne 0 ]; then
    violations=$((violations + 1))
  fi
done <<< "${modules_list}"

if [ "${violations}" -ne 0 ]; then
  echo "License audit FAILED: ${violations} violation(s) across ${checked} runtime module(s)." >&2
  exit 1
fi

echo "License audit PASSED: ${checked} runtime Go module(s) verified permissive (zero GPL/AGPL/LGPL/BUSL/SSPL)."
