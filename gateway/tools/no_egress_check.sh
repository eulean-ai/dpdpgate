#!/bin/sh
# Prove the name model makes no outbound network connections (onnxruntime ships telemetry).
# Builds the ner image plus strace, runs 60 s of inference as the runtime user, counts
# AF_INET/AF_INET6 connects. Usage: tools/no_egress_check.sh   (needs docker)
set -eu
cd "$(dirname "$0")/.."
docker build -q --target ner -t dpdpgate:ner-egress . >/dev/null
printf 'FROM dpdpgate:ner-egress\nUSER root\nRUN apt-get update -qq && apt-get install -y -qq strace >/dev/null\n' \
  | docker build -q -t dpdpgate:ner-egress-strace - >/dev/null
docker run --rm -e ORT_DISABLE_TELEMETRY= --entrypoint sh dpdpgate:ner-egress-strace -c '
cat > /tmp/loop.py <<PY
import time
from pathlib import Path
from dpdpgate.ner.gliner_onnx import GlinerOnnx
m = GlinerOnnx(Path("/opt/dpdpgate/models/names"), "onnx/model_quint8.onnx")
t = time.time()
while time.time() - t < 60:
    m.predict("Refund for Asha Rao please", ["name"])
PY
su -s /bin/sh dpdpgate -c "HOME=/nonexistent strace -f -qq -e trace=connect -o /tmp/s.log python /tmp/loop.py"
n=$(grep -cE "AF_INET" /tmp/s.log || true)
if [ "$n" != "0" ]; then grep -E "AF_INET" /tmp/s.log; echo "FAIL: $n outbound connects"; exit 1; fi
echo "ok: no outbound connections"'
