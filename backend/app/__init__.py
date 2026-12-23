import os

# ONNX Runtime can report usage events to Microsoft. A firewall must not phone home; this has to be
# set before the library is first imported.
os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")
