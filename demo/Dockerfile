# The gateway image already has everything the demo needs, so this only adds a few files.
ARG GATEWAY_IMAGE=agent-security-gateway/gateway
FROM ${GATEWAY_IMAGE}
WORKDIR /demo
COPY services/gateway/app services/gateway/app
COPY services/agent/loop.py services/agent/gateway_client.py services/agent/
COPY config config
COPY demo demo
COPY evals evals
HEALTHCHECK NONE
CMD ["python", "demo/attack_demo.py"]
