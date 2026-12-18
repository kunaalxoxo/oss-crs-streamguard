ARG target_base_image
ARG crs_version
FROM ubuntu:24.04

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    clang libclang-rt-dev python3 python3-pip ca-certificates curl git patch rsync \
    && rm -rf /var/lib/apt/lists/*

COPY --from=libcrs . /opt/libCRS
RUN sed -i 's/\r$//' /opt/libCRS/install.sh && chmod +x /opt/libCRS/install.sh \
    && UV_BREAK_SYSTEM_PACKAGES=1 /opt/libCRS/install.sh
ENV PATH="/root/.local/bin:${PATH}"

WORKDIR /opt/streamguard
COPY pyproject.toml /opt/streamguard/pyproject.toml
COPY streamguard /opt/streamguard/streamguard
COPY tests /opt/streamguard/tests
COPY oss-crs/run_streamguard.sh /opt/run_streamguard.sh
RUN sed -i 's/\r$//' /opt/run_streamguard.sh \
    && chmod +x /opt/run_streamguard.sh \
    && uv pip install --system --break-system-packages --no-cache -e "/opt/streamguard[dev]"

ENV PYTHONPATH=/opt/streamguard

CMD ["/opt/run_streamguard.sh"]
