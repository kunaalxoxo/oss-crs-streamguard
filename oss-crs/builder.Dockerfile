ARG target_base_image=gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04
ARG crs_version
FROM ${target_base_image}

COPY --from=libcrs . /opt/libCRS
RUN sed -i 's/\r$//' /opt/libCRS/install.sh && chmod +x /opt/libCRS/install.sh \
    && UV_BREAK_SYSTEM_PACKAGES=1 /opt/libCRS/install.sh --cli
ENV PATH="/root/.local/bin:${PATH}"

COPY oss-crs/compile_target /usr/local/bin/compile_target
RUN sed -i 's/\r$//' /usr/local/bin/compile_target && chmod +x /usr/local/bin/compile_target

CMD ["compile_target"]
