ARG target_base_image=gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04
FROM ${target_base_image}

COPY --from=libcrs . /opt/libCRS
RUN sed -i 's/\r$//' /opt/libCRS/install.sh && chmod +x /opt/libCRS/install.sh \
    && UV_BREAK_SYSTEM_PACKAGES=1 /opt/libCRS/install.sh --cli

CMD ["bash", "-lc", "compile && libCRS submit-build-output \"$OUT\" build && libCRS submit-build-output \"$SRC\" src"]
