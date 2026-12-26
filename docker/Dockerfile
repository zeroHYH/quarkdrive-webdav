# 运行阶段：极简 Alpine 镜像
# 二进制文件由 CI 预先交叉编译，通过 TARGETARCH 自动选择对应架构
FROM alpine:3.19

ARG TARGETARCH

RUN addgroup -S app && adduser -S app -G app -s /bin/sh \
    && mkdir -p /app /data \
    && chown -R app:app /app /data

WORKDIR /app

COPY bin/${TARGETARCH}/quarkdrive-webdav /usr/local/bin/quarkdrive-webdav
RUN chmod +x /usr/local/bin/quarkdrive-webdav

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD sh -c 'nc -z 127.0.0.1 "${PORT:-8080}"'

# 以非 root 用户直接作为 PID 1 启动，确保 docker stop 的 SIGTERM 能触发优雅停机
USER app
ENTRYPOINT ["/usr/local/bin/quarkdrive-webdav"]
