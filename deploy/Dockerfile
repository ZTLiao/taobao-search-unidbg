# syntax=docker/dockerfile:1

# ---------- 构建阶段：Maven 包 + Linux 原生 H3 客户端 ----------
FROM eclipse-temurin:17-jdk AS build
WORKDIR /src

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake maven python3 python3-pil \
 && rm -rf /var/lib/apt/lists/*

# 依赖与构建脚本先拷贝，利用镜像层缓存
COPY pom.xml ./

# 源码（含随包 APK 与 SG so；unidbg 仅拷贝 pom.xml build-helper 直接编译的源码与资源）
COPY src ./src
COPY config ./config
COPY native-client ./native-client
COPY vendor/libevent ./vendor/libevent
COPY vendor/xquic ./vendor/xquic
COPY vendor/unidbg/unidbg-api/src ./vendor/unidbg/unidbg-api/src
COPY vendor/unidbg/unidbg-android/src ./vendor/unidbg/unidbg-android/src
COPY tools ./tools

RUN mvn -B -DskipTests package

# 编译 Linux 版 BoringSSL 静态库，并按 xquic FindSSL.cmake 的搜索路径放置
RUN cmake -S vendor/xquic/third_party/boringssl -B build-linux/boringssl \
      -DCMAKE_BUILD_TYPE=Release -DOPENSSL_NO_ASM=OFF \
 && cmake --build build-linux/boringssl -j"$(nproc)" \
 && mkdir -p vendor/xquic/third_party/boringssl/build/ssl/Release \
            vendor/xquic/third_party/boringssl/build/crypto/Release \
 && cp build-linux/boringssl/ssl/libssl.a \
      vendor/xquic/third_party/boringssl/build/ssl/Release/libssl.a \
 && cp build-linux/boringssl/crypto/libcrypto.a \
      vendor/xquic/third_party/boringssl/build/crypto/Release/libcrypto.a

# 编译 Linux 版 mtop_h3_client（libevent + xquic-static + BoringSSL）
RUN cmake -S native-client -B build-linux/h3-client -DCMAKE_BUILD_TYPE=Release \
 && cmake --build build-linux/h3-client -j"$(nproc)" \
 && cp target/h3-client/mtop_h3_client /opt/mtop_h3_client

# ---------- 运行阶段 ----------
FROM eclipse-temurin:17-jre
WORKDIR /app

# H3 发包脚本依赖 Python 3 与 Pillow（图片缩放/JPEG 重编码）
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pil \
 && rm -rf /var/lib/apt/lists/*

# 应用 jar、模拟设备配置与纯服务端签名资产
COPY --from=build /src/target/taobao-search-unidbg-1.0.0.jar /app/app.jar
COPY --from=build /src/config /app/config
COPY --from=build /src/tools /app/tools
COPY --from=build /src/target/classes /app/target/classes
COPY --from=build /src/target/test-classes /app/target/test-classes
COPY --from=build /src/target/cp.txt /app/target/cp.txt
COPY --from=build /opt/mtop_h3_client /app/target/h3-client-pure-sim/mtop_h3_client

# 运行期可写目录：图片上传根目录、rootfs 与持久化授权缓存目录
RUN mkdir -p /tmp/tb_img /app/target/rootfs/default /app/config/login-auth \
 && chmod +x /app/target/h3-client-pure-sim/mtop_h3_client \
 && chown -R 10001:10001 /app /tmp/tb_img

USER 10001:10001

ENV H3_CLIENT_DIR=/app/target/h3-client-pure-sim

EXPOSE 9090

# 健康检查由 k8s liveness/readiness probe 承担（/api/health）
# 用 exec 保持 PID 1 信号转发，同时展开 JAVA_OPTS 与 APP_ARGS
ENTRYPOINT ["sh", "-c", "exec java ${JAVA_OPTS:-} -jar /app/app.jar ${APP_ARGS:-} --spring.config.additional-location=file:/etc/taobao-search/"]
