# syntax=docker/dockerfile:1

# ---------- 构建阶段 ----------
FROM eclipse-temurin:17-jdk AS build
WORKDIR /src

# 依赖与构建脚本先拷贝，利用镜像层缓存
COPY pom.xml ./
COPY tools/settings.xml ./tools/settings.xml
COPY tools/maven ./tools/maven

# 源码（含随包 APK 与 SG so）
COPY src ./src

RUN chmod +x tools/maven/bin/mvn \
 && tools/maven/bin/mvn -s tools/settings.xml -DskipTests package

# ---------- 运行阶段 ----------
FROM eclipse-temurin:17-jre
WORKDIR /app

# 应用 jar
COPY --from=build /src/target/taobao-search-unidbg-1.0.0.jar /app/app.jar

# 模拟设备配置（由生成器产出，非真实凭据）；k8s 中由 ConfigMap 覆盖
COPY config /app/config

# 运行期可写目录：图片上传根目录 + 登录会话状态目录
RUN mkdir -p /tmp/tb_img /app/target \
 && chown -R 10001:10001 /app /tmp/tb_img

USER 10001:10001

EXPOSE 9090

# 健康检查由 k8s liveness/readiness probe 承担（/api/health）
# 用 exec 保持 PID 1 信号转发，同时展开 JAVA_OPTS
ENTRYPOINT ["sh", "-c", "exec java ${JAVA_OPTS:-} -jar /app/app.jar ${APP_ARGS:-}"]
