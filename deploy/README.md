# 部署说明

本目录包含容器化与 Kubernetes 部署清单。应用监听 `9090`，健康检查端点 `/api/health`。

## 一、本地手动测试（当前环境）

已用内置 Maven 打包并在本机启动：

```bash
# 构建（在项目根目录）
tools/maven/bin/mvn.cmd -s tools/settings.xml -DskipTests package

# 启动（默认 app 模式：acs app 网关 + 本地 unidbg 私有签名）
java -jar target/taobao-search-unidbg-1.0.0.jar \
  --server.port=9090 \
  --mtop.protocol=app \
  --mtop.gateway=https://acs.m.taobao.com/gw/ \
  --mtop.app-key=21646297 \
  --mtop.ttid=231200@taobao_android_10.69.10 \
  --search.sign-backend=unidbg \
  --login.sign-backend=unidbg --login.transport=http \
  --image.provider=mtop --image.sign-backend=unidbg --image.transport=http \
  --unidbg.enabled=true \
  --image.allowed-dir=/tmp/tb_img \
```

> **重要**：本项目启动需要运行参数。裸跑 `java -jar` 会用 `application.properties` 默认值，
> 与下方「运行模式」中的完整参数不一致，可能导致登录/图搜能力异常。
> k8s 部署通过 ConfigMap 的 `APP_ARGS` 注入这些参数，修改后需 `kubectl rollout restart`。

访问地址：

| 用途 | 地址 |
|---|---|
| 健康检查 | `http://127.0.0.1:9090/api/health` |
| 网页登录页 | `http://127.0.0.1:9090/login.html` |
| 文本搜索 | `POST http://127.0.0.1:9090/api/search` |
| 搜索联想 | `GET http://127.0.0.1:9090/api/suggest?q=连衣裙` |
| 图片搜索 | `POST http://127.0.0.1:9090/api/image_search` |
| 登录状态 | `http://127.0.0.1:9090/api/login/status` |
| 发送短信验证码 | `POST http://127.0.0.1:9090/api/login/send-code` |
| 短信登录确认 | `POST http://127.0.0.1:9090/api/login/confirm` |
| 退出登录 | `POST http://127.0.0.1:9090/api/login/logout` |

快速验证：

```bash
curl http://127.0.0.1:9090/api/health
curl 'http://127.0.0.1:9090/api/suggest?q=%E8%BF%9E%E8%A1%A3%E8%A3%99'
curl -X POST http://127.0.0.1:9090/api/search \
  -H 'Content-Type: application/json' \
  -d '{"q":"连衣裙","page":1,"pageSize":20,"human":true}'
```

> 说明：默认 `mtop.protocol=app` + `search.sign-backend=unidbg`，走 acs app 网关和本地私有签名。
> `login.transport` 与 `image.transport` 均默认使用 `http`。真实业务接口仍可能返回网关风控
> （`RISK_CONTROL` / `USER_VALIDATE`）。419 表示拦截或需要验证，无法确认签名是否通过。
> `/api/health` 返回 `UP` 只说明服务在运行。`/api/login/diagnostics` 的 `localSignerPresent` 表示本地签名组件是否已装配。

## 二、运行模式与启动参数

启动参数决定签名来源和 MTOP 协议，是本项目能否打通登录/图搜的关键。
来源：`docs/research/HOOK_GUIDE.md`、`docs/research/LOGIN_SERVER_PORT.md` 与 `.workbuddy/memory/`。
登录只保留短信登录主链（`prelogininfo → smssend → smslogin → token.get → autologin → logout`），
不再提供密码、扫码、人脸、H5 登录端点。

| 模式 | 用途 | 前置条件 | 核心参数 |
|---|---|---|---|
| **app / unidbg**（默认） | acs app 网关 + 本地私有签名，登录/图搜能力最完整 | 无（APK/SO 随包） | `--mtop.protocol=app --mtop.gateway=https://acs.m.taobao.com/gw/ --mtop.app-key=21646297 --search.sign-backend=unidbg --login.sign-backend=unidbg --unidbg.enabled=true --login.transport=http --image.transport=http` |
| **h5** | 协议握手、health / suggest 联调（H5 `_m_h5_tk` MD5 由内部 H5MtopSigner 处理） | 无 | `--mtop.protocol=h5` |
| **rpc** | 真机签名，真正过签名层（登录/图搜） | 先启动外部 Frida 签名桥接（不在本仓库内），提供 `/api/sign` | `--search.sign-backend=rpc --sign.rpc.url=http://<bridge>:9091/api/sign --login.sign-backend=rpc --mtop.protocol=app --mtop.gateway=https://acs.m.taobao.com/gw/ --mtop.app-key=21646297 --mtop.ttid=231200@taobao_android_10.69.10` |
| **native** | 真机原生 Mtop 栈搜图 | 先启动外部 Frida 桥接 | `--mtop.protocol=native --sign.rpc.native-search-url=http://<bridge>:9091/api/search/native` |
| **watchcat** | 免登录静态 CDN 文本搜索 | 无 | `--mtop.protocol=watchcat` |
| **app-business** | 完整图片业务链 | 先启动外部图片业务探针（不在本仓库内），提供 `/api/image-search/business` | `--mtop.protocol=app-business --image.business-url=http://<probe>:9193/api/image-search/business` |

### 在 k8s 切换模式

编辑 `deploy/k8s/01-configmap.yaml` 的 `APP_ARGS`，例如切到 rpc：

```yaml
APP_ARGS: >-
  --server.port=9090
  --search.sign-backend=rpc
  --sign.rpc.url=http://frida-bridge:9091/api/sign
  --login.sign-backend=rpc
  --mtop.protocol=app
  --mtop.gateway=https://acs.m.taobao.com/gw/
  --mtop.app-key=21646297
  --mtop.ttid=231200@taobao_android_10.69.10
  --unidbg.enabled=false
```

然后更新 checksum 注解并滚动重启（避免 ConfigMap 变更不触发重启）：

```bash
kubectl -n taobao-search create configmap taobao-search-config \
  --from-file=APP_ARGS=... --dry-run=client -o yaml | kubectl apply -f -
kubectl -n taobao-search rollout restart deploy/taobao-search-unidbg
```

> 注意：rpc / native / app-business 模式依赖集群外的 frida 桥接或探针服务，本清单**不包含**这些 sidecar。
> 需要在集群内部署对应服务并让 URL 可达（或用 Secret 注入地址）。若只验证部署链路，保持默认
> app / unidbg 模式即可（无需任何外部服务）。

## 三、Docker 镜像

在项目根目录构建（Dockerfile 在 `deploy/`，构建上下文为项目根）：

```bash
docker build -f deploy/Dockerfile -t taobao-search-unidbg:1.0.0 .
```

`.dockerignore` 已排除 `.git`、研究证据、测试脚本等，只保留 `pom.xml`、`src/`、`tools/maven/`、
`tools/settings.xml`、`config/`，镜像构建上下文约 135 MB（其中 90 MB 是随包 APK）。

本地跑容器：

```bash
docker run --rm -p 9090:9090 \
  -v $(pwd)/config:/app/config:ro \
  taobao-search-unidbg:1.0.0
```

## 四、Kubernetes 部署

清单位于 `deploy/k8s/`，包含：

| 文件 | 资源 |
|---|---|
| `00-namespace.yaml` | Namespace `taobao-search` |
| `01-configmap.yaml` | 启动参数 `APP_ARGS` + 非敏感配置（`application.yaml`） |
| `02-secret.yaml` | 凭据占位（Cookie / token / RPC 地址） |
| `03-deployment.yaml` | Deployment：探针、资源限制、卷挂载 |
| `04-service.yaml` | ClusterIP Service，端口 9090 |
| `05-ingress.yaml` | Ingress（示例域名，需改为你的域名） |
| `06-hpa.yaml` | HPA，CPU 70% / 内存 80% 扩容 |
| `kustomization.yaml` | 一键渲染 |

### 部署步骤

```bash
# 1. 构建并推送镜像到你的仓库（示例）
docker build -f deploy/Dockerfile -t <registry>/taobao-search-unidbg:1.0.0 .
docker push <registry>/taobao-search-unidbg:1.0.0

# 2. 修改镜像地址
#    deploy/k8s/03-deployment.yaml 中 image: taobao-search-unidbg:1.0.0
#    改为 <registry>/taobao-search-unidbg:1.0.0

# 3. 仅外接签名服务时设置其访问令牌（不保存淘宝登录态；不要提交真实值）
kubectl -n taobao-search create secret generic taobao-search-secret \
  --from-literal=sign-rpc-token='...' \
  --dry-run=client -o yaml | kubectl apply -f -

# 4. 部署
kubectl apply -k deploy/k8s

# 5. 查看状态
kubectl -n taobao-search get pods
kubectl -n taobao-search logs -f deploy/taobao-search-unidbg
kubectl -n taobao-search port-forward svc/taobao-search-unidbg 9090:9090
```

### 部署前检查

```bash
# 仅渲染校验，不连接集群
kubectl kustomize deploy/k8s

# 需要 metrics-server 才能启用 HPA
kubectl -n kube-system get deploy metrics-server
```

## 五、配置说明

- **端口**：容器 `9090`，`server.address=0.0.0.0`，Service 端口同为 `9090`。
- **探针**：startup（10s 起，5s×30）、readiness（30s 起，10s 一次）、liveness（60s 起，20s 一次），
  均请求 `/api/health`。unidbg 初始化较慢，故 startup 给足 150s 窗口。
- **运行用户**：非 root（UID 10001）；`/tmp/tb_img`（图片上传根目录）与 `/app/target`（登录状态文件）
  以 `emptyDir` 挂载可写。
- **设备画像**：`config/simulated-device.json` / `.properties` 由 `tools/generate_simulated_device.py` 生成，
  属模拟数据，随镜像打包；如需轮换，重新生成后重建镜像。
- **凭据**：一律走 Secret 或运行参数注入，不写入镜像或 ConfigMap。
- **HPA**：单副本起步；若集群无 metrics-server，先删除 `06-hpa.yaml` 和 kustomization 中对应条目。

## 六、2026-12-04 纯服务端模式实测记录

在 9090 以 app / unidbg 模式启动（关键参数见「一、本地手动测试」），并显式加上
`--image.transport=http`。当时图搜默认为 `auto`，现已改为 `http`。历史测试曾沿用 live-profile 与旧会话，当前登录态仅在进程内存中有效，重启后需重新登录。

| 端点 | 实测结果 |
|---|---|
| `/api/health` | `status: UP`，`signBackend=unidbg`、`protocol=app`、`appKey=21646297`、`unidbgEnabled=true` |
| `/api/login/status` | 已有 Cookie，但 `sessionVerified=false`（需真实业务请求复核） |
| `/api/image_search/status` | `app-forced` + `unidbg` |

登录侧同日修正请求形态后（`x-mini-wua` 只发 form、`x-pv` header 省略、profile 快照不覆盖当次
`sgext`/`miniWua` 等），rpc 与 unidbg 两条纯 HTTP 路径都从 `ILEGEL_SIGN` 进入 `USER_VALIDATE`（419）：
**签名层已通过**，剩余是账号/风控验证。详见 `docs/research/LOGIN_SERVER_PORT.md`、`docs/research/XSGEXT_ANALYSIS.md`。

## 七、运行说明

- 网关 `RISK_CONTROL` / `USER_VALIDATE`（419）是服务端策略结果，
  419 表示签名层已通过而非部署故障。
- 真机相关能力（原生搜图、Frida RPC 签名）需要额外桥接服务，不在本镜像内；
  默认镜像提供的是 app / unidbg 纯服务端基础能力（随包 APK/SO，无需桥接）。
- 日志等运行输出（如 `target/pure-server.log`）位于 `target/`，属忽略目录；登录凭据只驻留 JVM 内存，不写入文件。每次进程重启均为未登录状态，不依赖卷是否保留。
