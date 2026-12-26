# 部署说明（Docker / Kubernetes）

本目录包含容器化与 Kubernetes 部署清单。应用监听 `9090`，健康检查端点 `/api/health`。

> **当前生产形态（2026-12-26 收敛）**：纯服务端 H3 通道 + 209B 原生 AVMP 长 `x-mini-wua` +
> 跨重启持久化登录授权缓存。`login.transport=h3`、`image.transport=h3` 为**必选**，
> 不再使用 HTTP/1.1 登录/图搜；旧文档中的 `transport=http`、419「签名已通过」等描述已全部废弃。

## 一、本地手动测试（Windows 开发环境）

本地用 `target/classes` + `target/cp.txt` 直接启动（与容器 `-D` 系统属性保持同源）：

```bash
java -cp "target/classes;$(cat target/cp.txt)" \
  -Ddevice.profile=config/pure-server-device.json \
  -Dsg.device.profile=config/pure-server-device.json \
  -Dsg.rootfs=true \
  -Dsg.rootfs.dir=target/rootfs/default \
  -Dsg.buildprop=config/pure-server-build.prop \
  -Dsg.real.props=config/pure-server-build.prop \
  -Dsg.sgext.fields.config=config/pure-server-sgext-fields.json \
  -Dsg.jni.missing=true -Dsg.thread.dispatcher=true -Dsg.umid.adopt-ck=false \
  -Dsg.fixed.time.ms=1798176000000 -Dsg.fixed.time.ns=1798176000000000000 \
  -Dsg.fixed.monotonic.ns=123456789000000 -Dsg.fixed.random.seed=0x5eed1234 \
  -Dsg.fixed.pid=2008 -Dsg.app-version=10.69.0 \
  -Dmtop.app-version=10.69.0 -Dlogin.app-version=10.69.0 \
  -Dlogin.umid-native-init=false -Dsg.dump.sign=true \
  -Dlogin.cookie-file=config/login-auth/cookies.txt \
  -Dlogin.auth-file=config/login-auth/auth.json \
  -Dimage.transport=h3 \
  com.taobao.search.TaobaoSearchApplication
```

> **重要**：裸跑 `java -jar` 会读取 `application.properties` 默认值（`mtop.protocol=h5`、
> `login.transport=http`、`image.transport=http`），会导致登录 `PRELOGIN_REJECTED` 与图搜
> `FAIL_SYS_USER_VALIDATE`，必须显式覆盖。k8s 通过 ConfigMap 的 `JAVA_OPTS`（`-D...`）与
> `APP_ARGS`（`--key=value`）注入完整参数，修改后需更新 checksum 注解并 `rollout restart`。

访问地址：

| 用途 | 地址 |
|---|---|
| 健康检查 | `http://127.0.0.1:9090/api/health` |
| 网页登录与搜图 | `http://127.0.0.1:9090/login.html` |
| 纯图搜页 | `http://127.0.0.1:9090/image-search.html` |
| 登录状态 | `http://127.0.0.1:9090/api/login/status` |
| 登录授权缓存 | `GET /api/login/cache` · `POST /api/login/cache/clear`（`mode=expire` 保留 autoLoginToken） |
| 过期重登 | `POST /api/login/relogin` |
| 发送短信验证码 | `POST /api/login/send-code` |
| 短信登录确认 | `POST /api/login/confirm` |
| 退出登录 | `POST /api/login/logout` |
| 文本搜索 | `POST /api/search` |
| 搜索联想 | `GET /api/suggest?q=连衣裙` |
| 图片搜索（base64） | `POST /api/image_search` |
| 图片搜索（本地路径） | `POST /api/image_search/path` |

快速验证：

```bash
curl http://127.0.0.1:9090/api/health
curl http://127.0.0.1:9090/api/login/status
curl -X POST http://127.0.0.1:9090/api/image_search/path \
  -H 'Content-Type: application/json' -d '{"imagePath":"/tmp/tb_img/iphone18-pro.png"}'
```

## 二、运行模式与启动参数

| 模式 | 用途 | 前置条件 | 核心参数 |
|---|---|---|---|
| **h3 / unidbg**（生产默认） | 纯服务端登录 + 拍立淘识图，209B 原生 AVMP 长 wua | 无（Linux 原生 H3 客户端随镜像构建） | `--login.transport=h3 --image.transport=h3 --search.sign-backend=unidbg --login.sign-backend=unidbg --image.sign-backend=unidbg --mtop.protocol=app --mtop.gateway=https://acs.m.taobao.com/gw/ --mtop.app-key=21646297 --mtop.ttid=231200@taobao_android_10.69.0 --unidbg.enabled=true` + ConfigMap `JAVA_OPTS` |
| **h5** | 协议握手、health / suggest 联调 | 无 | `--mtop.protocol=h5` |
| **rpc** | 外部真机 Frida 签名桥（历史模式） | 集群外 `/api/sign` 服务 | `--search.sign-backend=rpc --sign.rpc.url=http://<bridge>:9091/api/sign` |
| **native** | 外部真机原生 Mtop 栈搜图（历史模式） | 集群外 `/api/search/native` 服务 | `--mtop.protocol=native --sign.rpc.native-search-url=http://<bridge>:9091/api/search/native` |
| **watchcat** | 免登录静态 CDN 文本搜索 | 无 | `--mtop.protocol=watchcat` |

### 在 k8s 切换模式

编辑 `deploy/k8s/01-configmap.yaml` 的 `APP_ARGS` 与 `JAVA_OPTS`，然后更新 checksum 注解并滚动重启：

```bash
kubectl apply -k deploy/k8s
kubectl -n taobao-search rollout restart deploy/taobao-search-unidbg
```

> rpc / native / app-business 模式依赖集群外桥接服务，本清单**不包含**这些 sidecar；
> 生产默认 h3 / unidbg 模式无需任何外部服务。

## 三、Docker 镜像

`deploy/Dockerfile` 为多阶段 Linux 构建：

1. `build` 阶段：安装 `build-essential cmake python3 python3-pil`，执行 Maven 打包，
   再编译 Linux 版 BoringSSL → `libevent` → `xquic-static` → `mtop_h3_client`；
2. 运行阶段：基于 `eclipse-temurin:17-jre`，装入 `app.jar`、纯服务端配置、Python 脚本
   （`tools/*.py`）、`target/classes` + `target/test-classes` + `target/cp.txt`（供
   `PureServerSignExport` 现场产 70102 四头）以及 Linux `mtop_h3_client`，
   非 root（UID 10001）运行。

在项目根目录构建（`.dockerignore` 已排除 `docs` / `research` / `target` / Windows 构建产物）：

```bash
docker build -f deploy/Dockerfile -t taobao-search-unidbg:1.0.0 .
```

本地跑容器（授权缓存挂载到宿主机以保持跨重启）：

```bash
mkdir -p config/login-auth
docker run --rm -p 9090:9090 \
  -v $(pwd)/config/login-auth:/app/config/login-auth \
  -e JAVA_OPTS="<展开后的 01-configmap.yaml JAVA_OPTS>" \
  -e APP_ARGS="<展开后的 01-configmap.yaml APP_ARGS>" \
  taobao-search-unidbg:1.0.0
```

## 四、Kubernetes 部署

清单位于 `deploy/k8s/`：

| 文件 | 资源 |
|---|---|
| `00-namespace.yaml` | Namespace `taobao-search` |
| `01-configmap.yaml` | `JAVA_OPTS`（`-D` 系统属性）+ `APP_ARGS`（Spring 参数）+ `application.yaml` |
| `02-secret.yaml` | 外接签名服务地址/令牌占位（不保存淘宝登录 Cookie） |
| `03-deployment.yaml` | Deployment：探针、资源限制、ConfigMap/Secret/emptyDir/PVC 挂载 |
| `04-service.yaml` | ClusterIP Service，端口 9090 |
| `05-ingress.yaml` | Ingress（示例域名，需改为你的域名；已加 300s 超时） |
| `06-hpa.yaml` | HPA（单副本：持久化授权 PVC 为 `ReadWriteOnce`） |
| `07-pvc.yaml` | PVC `taobao-search-auth-state`（1Gi，持久化 `config/login-auth/`） |
| `kustomization.yaml` | 一键渲染 |

### 部署步骤

```bash
# 1. 构建并推送镜像
docker build -f deploy/Dockerfile -t <registry>/taobao-search-unidbg:1.0.0 .
docker push <registry>/taobao-search-unidbg:1.0.0

# 2. 修改 deploy/k8s/03-deployment.yaml 中 image 为 <registry>/taobao-search-unidbg:1.0.0

# 3. 仅外接签名服务时设置访问令牌（不保存淘宝登录态；不要提交真实值）
kubectl -n taobao-search create secret generic taobao-search-secret \
  --from-literal=sign-rpc-token='...' \
  --dry-run=client -o yaml | kubectl apply -f -

# 4. 部署
kubectl apply -k deploy/k8s

# 5. 查看状态
kubectl -n taobao-search get pods,pvc
kubectl -n taobao-search logs -f deploy/taobao-search-unidbg
kubectl -n taobao-search port-forward svc/taobao-search-unidbg 9090:9090
```

### 部署前检查

```bash
kubectl kustomize deploy/k8s
kubectl -n kube-system get deploy metrics-server   # HPA 需要 metrics-server
```

## 五、关键配置说明

- **端口**：容器 `9090`，`server.address=0.0.0.0`，Service 端口同为 `9090`。
- **探针**：startup（10s 起，5s×60 = 300s 窗口）、readiness（30s 起，10s 一次）、
  liveness（60s 起，20s 一次），均请求 `/api/health`。unidbg 初始化 + 在线 `repTg/dt`
  注册换取 `SG_INNER_DATA_AVMP` 较慢，故 startup 窗口给足 300s。
- **运行用户**：非 root（UID 10001）；`/tmp/tb_img`（图片上传根目录）与 `/app/target`
  （rootfs 运行态）以 `emptyDir` 挂载可写。
- **持久化登录授权**：`login.cookie-file=/app/config/login-auth/cookies.txt` 与
  `login.auth-file=/app/config/login-auth/auth.json`，由 PVC `taobao-search-auth-state`
  挂载 `/app/config/login-auth`，**Pod 重启 / 滚动升级不丢失**；授权过期时清空缓存并触发
  `/api/login/relogin`（优先 `autoLoginToken` 静默恢复，失败则发短信验证码）。
- **设备画像**：`config/pure-server-device.json` / `pure-server-build.prop` /
  `pure-server-sgext-fields.json` / `pure-server-sg-inner-data-avmp.bin` 随镜像打包，
  均为在线注册/纯服务端模拟资产，不含真机运行态回放。
- **凭据**：登录 Cookie 只写入 PVC，不写入镜像或 ConfigMap；外接签名服务地址/令牌走 Secret。
- **HPA**：因 `ReadWriteOnce` PVC 限制，`maxReplicas=1`；多副本需换 `ReadWriteMany` 并为每副本独立授权缓存。

## 六、验收判据（2026-12-26）

| 检查项 | 期望结果 |
|---|---|
| `/api/health` | `status: UP` |
| `/api/login/status` | `loggedIn=true`、`cookieKeys>0`、`authExpired=false` |
| `POST /api/login/send-code` | `success=true`、`signBackend=h3-pure-server`、`wuaLen=209`、`smsSid` 非空 |
| `POST /api/image_search/path` | `success=true`、`gatewayRet=SUCCESS`、`items` > 0（真实商品标题与 itemId） |
| `mvn -o -B test` | `Tests run: 79, Failures: 0, Errors: 0, BUILD SUCCESS` |

> 语义修正：旧版文档称「419 表示签名层已通过」，这是**错误**的。
> 419 `FAIL_SYS_USER_VALIDATE` 表示网关风控/页面上下文/签名形态仍有不匹配；
> 当前只有 `x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + 真实 `smsSid` / 真实商品条目
> 才算通过。详见 `docs/algorithms/X_MINI_WUA.md` §5.25–§5.27 与 `docs/RESEARCH_REPORT.md`。
