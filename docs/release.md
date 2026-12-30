# 发布、升级与回滚

## 版本规则

正式版本使用 `vMAJOR.MINOR.PATCH` 标签，例如 `v1.2.0`。Beta 版本使用当前产品版本派生的 `vMAJOR.MINOR.PATCH-beta` 标签，例如 `v1.2.0-beta`；Beta 会发布为普通 GitHub Release（不标记为 pre-release），但不会覆盖 GitHub Latest。

`MAJOR` 表示不兼容的配置、数据库或 API 变化。`MINOR` 表示向后兼容的功能增加。`PATCH` 表示向后兼容的修复。

`dev`、`canary` 和 `master` 只用于开发、预览和稳定分支构建。它们不是正式版本标签。

分支推送只生成并校验构建产物，不会自动创建 Alpha 预发布。只有在 GitHub Actions 中手动运行工作流，并明确将 `publish_prerelease` 设为 `true`，才允许从 `canary` 或 `master` 发布 Alpha；稳定版和 Beta 发布均要求精确版本标签指向受保护的 `master` 提交，并经过 `publish-release` 环境审批。

稳定 `vMAJOR.MINOR.PATCH` 和 Beta 版本采用服务器优先档位：工作流只生成 Linux x86_64、Linux ARM64 和 Linux LoongArch64 归档，并要求 `SHA256SUMS`、Sigstore 签名和 SBOM 校验。服务器版不依赖 Windows Authenticode 或 macOS Developer ID 凭据。

分支和手动工作流可以使用完整档位生成 Windows 与 macOS 操作端包。它们没有稳定服务器版的交付保证，可能没有平台签名；下载后先核对 `SHA256SUMS`。这类可选包不能改变稳定版的服务器交付范围。

管理端的 MapLibre 浏览器依赖是按需加载的单体 chunk，不会进入首屏预加载。构建会为该依赖保留单独的 1 MiB 上限，并对其他异常大的 JavaScript chunk 直接失败；因此看到 MapLibre 体积预算而不是首屏告警时，应先检查懒加载和预算门禁。

## 发布正式版本

在本地核验归档或生成发布依赖清单时，需要 Bash 和 Python 3.9 或以上版本。生成清单还需要仓库指定版本的 Syft。

1. 确认 `dev` 的检查全部通过，并按项目分支规则逐级合入 `canary` 和 `master`。
2. 确认标签版本与 `scripts/ci/product-version` 一致，再在 `master` 当前提交上创建并推送 `vMAJOR.MINOR.PATCH` 或 `vMAJOR.MINOR.PATCH-beta` 标签。Beta 后缀只允许精确的 `-beta`。工作流会在打包前重新核对版本和 `master` 提交。发布前还会解析 GitHub 上的标签对象；带注释的标签会先解析到最终提交。任一结果不一致，工作流都会停止。
3. 标签工作流先生成 Linux 压缩包、安装脚本、初始 `SHA256SUMS` 和发布清单。核对三个归档的摘要及文件列表，确认 `VERSION`、`release.json` 和发布清单中的版本、提交一致。此时还没有 SBOM 或签名。
4. 核对无误后，审批仅允许 `v*` 标签使用的 `publish-release` 环境。工作流生成源码和程序依赖清单，重新计算 `SHA256SUMS`，再对这三份文件逐个签名并验签。任一步失败都不会创建正式版。
5. 发布后下载并核对签名、最终 `SHA256SUMS` 和目标平台压缩包，执行启动、升级和回滚验证。桌面操作端包不在这次交付范围内。

从 0.4.8 开始，`cheesewaf.cdx.json` 必须包含源码依赖。`cheesewaf-artifacts.cdx.json` 来自三种架构归档里的网关与实验性 EDR 程序，不是对压缩包目录的空扫描。发布脚本只读取这六个程序，不运行它们；它会核对架构、SHA-256、主模块、标准库及网关的第三方依赖。程序清单不替代前端依赖清单，前端依赖见源码 SBOM。稳定版和 Beta 不接受空清单或降级；只有手动发布的 Alpha 可以在程序扫描失败时改附文件摘要清单 `artifacts.manifest.json`。

Sigstore 验证会绑定当前标签对应的工作流身份，例如 `.github/workflows/ci.yml@refs/tags/v0.3.9` 或 `.github/workflows/ci.yml@refs/tags/v0.3.9-beta`。脚本不会接受同一仓库中其他版本标签的签名身份。

Syft 1.58 输出的文件名以虚拟根目录为起点（例如 `/go.mod`）。发布脚本兼容旧版的绝对路径，核对文件确实位于扫描目录后，再把文件名转成相对路径。若多个文件项指向同一路径，发布会停止。

如果同名稳定 Release 已存在，脚本只下载并验证现有文件。它不会重新生成 SBOM、替换文件或改写发布说明。远端文件缺失、多出未登记文件或内容与当前归档不一致时，发布会停止。

正式版本的发布说明应记录数据库版本、配置兼容性和已知限制。不要用开发分支构建替代正式版本。

## 升级前备份

升级前停止写入，备份配置文件和 SQLite 数据库：

```bash
sudo systemctl stop cheesewaf
sudo install -d -m 750 /var/backups/cheesewaf
sudo cp -a /usr/local/bin/cheesewaf /var/backups/cheesewaf/cheesewaf-$(date -u +%Y%m%dT%H%M%SZ)
sudo cp -a /etc/cheesewaf /var/backups/cheesewaf/config-$(date -u +%Y%m%dT%H%M%SZ)
sudo cp -a /var/lib/cheesewaf/cheesewaf.db /var/backups/cheesewaf/cheesewaf-$(date -u +%Y%m%dT%H%M%SZ).db
```

备份完成后再替换二进制（或执行安装脚本升级，安装脚本会在停服后备份旧二进制、systemd 单元、Web 静态资源和目录权限并在失败时自动回滚，但不会备份 SQLite 数据库，因此数据库仍必须提前备份）。启动新版本时，SQLite 会在事务内按 `PRAGMA user_version`（当前版本为 10）执行迁移。迁移失败会回滚本次数据库改动，服务不会继续使用不完整的数据库。

## 升级后检查

同步更新后端和管理端的 `web/dist`，再检查登录与访客验证。使用自定义客户端时请注意：

- 管理端登录按接口返回的 `mode` 展示验证方式。验证成功后，`expires_in_ms` 表示凭据的剩余有效毫秒数；收到 `429` 或 `503` 且包含 `Retry-After` 时，等待对应秒数后再试。同一浏览器的多个标签页可以分别保留一次性登录回执，仍受原有配额限制。
- 访客端 Bot 验证码仍默认关闭。启用后，如果升级列表包含不同类型的交互，高风险访问可能需要连续完成两次验证。第一步返回 `202` 和 `data.next` 时表示还需继续验证，不代表已放行。内置页面会自动切换。
- 访客验证接口返回 `503` 且 `data.retryable` 为 `true` 时，可按 `Retry-After` 等待后手动重试同一份验证答案。重试不会延长有效期。其他失败请按提示重新获取验证题，不要自动重放原始业务请求。
- 未设置 `protection.bot.image_captcha_length` 时，图形码默认长度由 6 位改为 4 位。`captcha_escalation_types` 的新默认值是 `[shape_slider, rotate, text_click]`。已明确配置的有效长度与非空升级列表会保留。

从 0.4.7 开始，Linux 服务器归档内附 `experimental/cheesewaf-edr-sidecar`，安装脚本和 systemd 服务都不会自动启动它。可在解压目录执行 `./experimental/cheesewaf-edr-sidecar --describe`，核对插件标识 `edr-waf-correlation`、版本 `1.1.0` 及六条规则。这只验证二进制和协议描述，不能证明已有宿主接入事件。

开启自动审核的站点在启动时和运行中会重试未完成的自动决定。队列满或站点配置暂时读不到时，系统保留任务，不把读取失败当作关闭自动审核。接管和清理完成前，人工决定可能提示任务正被处理，请稍后重试。

升级前先确认是否有受信任的内部 Next.js 请求通过公网代理。需要观察时，将对应站点的 `waf.attack_guard` 设为 `monitor`，看过命中记录后再决定是否恢复 `inherit`。如启用了回源并发上限，关注 `origin_capacity` 记录；设 `waf.performance.max_origin_inflight: 0` 可单独取消上限，无需关闭 WAF。


```bash
sudo systemctl start cheesewaf
curl --fail --cacert /var/lib/cheesewaf/certs/admin-ca.crt https://127.0.0.1:9443/health/ready
sudo journalctl -u cheesewaf -n 100 --no-pager
```

也可直接执行内置就绪探针 `cheesewaf --config /etc/cheesewaf/cheesewaf.yaml --data-dir /var/lib/cheesewaf healthcheck`。确认管理面可访问、站点配置数量正确、规则数量正确，并检查迁移错误。升级后不要删除旧备份。

## 回滚

如果新版本无法启动，先停止服务，再恢复同一时间点的二进制、Web 静态资源、配置和数据库备份。不要让旧版本打开已经由新版本升级过的数据库；如果数据库版本更高（例如已执行到 schema version 10），旧版本会因 `ErrSQLiteSchemaTooNew` 拒绝启动。

```bash
sudo systemctl stop cheesewaf
sudo install -m 0755 /var/backups/cheesewaf/cheesewaf-YYYYMMDDTHHMMSSZ /usr/local/bin/cheesewaf
sudo cp -a /var/backups/cheesewaf/cheesewaf-YYYYMMDDTHHMMSSZ.db /var/lib/cheesewaf/cheesewaf.db
sudo rm -rf /etc/cheesewaf
sudo cp -a /var/backups/cheesewaf/config-YYYYMMDDTHHMMSSZ /etc/cheesewaf
sudo systemctl start cheesewaf
```

恢复后再次检查 `/health/ready` 接口和日志。保留失败版本的日志，便于定位迁移或配置兼容问题。
