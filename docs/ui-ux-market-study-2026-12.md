# CheeseWAF 控制台界面调研与改版方向

**调研：2026-12-25 · 更新：2026-12-26**

**分支：** `codex/ui-market-study`
**基线：** `origin/dev` / `2fb15d84`

## 结论

已选 **A：清爽的安全运营台**。以用户确认的 1440px 安全概览为基准：沿用 shadcn 组件，采用偏 Google 的明快配色和留白。站点、时间范围和事件筛选参照 Cloudflare 的工作区思路，首页同时保留雷池式的站点与主机资源视角。

第一轮重构覆盖登录、全局导航、概览、事件列表和详情、站点管理与监控告警。策略编辑、首次接入向导是后续方向，本轮没有改检测或策略发布行为。

## 市场观察

这次只按公开官方文档和公开截图梳理产品流程，没有登录商业控制台做同环境对比。以下是能从公开资料核对的工作方式，不是对厂商视觉质量的评判。

| 产品 | 公开资料能确认的模式 | 对 CheeseWAF 的启发 |
| --- | --- | --- |
| Cloudflare WAF | 把全量流量分析和被规则处理的安全事件分开。事件页支持时间范围、过滤、按服务和来源汇总、查看抽样日志、调整列、导出；还可以从当前过滤条件创建规则。 | 「看整体流量」和「查被拦事件」应是两种明确入口；调查结果要能顺手转成规则。不要把分析、事件和规则编辑混成一张大表。 |
| AWS WAF | Web ACL 首页突出流量概览；样本请求页展示规则命中和单条请求细节。官方建议先在测试环境观察，再用 Count 等方式调试，确认后再启用正式阻断。 | 保护策略要有清楚的阶段、作用范围和命中解释。界面应帮助用户先验证，再发布，不能只提供一个危险的「保存」按钮。 |
| Akamai App & API Protector | Security Configuration 和 Security Policy 是核心对象，支持版本记录和回退；分析页支持按攻击类型、动作、主机和策略继续筛选。 | 多站点应有明确的站点/策略上下文。配置发布应显示版本、变更摘要、作用范围和回滚入口。 |
| SafeLine（雷池） | 官方自托管文档按 Application 配置 domain、port 和 upstream；配置后能用攻击样例验证，再从攻击列表查看单条详情。公开版本页把实时大屏和高级统计列为版本能力。 | 自托管产品要把「服务在线、站点已接入、策略生效、数据新鲜」放在显眼位置。新用户先得到可执行的接入和检查步骤。 |

### 可复用的共同点

1. **以任务组织信息。** 先观察流量，再调查事件，再调整规则，最后看发布和运行状态。
2. **调查和处置能接起来。** 从一条命中可以继续看请求、规则、站点和处理动作，不必反复跳页。
3. **策略更改有阶段。** 明确这是草稿、观察、启用还是回滚；展示改变会影响哪些站点。
4. **样本与完整日志要分开说。** 抽样数据不等于全量流量，时间范围和数据新鲜度也要可见。

对 CheeseWAF 特别重要的边界：事件详情要能沿着「请求 → 命中规则 → 站点策略 → 下一步处理」继续查看。每张图和每个列表都要说明时间范围、数据来源，以及数据是抽样还是全量。空图要区分「没有事件」和「日志还没接通」。

### 不建议照搬

- 复杂厂商的多层对象模型和术语。CheeseWAF 的站点、规则和配置应保持更直接。
- 把告警数量、全球攻击图、主机资源和所有趋势图都堆到首页。
- 只用暗色、霓虹色和高饱和图表表达「安全感」。重点是状态清楚、密度合适、颜色有固定含义。

## 重构前的界面盘点

这部分来自代码结构盘点，不代表已经完成浏览器截图审美评审。

- 重构前主导航有 20 个入口，分成「态势 / 安全 / 平台」三组。其中安全组 10 项、平台组 7 项。功能覆盖很全，但更像模块清单，不像操作流程。
- 首页同时放 4 个指标、趋势图、多个时间控制、实时日志和资源信息。信息不少，优先级还可以更明确。
- 日志页工具条横向放了多种筛选，桌面表格有 8 列。常见调查可能需要反复组合筛选、来回跳详情。
- 主题选项有 7 种，页面样式还分布在全局、布局、AI、攻击地图等多份 CSS 中。它们容易让不同页面像几套产品。
- 已有 `shadcn` 组件、主题变量、权限导航和页面行为测试。可以先收敛设计规范，不必推翻组件基础。

代码位置：`web/src/layouts/MainLayout.tsx`、`web/src/pages/Dashboard/DashboardPage.tsx`、`web/src/pages/Logs/LogsPage.tsx`、`web/src/themes/tokens.ts`、`web/src/styles/`。

## 调研时的三个方向

### A．清爽的安全运营台（已选）

- **感觉：** 克制、现代、像成熟的 SaaS 安全控制台；亮色和暗色两套正式主题。
- **外壳：** 收窄左侧导航，高频入口置顶，其余按「事件中心 / 安全防护 / 平台管理」分组。顶栏放工作区、搜索和用户菜单，概览页提供站点和时间选择。
- **首页：** 先显示整体健康、请求量、阻断量和异常变化；下面显示站点风险、最近事件和待处理事项。高级图表放进监控页。
- **日志：** 默认先用少数常见筛选；表格保留关键列。点击事件进入独立详情页，显示请求、命中规则、动作、站点和继续操作。
- **配置：** 表单旁给范围和影响预览；保存前看变更，发布后能看到生效状态和回滚位置。
- **适合：** 日常安全运营、管理多个站点、偶尔维护 WAF 的团队。

### B．SOC 态势指挥台

- **感觉：** 深色优先、高密度、实时数据和地图突出。
- **重点：** 实时流量、攻击来源、告警队列、多站点健康和大屏展示。
- **风险：** 视觉强，但容易让首页变成展示墙；普通管理任务和规则编辑会被实时图表挤开。
- **适合：** 24 小时值守、NOC/SOC 大屏和专门分析人员。

### C．自托管运维向导

- **感觉：** 简洁、一步一步完成接入和检查。
- **重点：** 首页显示「还有什么没配好」：接入站点、校验证书、确认代理链、做一次测试请求、检查拦截记录。
- **风险：** 新用户容易上手，但高频用户可能觉得绕；需要提供一键切换到高级视图。
- **适合：** 单机部署、小团队和首次安装 CheeseWAF 的用户。

## 本轮实现

- **页面框架**：桌面端使用 62px 顶栏和 220px 侧栏。长页面只滚动右侧内容，左侧导航单独滚动，「控制台在线」与版本始终紧贴视口底边。进入新页面后主区回顶，切换筛选不强制回顶。1024px 及以下改用抽屉，关闭时归还焦点。
- **概览**：蓝色请求折线和橙色拦截折线共用时间轴，最近 60 秒单列。右上是威胁圆环，每种类型前都有图标，右下是系统资源。接收到的记录不完整时标明采样范围，不把没取到的时段画成零流量。未启用 Swap 不展示；Windows 使用「页面文件」，不显示 Linux 的 Swap 回收操作。
- **运营路径**：点击威胁类型将站点、时间和分类带入事件列表，从详情返回保留筛选。站点目录可以搜索域名、别名和源站，展开行查看连接信息。监控和概览共用资源组件。
- **交互**：Ctrl / Cmd + K 搜索可访问的页面和数据。外观切换从选择器向外展开，语言切换时文字分层过渡。浏览器不支持页面过渡时使用普通 CSS，系统开启「减少动态效果」时直接切换。
- **登录**：点阵地球、经纬线、节点和弧线使用同一套球面坐标。每个节点取自实际陆地点阵，包含岛屿，转到背面后隐藏。红色节点仅为攻击示意，不代表真实流量或攻击来源。图形不请求外部地图，后台、不可见和减少动态效果时不持续绘制；自定义背景优先。
- **断线**：登录配置加载和控制台健康检查各自在失败后按 5 秒间隔自动重试，最多额外 3 次。登录页仅让按钮内的圆环旋转，502 文案止于 HTTP 状态码。不会重新提交账号密码、验证码或通行密钥。用尽次数后可手动重试。

## 在本机复核

进入 `web` 并安装锁文件依赖后，运行：

```sh
npm run typecheck
npm test -- --maxWorkers=6
npm run test:scripts
npm run build
npm run preview -- --host 127.0.0.1 --port 4186 --strictPort
```

在另一个 PowerShell 窗口进入同一目录，使用已安装的 Edge 运行截图和交互验收：

```powershell
$env:UI_PORT = '4186'
$env:UI_BROWSER = 'msedge'
node scripts/preview-overview.mjs
```

脚本仅打开本机预览，用独立的 Playwright 上下文模拟接口。默认在仓库的 `output/playwright/overview` 下生成截图，也可指定 `UI_OUTPUT`。它检查 320–1920px 的中英文、亮暗色、采样及空结果、Swap 开关、侧栏底边、事件详情返回、站点筛选和登录断线恢复。脚本中的流量和资源数字都是界面演示数据，不进生产包，也不能用于性能比较。

登录点阵是由已有的 `world-atlas` 陆地数据离线生成的。正常构建无需重新采样；更改采样密度时运行 `node scripts/build-login-globe.mjs`，再运行 `npm test -- src/pages/Login/globeGeometry.test.ts` 检查节点在更精细的海岸线内、连线端点跟着球体转动。

## 参考来源

- Cloudflare：[Security Analytics](https://developers.cloudflare.com/waf/analytics/security-analytics/)、[Security Events](https://developers.cloudflare.com/waf/security-events/)、[Custom rules](https://developers.cloudflare.com/waf/custom-rules/)、[Managed rules](https://developers.cloudflare.com/waf/managed-rules/)。
- AWS：[Traffic overview dashboards](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-dashboards.html)、[Security analytics](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-security-analytics.html)、[Testing and tuning](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing.html)、[Sampled requests](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-view-sample.html)。
- Akamai：[Security Configurations](https://techdocs.akamai.com/cloud-security/docs/security-configurations.md)、[Monitor activity](https://techdocs.akamai.com/cloud-security/docs/monitor-activity.md)、[App & API Protector](https://techdocs.akamai.com/cloud-security/docs/app-api-protector.md)。
- SafeLine：[Add Application](https://docs.waf.chaitin.com/en/GetStarted/AddApplication)、[Deploy](https://docs.waf.chaitin.com/en/GetStarted/Deploy)、[版本对比](https://waf-ce.chaitin.cn/version)。

## 调研范围说明

公开文档已核对链接和可见内容。部分厂商的完整控制台需要账户，本文没有登录查看，也没有把营销指标当成同条件性能结果。选型重点是可迁移的交互模式，不是照着某一家重做。
