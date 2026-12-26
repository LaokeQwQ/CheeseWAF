# CheeseWAF 控制台界面调研与改版方向

**日期：2026-12-25**

**分支：** `codex/ui-market-study`
**基线：** `origin/dev` / `2fb15d84`

## 结论

我建议走 **A：清爽的安全运营台**，再借用少量 C 的引导式配置。

先不要把每个功能页都重画一遍。第一轮聚焦全局导航、首页和日志调查：先让人更快看懂状态、找到事件、判断下一步，再统一剩余设置页。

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

## 当前界面盘点

这部分来自代码结构盘点，不代表已经完成浏览器截图审美评审。

- 主导航目前有 20 个入口，分成「态势 / 安全 / 平台」三组。其中安全组 10 项、平台组 7 项。功能覆盖很全，但更像模块清单，不像操作流程。
- 首页同时放 4 个指标、趋势图、多个时间控制、实时日志和资源信息。信息不少，优先级还可以更明确。
- 日志页工具条横向放了多种筛选，桌面表格有 8 列。常见调查可能需要反复组合筛选、来回跳详情。
- 主题选项有 7 种，页面样式还分布在全局、布局、AI、攻击地图等多份 CSS 中。它们容易让不同页面像几套产品。
- 已有 `shadcn` 组件、主题变量、权限导航和页面行为测试。可以先收敛设计规范，不必推翻组件基础。

代码位置：`web/src/layouts/MainLayout.tsx`、`web/src/pages/Dashboard/DashboardPage.tsx`、`web/src/pages/Logs/LogsPage.tsx`、`web/src/themes/tokens.ts`、`web/src/styles/`。

## 三个可选方向

### A．清爽的安全运营台（推荐）

- **感觉：** 克制、现代、像成熟的 SaaS 安全控制台；亮色和暗色两套正式主题。
- **外壳：** 收窄左侧导航，按「总览 / 防护 / 调查 / 系统」分组。顶栏固定站点切换、运行状态、搜索和用户菜单。
- **首页：** 先显示整体健康、请求量、阻断量和异常变化；下面显示站点风险、最近事件和待处理事项。高级图表放进监控页。
- **日志：** 默认先用少数常见筛选；表格保留关键列。点击事件打开右侧详情，显示请求、命中规则、动作、站点和继续操作。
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

## 我建议的组合

选 **A** 作为整套产品的主方向，只把 **C 的新手引导**放在站点接入和首次检查流程里。不要把 A、B、C 三种视觉风格混在同一个首页。

第一轮只改三个垂直切片：

1. **全局框架：** 导航分组、站点上下文、状态栏、间距和颜色语义。
2. **首页：** 明确「保护是否正常、哪里出问题、下一步是什么」。
3. **日志调查：** 常用筛选、清楚的事件详情、从事件进入规则或站点。

确认方向后，再改站点详情和各类策略页。API、权限和安全逻辑先不动。

## 已确认方向与当前实现

产品方向已按用户反馈收敛为：**shadcn 风格的现代底座、极客但稳重、借 Google 的清晰与克制，同时保留 Cloudflare 的工作区语境和 SafeLine 的运维布局感**。这是风格组合，不宣称是任何品牌的官方设计系统复刻。导航中不采用生硬的「调查」标签，事件入口统一称为「事件中心」。

本轮已在独立分支 `codex/ui-market-study` 落地一组可评审的纵向改版：

- 全局导航分组、顶栏页面上下文，以及亮/暗两套较克制的主题变量。
- 首页 KPI、流量趋势折线图、实时面板和最近安全事件；威胁分布与资源区互换顺序，且**每种威胁类型标签前都有对应类别图标**，不是只给卡片标题加图标。
- Swap 未启用（`swap_total <= 0`）时不渲染 Swap 指标和「回收 Swap」操作；启用时显示指标。Windows 的页面文件单独显示为「页面文件」，只在 Linux 提供「回收 Swap」，避免把平台不支持的操作放进控制台。
- 威胁分布统一规范化类别键，过滤 `proxy_error`、`ui_error`、`adapter_telemetry`、正常请求和检测预算内部状态；`apisec`、`shellshock`、`tamper`、`waiting_room` 等后端类别有独立本地化文案和图标。
- 登录页连接后端失败后的重试态动画，遵守 `prefers-reduced-motion`。
- 日志工具栏的初步收敛与中英文导航/页面文案。

已做的浏览器尺寸核验：1440、1024、390px 均无整页横向溢出；亮/暗主题均有覆盖；威胁类型长名称在 390px 下可换行，图标和数字列不被挤出；Linux Swap 启用显示且可回收、未启用隐藏，Windows 页面文件仅显示指标；折线点和时间刻度均按等距时间桶绘制，图表提供总量和峰值读屏描述。验证结果：`npm run typecheck`、4 个目标测试文件 46 项、完整 Vitest 76 个文件 589 项、`npm run build` 和构建预算均通过。

## 验收建议

- 常见任务：首页定位异常、从日志找到命中规则、判断哪个站点受影响、创建或调整一条规则。
- 覆盖 1440、1280、1024 和 390 像素宽度；侧栏、表格和详情面板在窄屏有明确行为。
- 可键盘完成导航、过滤和详情查看；颜色状态之外还要有文本或图标提示。
- 亮色与暗色共用语义颜色；危险动作有范围预览和确认。
- 建立关键页面截图基线；保留现有行为测试，并补主要任务流测试。

## 参考来源

- Cloudflare：[Security Analytics](https://developers.cloudflare.com/waf/analytics/security-analytics/)、[Security Events](https://developers.cloudflare.com/waf/security-events/)、[Custom rules](https://developers.cloudflare.com/waf/custom-rules/)、[Managed rules](https://developers.cloudflare.com/waf/managed-rules/)。
- AWS：[Traffic overview dashboards](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-dashboards.html)、[Security analytics](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-security-analytics.html)、[Testing and tuning](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing.html)、[Sampled requests](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-view-sample.html)。
- Akamai：[Security Configurations](https://techdocs.akamai.com/cloud-security/docs/security-configurations.md)、[Monitor activity](https://techdocs.akamai.com/cloud-security/docs/monitor-activity.md)、[App & API Protector](https://techdocs.akamai.com/cloud-security/docs/app-api-protector.md)。
- SafeLine：[Add Application](https://docs.waf.chaitin.com/en/GetStarted/AddApplication)、[Deploy](https://docs.waf.chaitin.com/en/GetStarted/Deploy)、[版本对比](https://waf-ce.chaitin.cn/version)。

## 调研范围说明

公开文档已核对链接和可见内容。部分厂商的完整控制台需要账户，本文没有登录查看，也没有把营销指标当成同条件性能结果。选型重点是可迁移的交互模式，不是照着某一家重做。
