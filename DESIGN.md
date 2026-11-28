---
name: 云桥远程访问控制台
description: 以行程单组织部署、访问通道与五段诊断的轻量 Web 原型。
colors:
  navy-950: "#102735"
  navy-900: "#18354a"
  navy-800: "#23465d"
  teal-700: "#236b5b"
  teal-600: "#2f7a63"
  teal-100: "#e0f0e9"
  amber-700: "#96601c"
  amber-500: "#c98a2e"
  amber-100: "#f8edda"
  red-700: "#a93b3b"
  red-100: "#f8e5e3"
  blue-100: "#e5edf4"
  bg: "#f3f5f4"
  surface: "#ffffff"
  surface-2: "#f8faf9"
  surface-3: "#edf1ef"
  ink: "#182624"
  ink-2: "#41534f"
  muted: "#5c6e68"
  line: "#dce4e0"
  line-strong: "#c7d3ce"
  focus: "#b95d1e"
  selection: "#d8b86c"
  sidebar-brand-bg: "#1e3c3d"
  sidebar-brand-border: "#426055"
  sidebar-brand-text: "#a8bdb4"
  sidebar-text: "#b8cbc2"
  sidebar-text-muted: "#b7c8c0"
  sidebar-hover: "#213d43"
  sidebar-active: "#2a4a4b"
  sidebar-active-border: "#86c2a7"
  sidebar-count: "#35524f"
  sidebar-warning: "#e0a74f"
  sidebar-prototype: "#d5a34d"
  sidebar-action: "#b9ded0"
  sidebar-action-hover: "#d0eee0"
  sidebar-border: "#34504b"
  sidebar-device-icon: "#a9c8bc"
  sidebar-device-meta: "#9eb4aa"
  sidebar-link: "#b9d4c9"
  sidebar-dark-action: "#a5d2c0"
  success-dot: "#4a9c75"
  code-text: "#d5e4dc"
  code-action: "#c0d7cd"
  code-action-border: "#426058"
  code-action-bg: "#213c37"
  code-action-hover: "#31524a"
  overlay-backdrop: "rgba(9, 24, 25, .55)"
  overlay-scrim: "rgba(6, 20, 21, .48)"
  control-shadow: "rgba(0,0,0,.18)"
  drawer-shadow: "rgba(0,0,0,.24)"
typography:
  role-title:
    fontSize: "30px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  role-title-mobile:
    fontSize: "26px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  connector-title:
    fontSize: "24px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  connector-title-mobile:
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  mobile-title:
    fontSize: "23px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  brand-title:
    fontSize: "21px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: ".08em"
  success-title:
    fontSize: "20px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: "0em"
  summary-value:
    fontSize: "19px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: "0em"
  summary-value-mobile:
    fontSize: "17px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: "0em"
  panel-title:
    fontSize: "15px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: "0em"
  body-small:
    fontSize: "13px"
    fontWeight: 500
    lineHeight: 1.55
    letterSpacing: "0em"
  code-value-mobile:
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.6
    letterSpacing: ".04em"
  display:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "27px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  ui-label:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.55
    letterSpacing: "0em"
  meta:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.55
    letterSpacing: "0em"
rounded:
  xs: "5px"
  sm: "6px"
  control: "7px"
  compact: "8px"
  nested: "9px"
  md: "10px"
  badge: "12px"
  lg: "14px"
  pill: "20px"
  circle: "50%"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.navy-900}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "38px"
  button-primary-hover:
    backgroundColor: "{colors.navy-800}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "38px"
  button-secondary:
    backgroundColor: "{colors.teal-100}"
    textColor: "{colors.teal-700}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "38px"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    padding: "9px 11px"
    height: "40px"
  panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "20px"
  status-chip:
    backgroundColor: "{colors.teal-100}"
    textColor: "{colors.teal-700}"
    rounded: "20px"
    padding: "3px 8px"
    typography: "{typography.meta}"
---

# 云桥设计系统

## Overview

云桥是 Operate 模式的远程访问控制台原型，采用“管理中心 / 连接端”双角色。视觉结构服务于四件事：选择角色、绑定设备、创建并同步通道、定位并修复异常。页面不使用“指标大屏”作为首要叙事，而以行程单组织本地服务、本地连接器、设备专属 frps 实例、通道注册和公网入口。

数据面采用路线 A：官方 frp 0.72.0 二进制 + 自研控制面 + Server Plugin，不修改 frp 源码。管理中心是唯一配置真相源；每台连接设备使用独立 frps 实例、token、bindPort 和端口范围。连接端默认只读，只负责执行配置并回报实际生效版本。

本设计系统只覆盖已实现的轻量 Web 原型。Go 静态服务源码存在，但当前环境没有 Go 编译器，未验证 Go 构建；真实 frpc/frps、生产部署和网络性能不在本原型验收范围内。所有业务数据为模拟数据，公网地址使用 `.example`，不建立真实隧道。

核心约束：

- 先任务、后指标：首屏依次呈现异常、行程和最近通道，统计信息置于其后。
- 状态必须有证据：进程运行、代理注册、外部可达和未检测分别表达，不能混为“正常”。
- 原生轻量：无 Electron、无外部字体或运行时前端依赖，Web 资源可由 Go embed 打包。
- 可操作且可键盘使用：抽屉和向导均有明确焦点契约。

## Colors

### 基础色与层次

- `navy-950` 用于固定侧栏，`navy-900` 用于主要操作，`navy-800` 用于主要操作的悬停状态。
- `bg`、`surface`、`surface-2`、`surface-3` 构成工作区、卡片、页脚和次级区域的中性层次。
- `ink` 承担主要文字，`ink-2` 承担正文与表单标签，`muted` 只承担辅助信息，不使用过浅灰色。
- `line` 与 `line-strong` 负责边界和分隔，不靠大面积阴影区分结构。

### 语义色

- 青绿色 `teal-600/teal-700/teal-100`：正常路径、成功状态、当前选择和成功提示。
- 琥珀色 `amber-500/amber-700/amber-100`：待处理、警告和需要注意的模拟标识。
- 红色 `red-700/red-100`：阻断、错误和失败节点。
- 蓝色 `blue-100`：说明性信息和部署提示。

成功提示必须使用 `alert-success`，不能复用琥珀色的默认警告样式。停用、等待和未检测采用中性样式，不显示为成功。

### 深色主题

实现使用独立的 `[data-theme="dark"]` 变量组，继承相同语义关系。当前仅验证了主题切换，未完成全页对比度专项验收，新增页面必须单独检查文字、边界和状态色。

## Typography

使用系统无衬线字体，避免外部字体加载和跨平台回退差异。显示、正文、UI 标签和元信息共享同一字体家族，以字号和字重建立层级，不使用展示字体、斜体装饰或全大写标签。

- 页面标题使用 `typography.display`。
- 正文使用 `typography.body`。
- 表单标签和关键控件文字使用 `typography.ui-label`。
- 最近检测、延迟、辅助说明等使用 `typography.meta`，不得低于 11px。
- 地址、流量、端口和时间使用等宽数字特性；代码与原始配置才使用等宽字体。
- 标题保持短句，按钮使用明确动作，错误文案同时说明问题和恢复动作。

## Layout

### 桌面结构

- 固定深色侧栏宽约 246px，工作区位于其右侧。
- 顶栏高 64px，承载面包屑、模拟标识和主题切换。
- 主内容最大宽度 1540px，桌面内边距约 28–30px。
- 首屏以异常提示、五节点行程、最近通道为主，快速操作和最近事件作为侧栏补充。
- 统计条在主内容之后，不能重新移回首屏任务区。

### 双角色结构

- 首次启动展示角色选择，不根据公网 IP 猜角色：管理中心（含中转主机）或连接端。
- 管理中心菜单为：概览、访问通道、设备管理、诊断中心、设置。
- 设备页同时展示管理状态、专属 frps 实例、要求版本、实际生效版本和撤销入口。
- 连接端无侧栏管理菜单：未绑定时只显示管理地址和接入材料；绑定后只显示管理中心地址与状态、只读公网映射和帮助。
- 连接端不提供通道创建或编辑；管理中心连接可编辑，本地解绑必须确认、停止引擎并保留备份，不宣称管理中心设备已撤销。

### 行程单

五节点依次为：本地服务、本地连接器、设备专属 frps 实例、通道注册、公网入口。节点之间用细线连接，当前节点、成功节点、错误节点和未检测节点分别使用不同语义。长域名在窄列中省略，保留完整地址于可访问的标题属性与复制操作。

### 响应式

- 1180px 以下：双栏内容转为单栏，侧栏辅助区域可再分两列。
- 900px 以下：桌面表格切换为通道卡片，主内容间距收窄。
- 720px 以下：侧栏变为移动抽屉，顶栏出现菜单按钮；向导改为全屏，表单单列。
- 420px 以下：保留关键操作与异常信息，向导步骤只展开当前步骤名称，统计为 2×2，不纵向挤占任务区。

## Elevation & Depth

层级主要依靠背景色、细线和间距建立。卡片使用轻微偏移与柔和模糊阴影，对话框使用更明显的浮层阴影。禁止硬偏移块影、零偏移彩色光晕和以装饰为目的的玻璃模糊。

- 普通卡片使用 `shadow-sm`。
- 对话框和 Toast 使用 `shadow-md`。
- 抽屉遮罩只用于区分前后任务层，不能替代焦点隔离。
- 过渡以 150–250ms 为主，只表达状态变化、展开和反馈，不安排页面入场编排。系统减少动态效果设置和手动设置均必须生效。

## Shapes

- 小控件、按钮和输入框使用 `rounded.sm`。
- 面板与提示使用 `rounded.md`，大型对话框使用 `rounded.lg`。
- 节点和状态图标使用圆形，状态标签使用胶囊形，不把主要面板全部做成胶囊。
- 图标统一使用内联 SVG 线性图标，不用 Emoji 或 Unicode 字符代替图标。
- 选中状态通过边框、背景和文字共同表达，不单独依赖颜色。

## Components

### 按钮与输入

- `button-primary`：每个任务区域一个主要动作，如“新建访问通道”。
- `button-secondary`：部署、检测等次级动作。
- 普通按钮高度 38px，小按钮 31px，大按钮 44px；包含默认、悬停、按下、禁用和加载状态。
- 输入框最小高度 40px，聚焦有边框和焦点环；错误字段使用 `aria-invalid`，错误提示紧邻字段。
- 开关使用真实 checkbox，保留键盘焦点样式。

### 导航与移动抽屉

- 当前导航使用背景、文字和左侧标识共同表达。
- 移动抽屉关闭时 `sidebar.inert=true`，防止不可见控件进入 Tab 顺序。
- 打开时工作区隔离，焦点进入显式关闭按钮；Escape、关闭按钮和遮罩均可关闭。
- 关闭后焦点返回菜单按钮，桌面不显示移动关闭按钮。

### 状态标签

- `status-chip` 使用语义色，不在窄列中换行。
- 通道状态至少区分正常、需要处理、已停用；检测阶段至少区分已通过、需要处理、未检测。
- 空状态提供下一步动作，不只显示“暂无数据”。

### 面板与行程

- 面板用于同类任务，不嵌套无意义卡片。
- `journey` 组件由五个节点组成，节点间线条只表示路径，不代表额外性能指标。
- 诊断 `stage` 复用同一节点语义，支持内联展开检测结果、证据和修复动作。
- 成功、错误、等待与未检测不能只通过颜色区分，还需图标和文字。

### 向导与对话框

- 新建通道使用三步向导，部署中转站使用独立三步向导。
- 对话框只用于需要连续专注的任务，不把普通说明全部弹窗化。
- 每次内容重建后恢复先前字段；字段不存在时聚焦当前步骤第一个表单控件；校验失败时聚焦错误或恢复动作。
- 关闭对话框后焦点返回触发控件；定时器与对话框生命周期分离，关闭不会误报操作成功。

### 统计与反馈

- `summary-strip` 位于任务内容之后，桌面为横向统计，手机为 2×2。
- Toast 用于复制、保存、检测完成等短反馈，不替代字段级错误。
- 骨架动画只执行一次，不使用无限滚动效果。

## Do's and Don'ts

### Do

- 始终使用“管理中心、连接端、设备专属 frps 实例、访问通道”等中文产品语言。
- 把真实检测证据与模拟数据标识放在用户能看到的位置。
- 将配置校验、备份、写入、reload/重启和状态读取分成明确步骤。
- 首条 HTTP 通道的公网 URL 必须包含实例专属 `vhostHTTPPort`，并与管理中心 HTTPS 分开表达；M1 不开放 TCP 或 Windows 连接端。
- 公网 HTTP 入口的成功证据使用 `HTTP 200`，异常使用 DNS、连接超时、502 或端口未放通；不得与管理中心 HTTPS、frpc↔frps TLS 或证书错误混写。
- 创建向导只提供 HTTP 通道，TCP 在核心验收后开放。
- 保留空、加载、错误、禁用、未检测和成功状态。
- 新增页面继续复用行程、状态、表单和焦点契约。

### Don't

- 不把 frpc 进程启动或 `/healthz` 返回正常误写成“公网可用”。
- 不把空代理状态或未执行检测显示为“全部正常”。
- 不只输入短数字码作为绑定凭据；绑定必须包含管理端 HTTPS 地址和高熵接入码。
- 不把“管理连接在线”误写成“通道全部健康”。
- 不只撤销管理 token 就声称数据面已断开；必须停止设备专属 frps 实例并验证撤销状态。
- 不把连接端未知字段静默合并进受管配置，形成第二真相源。
- 不用统计卡片、进度环或图表替代用户真正需要完成的任务。
- 不宣称 KCP、QUIC、压缩、连接池或 UI 必然提速。
- 不把原型中的 `.example` 地址、模拟凭据或模拟检测用于生产。

## Evidence & Verification

- 浏览器自动验收：53/53 通过，见 `.impeccable/review/browser-results.json`。
- 设计机械检测：`impeccable detect` 返回空数组。
- 独立复核：verdict `ship`，HTTP 数据面模型、Windows 平台范围和窄屏排版三项修复均为 resolved。
- `role-choice.png` 为首次角色选择；`desktop.png`、`mobile.png` 为管理中心初始状态：5 条通道、2 台连接设备。
- `pair-code.png` 为管理中心生成管理地址与 128 bit 接入码。
- `connector.png` 与 `connector-mobile.png` 为第三台设备绑定成功后的只读控制台。
- `devices.png` 为新设备移除后的墓碑状态：专属 frps 实例已停止，其余两台设备不受影响。
- `wizard.png` 为包含归属设备的创建流程；`diagnostics.png` 为异常修复后的状态。
- 未验证：Go 编译、真实 frp 与部署、网络性能、读屏、200% 缩放、真实触屏及暗色全页对比度。
