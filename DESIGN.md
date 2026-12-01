---
name: 云桥管理中心 · Finesse 石墨琥珀控制台
description: 用户确认的 Finesse 方向：石墨深灰、左侧窄导航、琥珀金关键动作，高密度但克制的产品后台；仅用于独立原型。
colors:
  page: "#08090f"
  surface: "#12141c"
  surface-soft: "#161923"
  panel-2: "#1a1d27"
  ink: "#eceef5"
  ink-2: "#a8adbd"
  muted: "#848aa0"
  accent: "#e8a33d"
  accent-hover: "#f0b75b"
  accent-text: "#f0b75b"
  on-accent: "#141008"
  success: "#3fcb86"
  warning: "#e8a33d"
  danger: "#ff5f56"
  focus: "#e8a33d"
  line: "rgba(255, 255, 255, .07)"
  line-strong: "rgba(255, 255, 255, .14)"
  health: "#1a1d27"
  light-page: "#f4f0e9"
  light-surface: "#fbf8f2"
  light-surface-soft: "#f7f3ec"
  light-panel-2: "#faf6f0"
  light-ink: "#1f1710"
  light-ink-2: "#4a3f34"
  light-muted: "#6f6253"
  light-accent: "#d99a2b"
  light-accent-hover: "#c48617"
  light-accent-text: "#87560c"
  light-success: "#287548"
  light-warning: "#87560c"
  light-danger: "#a33b32"
  light-focus: "#b77a16"
  shadow-sm: "0 1px 3px rgba(12, 14, 28, .30)"
  shadow-md: "0 40px 90px -50px rgba(12, 14, 28, .75)"
  overlay: "rgba(8, 9, 15, .72)"
typography:
  display:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "26px"
    fontWeight: 750
    lineHeight: 1.25
    letterSpacing: "-0.03em"
  display-mobile:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "24px"
    fontWeight: 750
    lineHeight: 1.25
    letterSpacing: "-0.03em"
  dialog-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "21px"
    fontWeight: 700
    lineHeight: 1.3
    letterSpacing: "-0.025em"
  brand:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "20px"
    fontWeight: 750
    lineHeight: 1.15
    letterSpacing: ".04em"
  brand-mobile:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "18px"
    fontWeight: 750
    lineHeight: 1.15
    letterSpacing: ".04em"
  panel-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "15px"
    fontWeight: 700
    lineHeight: 1.55
    letterSpacing: "-0.01em"
  section-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.55
    letterSpacing: "0em"
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  control:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"
    fontSize: "13px"
    fontWeight: 600
    lineHeight: 1.55
    letterSpacing: "0em"
  label:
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
  code:
    fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
rounded:
  track: "8px"
  xs: "4px"
  small: "10px"
  control: "12px"
  nested: "16px"
  panel: "18px"
  pill: "20px"
  dialog: "22px"
  circle: "50%"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "18px"
  xl: "26px"
components:
  sidebar:
    backgroundColor: "{colors.page}"
    textColor: "{colors.muted}"
    width: "232px"
    padding: "22px 16px 16px"
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
    height: "36px"
  button-primary-hover:
    backgroundColor: "{colors.accent-text}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
    height: "36px"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
    height: "36px"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "9px 11px"
    height: "42px"
  panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.panel}"
    padding: "17px 18px"
  dialog:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.dialog}"
    padding: "0"
  status-chip:
    backgroundColor: "{colors.panel-2}"
    textColor: "{colors.muted}"
    rounded: "20px"
    padding: "3px 8px"
    typography: "{typography.meta}"
  form-zone:
    backgroundColor: "{colors.panel-2}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.nested}"
    padding: "17px"
---

# 云桥管理中心 · Finesse 石墨琥珀控制台

## Overview

用户已确认 Finesse 设计提案：石墨深灰、左侧窄导航、琥珀金关键动作、精密仪器感。当前只实现 `prototype/manager-finesse/` 独立可点击原型，正式管理中心待用户确认后改造。

## Colors

- 使用 Finesse 产品色板中的 **Midnight & Amber** 作为基础，页面、面板、输入框均为带琥珀色倾向的中性色，不使用纯黑或纯白。
- 琥珀金是品牌主色，只用于当前导航、主按钮、图标、链接与关键地址；填充按钮上的文字始终为近黑，保证对比度。
- 成功使用独立绿色，警告使用琥珀色，错误使用珊瑚红；品牌色不承担错误语义。
- 边框统一为低透明度细线，阴影向页面色相偏移；没有渐变卡片、发光面板或紫蓝装饰。
- 浅色模式重新派生整组背景、文字、边框和状态色，不是简单反相。

## Typography

- 页面标题使用 `display`，手机使用 `display-mobile`，不采用品牌宣传页的大字号。
- 品牌、面板、正文、控件、标签、辅助信息使用 `brand`、`panel-title`、`body`、`control`、`label`、`meta`。
- 端口、地址、版本和原始接入材料使用等宽数字或 `code`，功能文字不低于 11px。
- 标题使用 `text-wrap: balance`，多行说明使用 `text-wrap: pretty`，避免孤字和不自然断行。

## Layout

### 桌面

- 固定左侧 232px 导航，右侧为管理中心工作区；导航包含图标和中文标签，不发明新的导航方式。
- 顶部 64px 命令栏展示当前页面、原型标识、帮助和主题切换。
- 工作区采用左主右辅：待处理与通道为主，设备状态与最近操作为辅。
- 表格行保持紧凑，通道表和设备表使用独立列宽；操作按钮右对齐，状态详情按需展开。

### 移动

- 侧栏转换为顶部品牌与横向导航，命令栏不再吸顶，避免多个粘性层互相覆盖。
- 表格切换为卡片列表，表单左右分区改为上下排列。
- 手机按钮和图标点击区域不低于 44px；保留“交互原型 · 示例数据”标识。

## Elevation & Depth

- 面板使用 whisper shadow，弹窗和提示使用大阴影；阴影均有偏移和柔和模糊。
- 主按钮只保留轻微琥珀色阴影，不使用霓虹光晕、玻璃拟态或装饰性渐变。
- 动效只用于按钮、提示和状态反馈，不做滚动特效或动态背景；系统减少动态效果设置必须生效。

## Shapes

- 控件使用 `rounded.control`，诊断和表单分区使用 `rounded.nested`，面板使用 `rounded.panel`，弹窗使用 `rounded.dialog`。
- 状态标签使用胶囊，阶段节点使用圆形；图标统一内联 SVG、1.7 描边。
- 品牌图标为琥珀软底上的桥接符号，不使用 Emoji 或外部图片。

## Components

### 导航与列表

- 当前导航使用琥珀软底、文字和圆点共同表达，不只依赖颜色。
- 通道列表保留名称、公网入口、归属设备、本地目标、状态和操作；设备列表保留管理状态、专属实例、版本和撤销。
- 空状态包含下一步动作；无数据时不使用空白表格。

### 表单与诊断

- 新建/编辑通道继续使用左侧公网、右侧远程归属与本地配置，字段标签位于输入框上方。
- 状态监测保留五段证据，未验证使用中性色，不伪造公网通过。
- 复制与重检提示位于当前弹窗内部上层，只保留最新一条，几何位置必须落在弹窗矩形内。

### 设置与帮助

- 设置页只保留刷新状态、切换主题和退出登录按钮。
- 帮助页保留一行部署命令与连接端使用关系，不加入宣传内容。

## Do's and Don'ts

### Do

- 用色板、信息层级、表格密度和细节一致性体现“精密仪器感”。
- 保留完整设备、通道、诊断、复制、主题和焦点交互。
- 所有示例明确标识，不冒充真实 frp、部署或公网验证。
- 同时验证深色、浅色、桌面、手机和弹窗几何位置。

### Don't

- 不使用紫蓝渐变、科技大屏、发光球、毛玻璃、宣传图片或无意义动效。
- 不把品牌琥珀金用于所有状态，不把进程在线写成公网可用。
- 不让提示堆叠、遮挡表单或落入背景遮罩。
- 不把原型直接当成生产代码，不修改正式 API 和状态契约。

## Evidence & Verification

- 浏览器验收 85 项：监控首页、真实流量统计、立即验证、设备状态、通道增删改、异常诊断、复制提示、几何位置、焦点、主题、主按钮与悬停对比、手机复制尺寸，以及 320/375/414/768 四档响应式检查，全部通过。
- 正式管理中心回归：浏览器 85/85、真实生产 27/27；Go 全项目测试与 `go vet ./...` 通过；Finesse P0=0，Impeccable 检测返回空数组；六个平台发行包与 SHA256 检查通过。
- 证据目录：`.impeccable/review/prototype-finesse/`，包含桌面、手机、创建表单、接入材料、浅色和深色场景。
- 交付前通过 Finesse `detect.mjs`、Impeccable `detect`、真实浏览器交互与独立复核。
- 用户确认前不修改 `web/manager` 正式文件。
