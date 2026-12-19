# KriZygisk 可移植功能评估

> 目标：评估从 [KriZygisk](https://github.com/krilikd-factory/KriZygisk) 借鉴到 ReZygisk 的功能。此文档是移植计划，不代表功能已实现，也不复制上游实现代码。

## 当前基线

- ReZygisk：C 语言核心、ARM64-only、KernelSU 与 APatch/Magisk 两种构建 flavor；通过模块卡片和 `/data/adb/rezygisk/state.json` 暴露状态。
- KriZygisk：在同一 Zygisk 实现中支持 Magisk Zygisk API 与 Zygisk Next API，并提供按应用模块作用域、模块加载状态、崩溃保护、启动保护和诊断界面等能力。
- 本分支从 ReZygisk 的 `main` 创建；不改变 `main`。

## 当前代码移植进度

- **启动后释放 init 跟踪：首版运行时代码已通过 KernelSU/APatch CI 构建，设备验证待完成。** 已打通 system_server fork 子进程 → zygiskd → monitor 的启动里程碑；monitor 仅在配置显式开启、64 位 Zygote 已注入、system_server 已启动、唯一 ARM64 主 Zygote 可识别且 pidfd 注册成功时释放 PID 1。pidfd 不可用、候选 Zygote 不唯一或注册失败时保持 init 跟踪。Zygote 退出后通过 pidfd 事件重新 seize init，并尝试接管已重启的 Zygote。
- 配置文件为持久化路径 `/data/adb/modules/rezygisk/config.prop`；安装时只在文件不存在时创建模板，升级保留用户配置。默认关闭，启用方式：添加独立行 `detach_init_after_boot=1`。
- monitor 状态文件增加 `system_server_started` 字段。运行时日志标签仍为现有 monitor 日志，关键日志包含 `detach_init_after_boot:`。
- IPC 扩展保留原有动作编号：`SystemServerStarted=9`（daemon socket），monitor datagram 命令 `SYSTEM_SERVER_STARTED=10`；`tools/check_protocol.py` 校验两端 daemon action 顺序一致。
- 尚未宣称真机验证；需要覆盖 pidfd 不支持、Zygote 退出/快速重启、init re-seize 失败及 late-load 场景。

## 本轮指定移植目标

| 优先级 | 功能 | 上游配置/触发 | ReZygisk 移植要点 | 回退/安全要求 |
|---|---|---|---|---|
| P0 | 启动后释放 init 跟踪（Release init after boot） | `detach_init_after_boot=1` | 在 Zygote 已注入且 system_server 已启动后停止跟踪 PID 1；通过 pidfd 监视被注入 Zygote，退出时重新建立 init 跟踪，确保重启后的 Zygote 仍可注入 | pidfd 不可用时保持原有 init 跟踪；不得仅凭固定延时 detach；确认 Zygote/system_server 状态后才释放 |
| P1 | Init 桥接（resident init bridge） | `init_agent=1`，下一次启动生效 | 单独构建驻留在 init 的小型桥接库；由 init 在目标 exec 时通过 abstract UNIX socket 通知 monitor，monitor 只跟踪目标子进程 | 默认关闭；SO_PASSCRED 校验发送者确为 init 子进程；注入失败/无事件时卸载桥接并回退到现有 ptrace init 跟踪；不能与互斥的 exec gate 同时启用 |
| P1 | spoof.prop 属性列表 | `spoof_props=1`（默认开启；显式设为 `0` 可关闭），boot-completed 后单次执行 | 安装时创建模板但保留用户已有文件；按严格的 key=value 解析列表，调用 root manager 提供的属性写入能力；记录每项成功/跳过/失败结果 | 默认开启但必须保留显式关闭开关；Safe mode 与 boot-completed 前零写入；禁止 eval/拼接 shell 命令；不自动创建缺失的厂商 warranty/lock-state 属性；不覆盖既有 OnePlus 固定策略 |
| P1 | 按应用控制模块加载 | `all / include / exclude`，默认 `all` | 在 specialize 决策点按稳定的应用身份过滤模块；配置解析后生成不可变快照，热路径只读快照 | 默认 `all` 保持兼容；按 userId + appId 处理多用户；明确 isolated process、共享 UID、工作资料/应用克隆策略；未知身份 fail-open，不得误屏蔽全部模块 |
| P1 | 模块崩溃保护 | 默认启用监测、自动隔离需有明确策略 | 收集 Zygote/system_server 崩溃证据，结合 tombstone、时间窗口及模块加载记录归因；按模块 Build ID 建立隔离记录 | 仅在证据充分时自动隔离；误归因不得永久禁用模块；按 boot ID 限定隔离范围，提供手动恢复与审计日志；监测组件异常时 fail-open |
| P1 | 启动失败保护 / Safe Mode | 默认启用启动阶段记录；自动进入 Safe Mode 需达到连续失败阈值 | 持久化 boot attempt、boot ID、boot-completed 状态和失败计数；连续启动未完成时下一次启动临时禁用注入，保留管理器可恢复通道 | 不能因单次启动慢或用户主动重启触发；状态更新原子化并设过期/恢复条件；Safe Mode 不得永久锁死，成功启动后自动清除临时禁用状态 |

### 三项功能的边界

- “启动后释放 init”与“Init 桥接”是两种不同的 init 跟踪优化路径，不应混成一个开关。前者仍由 monitor 在 Zygote 退出时重新跟踪 init；后者让 init 主动报告目标 exec，并在桥接失效时回退到 ptrace。
- 首轮不移植 KriZygisk 的完整 init 注入实现。先核对 ReZygisk 现有 ptrace 状态机、远程 ELF/linker 解析、init SELinux domain 和 socket 权限，再拆分实现。
- spoof.prop 默认开启。安装时生成模板但保留已有用户文件；属性列表只允许严格的 key=value 格式，属性名和值都必须做长度、字符集和重复项校验。属性写入失败不得阻塞 boot-completed 阶段；用户可通过 `spoof_props=0` 关闭。
- 默认开启不等于无条件覆盖：Safe mode、boot-completed 前、属性不存在且属于厂商 warranty/lock-state 的条目均不得写入；不得覆盖既有 OnePlus 固定策略。由于 verified boot/vbmeta/bootloader 属性可能影响 OTA、TEE 或设备完整性判断，必须在模板和配置说明中明确列出默认写入项及关闭方法。
- 三项功能均须有独立配置键、运行状态、日志和关闭/回退路径；除 spoof.prop 外，其余功能保持默认关闭。

## 其他候选功能与移植判断

| 优先级 | 功能 | 可移植性 | ReZygisk 侧主要工作 | 风险/依赖 |
|---|---|---|---|---|
| P0 | 模块加载结果与失败原因 | 高 | 在现有模块枚举/加载路径增加结构化结果；聚合到 state 文件及模块卡片 | 先统一 daemon 与 injector 的状态协议；避免每次 app 启动产生大量 I/O |
| P2 | 模块完整性校验与新模块 trial run | 中 | 对每 ABI 模块库计算 SHA-256；新模块先进入待确认状态 | 更新器/模块管理器可能合法替换文件；哈希基线更新流程需明确 |
| P2 | 诊断报告与 Action 自检 | 高 | 汇总 state、logcat、dmesg、启动阶段及模块结果，按需导出 | 避免报告包含应用隐私、挂载敏感路径或完整排除名单 |
| P3 | WebUI | 中低 | 若确有需求，再增加独立静态 UI 和只读状态接口 | 当前项目明确移除了 WebUI；会增加包体、维护面和 root-manager API 兼容成本 |
| P3 | inotify 配置 watcher | 高 | 用 inotify + poll 监听配置变更，解析成功后原子替换配置快照 | 必须处理目录重建、IN_Q_OVERFLOW、半写文件；watcher 失效时回退到按需读取，不引入轮询定时器 |

## 建议移植顺序

1. **启动后释放 init 跟踪**：复用现有 ptrace 路径，先完成 Zygote/system_server 就绪判定、pidfd 监视和重新跟踪状态机。
2. **spoof.prop**：独立脚本与 host tests；默认开启、显式关闭；确认 KernelSU、APatch、Magisk 三种属性写入接口差异。
3. **Init 桥接**：最后实施。该项需要新的 native 库、init 远程注入、PLT/GOT hook、abstract socket 协议、SELinux 规则及完整失败回退，风险显著高于前两项。
4. **模块加载结果**：先做协议和状态面，侵入小，能为后续功能提供观测基础。
5. **配置 watcher、按应用作用域**：建立可靠配置快照后再接入 specialize/fork 决策点，保持默认行为与当前版本一致。
6. **崩溃保护、启动失败保护 / Safe Mode**：先实现只读证据采集和 boot 状态机，再启用有阈值、有期限、可人工恢复的自动隔离。
7. **诊断与完整性/trial run**：逐项评审隐私边界、状态机和恢复路径后再实现。
8. **WebUI**：暂不纳入首轮移植。

## 不应直接照搬的部分

- KriZygisk 的 KRILIKD exec gate、内核模块和 SUSFS 专用分支：依赖特定内核 ABI/补丁，不能作为通用 ReZygisk 功能。
- KriZygisk 的工作目录、模块 ID、socket、daemon 协议和 WebUI bridge：这些是其内部兼容契约，不能复制到 ReZygisk。
- 与 KriZygisk 品牌、ASB 集成、OnePlus 专用 resetprop 相关的逻辑：不属于通用 Zygisk 能力。
- 任何基于检测规避或伪装的实现细节：本轮功能移植不以此为目标。

## 兼容性与工程约束

- 保持 ReZygisk 当前 ARM64-only 和 KernelSU / APatch-Magisk flavor，不因参考项目的多 ABI 支持而扩大构建矩阵。
- 先核对现有 C daemon、injector、monitor 的职责边界，再决定功能落点；不将 KriZygisk 的 Rust/C++ 子系统整体搬入。
- 新增状态文件必须原子写入，解析失败保留 last-known-good；热路径避免锁竞争、堆分配和同步文件 I/O。
- 按应用作用域默认 `all`；include/exclude 规则必须在 specialize 前完成解析并以只读快照供热路径使用，不在热路径读取文件或解析字符串。
- 崩溃保护只依据可关联的 tombstone/Build ID/模块加载记录进行归因；自动隔离必须有 boot ID、期限与人工恢复路径，禁止永久封禁。
- Safe Mode 必须采用连续失败阈值与 boot-completed 判定，单次启动超时不得触发；进入后仍保留 root manager 的禁用/恢复能力。
- Init bridge 与 init detach 默认关闭；spoof.prop 默认开启，但 Safe mode 和 boot-completed 前必须严格禁止写入，用户可显式关闭。
- 移植前逐项核对 KriZygisk 对应源文件的许可证头、原作者版权和依赖许可证。KriZygisk 声明 GPL-3.0；ReZygisk 声明 AGPL-3.0。不要整段复制代码或删除版权声明，先完成许可证兼容审查。

## 验收门槛

- host tests 覆盖状态机、pidfd 不可用回退、Zygote 重启重新跟踪、init bridge 认证/失败回退、spoof.prop 解析和属性写入门禁（默认开启、显式关闭、Safe mode、boot-completed 时序）。
- 两种构建 flavor 均通过完整构建及 ZIP 内容检查。
- 至少验证 Android API 25+ 的实际启动、Zygote 重启、system_server 崩溃恢复路径；危险路径需具备模块禁用和 bootloop 自救步骤。
- 对每个新增功能记录：默认值、配置键、状态输出、日志标签、失败回退和禁用方式。

## 参考

- KriZygisk README：功能概览、安装/构建矩阵、WebUI 与模块作用域。
- KriZygisk UPSTREAM.md：功能来源、崩溃保护、模块结果、诊断、内核专用能力与许可证/来源说明。
- KriZygisk CHANGELOG.md：版本演进和近期功能变化。
- KriZygisk v4.3 release notes：`detach_init_after_boot`、`init_agent` 与 `spoof_props` 的开关语义及回退要求。
