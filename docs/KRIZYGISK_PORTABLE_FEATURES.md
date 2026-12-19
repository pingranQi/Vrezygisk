# KriZygisk 可移植功能评估

> 目标：评估从 [KriZygisk](https://github.com/krilikd-factory/KriZygisk) 借鉴到 ReZygisk 的功能。此文档是移植计划，不代表功能已实现，也不复制上游实现代码。

## 当前基线

- ReZygisk：C 语言核心、ARM64-only、KernelSU 与 APatch/Magisk 两种构建 flavor；通过模块卡片和 `/data/adb/rezygisk/state.json` 暴露状态。
- KriZygisk：在同一 Zygisk 实现中支持 Magisk Zygisk API 与 Zygisk Next API，并提供按应用模块作用域、模块加载状态、崩溃保护、启动保护和诊断界面等能力。
- 本分支从 ReZygisk 的 `main` 创建；不改变 `main`。

## 候选功能与移植判断

| 优先级 | 功能 | 可移植性 | ReZygisk 侧主要工作 | 风险/依赖 |
|---|---|---|---|---|
| P0 | 模块加载结果与失败原因 | 高 | 在现有模块枚举/加载路径增加结构化结果；聚合到 state 文件及模块卡片 | 先统一 daemon 与 injector 的状态协议；避免每次 app 启动产生大量 I/O |
| P1 | 按应用控制模块加载（all / include / exclude） | 中高 | 在 specialize/fork 决策点按 UID/package 过滤模块；配置热更新并缓存 | UID 多用户映射、isolated process、共享 UID、应用克隆；需要确认 Zygisk API 生命周期 |
| P1 | 模块崩溃保护 | 中 | 监视 tombstone，按 ELF Build ID 归因 Zygote/system_server 崩溃，并按 boot ID 暂停责任模块 | 崩溃归因误判可能禁用正常模块；必须 fail-open，并有手动恢复入口 |
| P1 | 启动失败保护 / safe mode | 中 | 记录 boot attempt 与 boot-completed；连续启动未完成时临时禁用注入 | 状态持久化与 boot-completed 时序；必须确保不会造成永久禁用 |
| P2 | 模块完整性校验与新模块 trial run | 中 | 对每 ABI 模块库计算 SHA-256；新模块先进入待确认状态 | 更新器/模块管理器可能合法替换文件；哈希基线更新流程需明确 |
| P2 | 诊断报告与 Action 自检 | 高 | 汇总 state、logcat、dmesg、启动阶段及模块结果，按需导出 | 避免报告包含应用隐私、挂载敏感路径或完整排除名单 |
| P3 | WebUI | 中低 | 若确有需求，再增加独立静态 UI 和只读状态接口 | 当前项目明确移除了 WebUI；会增加包体、维护面和 root-manager API 兼容成本 |
| P3 | inotify 配置 watcher | 高 | 用 inotify + poll 监听配置变更，解析成功后原子替换配置快照 | 必须处理目录重建、IN_Q_OVERFLOW、半写文件；watcher 失效时回退到按需读取，不引入轮询定时器 |

## 建议移植顺序

1. **模块加载结果**：先做协议和状态面，侵入小，能为后续功能提供观测基础。
2. **配置 watcher**：若按应用作用域落地，先建立可靠的配置快照与热更新机制。
3. **按应用作用域**：在明确的 specialize/fork 决策点实现，保持默认行为与当前版本一致。
4. **诊断与崩溃保护**：先做只读诊断，再做自动禁用；崩溃保护必须有按 boot ID 的状态隔离与恢复机制。
5. **启动保护、完整性/trial run**：单独评审状态机和误判恢复路径后再实现。
6. **WebUI**：暂不纳入首轮移植。

## 不应直接照搬的部分

- KriZygisk 的 KRILIKD exec gate、内核模块和 SUSFS 专用分支：依赖特定内核 ABI/补丁，不能作为通用 ReZygisk 功能。
- KriZygisk 的工作目录、模块 ID、socket、daemon 协议和 WebUI bridge：这些是其内部兼容契约，不能复制到 ReZygisk。
- 与 KriZygisk 品牌、ASB 集成、OnePlus 专用 resetprop 相关的逻辑：不属于通用 Zygisk 能力。
- 任何基于检测规避或伪装的实现细节：本轮功能移植不以此为目标。

## 兼容性与工程约束

- 保持 ReZygisk 当前 ARM64-only 和 KernelSU / APatch-Magisk flavor，不因参考项目的多 ABI 支持而扩大构建矩阵。
- 先核对现有 C daemon、injector、monitor 的职责边界，再决定功能落点；不将 KriZygisk 的 Rust/C++ 子系统整体搬入。
- 新增状态文件必须原子写入，解析失败保留 last-known-good；热路径避免锁竞争、堆分配和同步文件 I/O。
- 新功能默认关闭或保持旧行为，直到完成 host tests 与真机验证。
- 移植前逐项核对 KriZygisk 对应源文件的许可证头、原作者版权和依赖许可证。KriZygisk 声明 GPL-3.0；ReZygisk 声明 AGPL-3.0。不要整段复制代码或删除版权声明，先完成许可证兼容审查。

## 验收门槛

- host tests 覆盖状态机、UID 映射、配置原子更新、崩溃归因与恢复。
- 两种构建 flavor 均通过完整构建及 ZIP 内容检查。
- 至少验证 Android API 25+ 的实际启动、Zygote 重启、system_server 崩溃恢复路径；危险路径需具备模块禁用和 bootloop 自救步骤。
- 对每个新增功能记录：默认值、配置键、状态输出、日志标签、失败回退和禁用方式。

## 参考

- KriZygisk README：功能概览、安装/构建矩阵、WebUI 与模块作用域。
- KriZygisk UPSTREAM.md：功能来源、崩溃保护、模块结果、诊断、内核专用能力与许可证/来源说明。
- KriZygisk CHANGELOG.md：版本演进和近期功能变化。
