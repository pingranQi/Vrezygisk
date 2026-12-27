# Vrezygisk 安全与稳定性整改计划

> 基线：`main`；本文件将审计清单转为可跟踪的整改/回归任务。此提交仅建立任务基线，不代表下列代码缺陷已修复或测试已通过。每项应在独立提交中修复，并附对应测试证据。

## P0 — 立即修复

- [x] `zygiskd/src/root_impl/magisk.c`: Magisk `--sqlite` CLI 不提供绑定参数接口；改用严格长度校验、单引号双写的 SQL 字符串字面量及 `substr()` 前缀比较，消除 LIKE 通配符歧义并检查 `snprintf` 截断。
- [x] `loader/src/common/daemon.c`: 校验 IPC 的 `module_name`，拒绝空值、路径分隔符及 `..`；使用 `openat`、`O_NOFOLLOW` 和 `fstat` 安全打开普通文件 `module.prop`。
- [x] `loader/src/ptracer/remote_csoloader.c`: 限制 `DT_STRSZ` 与 `DT_SYMENT`；验证动态符号字符串终止符、PT_LOAD 区间溢出；REL/RELA 重定位写入前验证目标地址及完整写入宽度。
- [x] `loader/src/injector/hook.c`: 使用进程级 `g_ctx_lock` 串行化 API 入口与上下文销毁；保护 v4 hook 注册/提交、FD 豁免及其余公开 API，校验注册 module ID，并在注册数组写入前做容量与分配检查。
- [x] `zygiskd/src/zygiskd.c`: 客户端读失败仅关闭当前连接；accept 后校验 `SO_PEERCRED`，仅允许 root UID 且 PID 有效的客户端访问守护进程 IPC。
- [x] `zygiskd/src/utils.c`: 修复 `get_current_attr` 终止符越界；`read_string` 拒绝零容量并保证 NUL 终止。
- [x] `loader/src/ptracer/main.c`: `ctl` 校验参数数量；严格解析 PID/选项；零初始化 `rezygisk_info` 并检查模块数组后再访问/释放。

## P1 — 高优先级

- [ ] `loader/src/ptracer/ptracer.c`: 注入失败路径统一回滚 GOT、寄存器和远端映射；所有 ptrace 路径保证 detach。
- [x] `loader/src/ptracer/remote_csoloader.c`: 构造函数地址/数组范围与数量校验；读取失败或构造函数 fault 向上传递并中止加载，失败时恢复寄存器并回滚远端映射。
- [ ] `zygiskd/src/companion.c`: 修复条件变量/互斥锁生命周期；限制并发；避免主循环同步阻塞；对 library FD 执行 `fstat`。
- [ ] `loader/src/injector/hiding.c`: clone 子进程仅执行 async-signal-safe 操作；检查 memfd seal；失败时完整回滚文件大小及映射状态。
- [ ] `loader/src/injector/app_policy.c`: 配置解析/读取异常采取 fail-closed；确认所有调用方检查失败返回，拒绝空包名注入。
- [ ] `loader/src/ptracer/monitor.c`: 检查分配乘法溢出；清理计数；所有异常路径 detach；处理 waitpid/EINTR，避免事件循环阻塞。
- [ ] `loader/src/ptracer/monitor_event_loop.c`: 同步 wake FD 的关闭与使用；补充 unregister；局部 FD 错误不应无条件终止整个循环。
- [ ] `zygiskd/src/root_impl/kernelsu.c`: 所有提前返回路径关闭 `ksu_fd`。
- [ ] `zygiskd/src/utils.c`: 回收子进程；检查命令退出码并完整读取；补齐 CLOEXEC；同步 mount namespace FD 状态。

## P2 — 中优先级

- [ ] `loader/src/common/socket_utils.c`、`zygiskd/src/utils.c`: IPC 使用定长整数；增加读写超时/重试上限；校验长度、偏移溢出、内嵌 NUL 和 ancillary data。
- [ ] `loader/src/ptracer/remote_csoloader.c`: 补齐 ELF class/data、扩展 program header、entry size、符号/重定位索引、区间溢出及 GNU hash 遍历上限检查。
- [ ] `zygiskd/src/root_impl/apatch.c`、`magisk.c`: 规范可执行文件路径和前缀解析；初始化缓冲区；修复空指针/空前缀；严格校验 CSV、UID 与输出格式。
- [ ] `loader/src/injector/hook.c`: ART page stash/unloader 同步；检查分配及 PLT 初始化返回值；校验方法数、栈限制溢出；避免 hook 数组静默截断。
- [ ] `zygiskd/src/zygiskd.c`: 校验 memfd seal、目录 FD 标志、PID/mount namespace 状态、FD 传递错误哨兵及模块索引。
- [ ] `zygiskd/src/mountinfo_parser.h`: token 溢出返回错误；拒绝非法八进制转义；修正根路径前缀边界；失败不污染输入。
- [ ] `loader/src/common/elf_util.c`: 校验 symtab 字符串表终止符；避免不可信/远端基址解引用和 IFUNC 不安全调用；安全打开并校验文件类型与机器架构。
- [ ] `module/src/post-fs-data.sh`: 启动入口互斥与幂等；用可靠状态判断监控进程；兼容 Magisk remove 标记及符号链接处理。
- [ ] `loader/src/injector/ptrace_clear.c`: 随机源打开 CLOEXEC、循环处理短读/EINTR；按需设置 no_new_privs；seccomp BPF 校验架构。
- [ ] `loader/src/ptracer/main.c`: 严格解析十进制 PID 后再执行 zygote restart；限定目标进程，避免误操作。
- [ ] `tools/check_protocol.py`: 检查显式枚举值、标志位、重复/越界移位及条件编译分支。

## P3 — 低优先级

- [ ] `loader/src/common/vexcore.c`: 查找 API 增加容量参数；校验 DT_STRSZ/LOAD 区间；无关符号继续扫描。
- [ ] `zygiskd/src/main.c`: 严格解析 companion FD；未知命令返回非零；检查初始化/启动返回值。
- [ ] `zygiskd/src/root_impl/common.c`: 校验包名、UID 目录和路径拼接；使用 lstat；检查实现指针。
- [ ] `zygiskd/src/root_impl/kernelsu.c`: 检查 syscall/ioctl/prctl 结果；同步 variant 并校验数组索引。
- [ ] `loader/src/injector/entry.c`: 校验地址/长度；注入失败时记录并回滚已安装 hooks。
- [ ] `loader/src/injector/alloc.c`: 明确 realloc 迁移、缩容、零长度时的敏感数据清理策略；避免对非法指针调用 malloc_usable_size。
- [ ] `module/src/customize.sh`、`late-load.sh`、`rezygisk.sh`: 动态推导 MODDIR；校验版本号；原子恢复备份；目录、属主和 SELinux 上下文处理幂等。
- [ ] 其他：`daemon.c` 重试计数/完整读写/FD 校验；`zygiskd.c` 处理 DT_UNKNOWN 和 snprintf 截断；`utils.c` 安全字符串复制及 socket 权限窗口；`socket_utils.c` 清理笔误和不可达代码。

## 实施记录

- `loader/src/ptracer/main.c`: 严格校验 CLI 参数与十进制 PID；避免缺少 `ctl` 子命令时越界读取；`info` 结构零初始化。
- `zygiskd/src/utils.c`: 为标量及字符串 IPC 字段处理短读/短写和 `EINTR`；拒绝无效缓冲区与超长字符串；始终写入 NUL；修复 SELinux 属性缓冲区终止符越界。
- `zygiskd/src/root_impl/magisk.c`: CLI 不支持 bind 参数，使用 SQL 字面量转义，并以 `substr()` 等值比较替代 `LIKE`；使用 SQLite 内存库验证普通前缀、`%`/`_` 和单引号输入的查询语义。
- `loader/src/ptracer/remote_csoloader.c`: 将 `DT_STRSZ` 限制为 16 MiB，验证 `DT_SYMENT`、动态符号名称 NUL 终止、PT_LOAD 地址范围及 REL/RELA 目标写入宽度；尚未完成完整 ELF 文件区间、GNU hash 遍历和构造函数故障处理审计。
- `loader/src/common/daemon.c`: 校验 daemon 返回的 module ID，仅允许安全目录名字符并限制长度；通过模块根目录 FD + `openat(O_NOFOLLOW)` 逐级打开，`fstat` 验证 `module.prop` 是普通文件。
- `zygiskd/src/zygiskd.c`: 接受客户端后校验 `SO_PEERCRED`（有效 PID、UID 0）；客户端 EOF/读取错误仅关闭当前连接并继续服务，拒绝未知 action。
- `loader/src/injector/hook.c`: 增加全局上下文生命周期锁；API 调用在锁内获取/使用上下文，清理先等待在途 API 结束再清空 `g_ctx`；`pthread_atfork` prepare/parent/child 处理保证 fork 两侧锁状态有效；v4 PLT 注册列表与提交/释放使用同一锁串行化，module ID 解码前做边界检查。
- `loader/src/ptracer/remote_csoloader.c`: 构造函数调用前验证 DT_INIT/DT_INIT_ARRAY 地址均落在本次映射范围内；拒绝超限/不对齐的 init array；构造函数读失败或执行 fault 时中止加载、恢复寄存器并释放远端映射；统一在加载函数的全部 22 个失败返回点恢复入口寄存器。
- `zygiskd/src/root_impl/magisk.c`: CLI 不支持 bind 参数，使用 SQL 字面量转义，并以 `substr()` 等值比较替代 `LIKE`；用 SQLite 内存库验证普通前缀、`%`/`_` 和单引号输入的查询语义。
- 以上仅完成对应 P0 子项；P2 IPC 超时、定长协议、命令执行回收与 CLOEXEC 等仍未完成。尚未取得构建/设备回归证据。

## 回归验收

- [ ] 每个修复提交至少包含针对性 host 测试或可重复的验证步骤。
- [ ] 运行 `tests/host/run.sh`。
- [ ] 运行 `python3 tools/check_protocol.py`（按仓库实际入口/依赖调整）。
- [ ] 构建 Magisk、KernelSU、APatch 目标及 arm64/armeabi-v7a 支持目标（以项目实际 CI 矩阵为准）。
- [ ] 对 ptrace/zygote 路径验证失败注入、detach、寄存器恢复和 bootloop recovery。
- [ ] 检查 logcat、dmesg、SELinux AVC；确认异常 IPC 客户端不会终止 daemon。
- [ ] 在真实设备验证模块启停、升级、卸载和重启；记录 Android/API、内核、Root 管理器版本。

## 合并策略

按 P0、P1、P2、P3 分批提交；避免将大规模重构与安全边界修复混在同一提交。每批完成后先跑 host tests 和 CI，再请求合并。本 PR 是整改跟踪入口，不应在代码修复与回归证据缺失时直接合并。
