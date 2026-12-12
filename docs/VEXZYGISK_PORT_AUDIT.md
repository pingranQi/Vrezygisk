# VexZygisk 移植审计

审计基线：`pingranQi/Vrezygisk:main`  
参考基线：`LxyaoX/VexZygisk:main`  
工作分支：`integrate/vexzygisk-p0-p1`

## 已移植

| 优先级 | 组件 | 处理 | 兼容性边界 |
|---|---|---|---|
| P0 | ELF GNU/SysV Hash 查找 | 新增 `loader/src/common/vexcore.c`、`loader/src/include/vexcore.h`；64 位 `GnuLookup/ElfLookup` 改用有界查找；32 位保留原实现 | Vex core 的符号布局是 ELF64；32 位不调用该查找器 |
| P0 | GOT relocation 定位 | 暴露 `getGotOffset()`，转发到 `vexcore_got_offset()`；支持 ELF64 的 REL/RELA JUMP_SLOT | 仅 arm64/LP64 返回有效结果；尚未替换 PLTI 的运行时 hook 路径 |
| P0 | mountinfo 解析 | 新增 `mountinfo_parser.h`；替换固定 PATH_MAX 缓冲区和未检查返回值的 sscanf；支持动态行读取、字段 token 化、内核八进制转义 | 保留 Vrezygisk 的 KSU、APatch、Magisk source 识别 |
| P0 | mount 选择/顺序 | 路径匹配改为边界匹配，避免误选 `/data/adb/modules_extra`；按 mount ID 降序 detach | 保留现有 `save_mns_fd` namespace 流程和 best-effort detach 契约 |
| 测试 | host fixtures | 新增 `test_vexcore.c`、`test_mountinfo_parser.c`，并加入 `tests/host/run.sh` | 已添加，尚未在本执行环境实际运行 |

## 对照后保留 Vrezygisk 实现

### `hiding.c`（不替换）

Vrezygisk 当前实现并不落后于 VexZygisk：它有 fork 等价的 maps snapshot、以 dev/inode 识别 loader 映射、区分自身模块目录与第三方模块映射，并有可执行 memfd 的回退处理。VexZygisk 的 `path_is/strip_deleted_suffix` 逻辑值得参考，但整体替换会丢失目标仓库现有的身份判定和快照路径。因此保留现有文件。

### 模块映射与 loader（函数级移植）

不整文件替换 `remote_csoloader.c`：Vex 的 `ElfImg` 依赖和 needed-library cache 与 Vrezygisk 现有 `find_func_addr` / `needed_paths` 接口不兼容。

已移植 Vex loader 的 ELF constructor 生命周期：
- 解析 `DT_INIT`、`DT_INIT_ARRAY`、`DT_INIT_ARRAYSZ`。
- 在 relocation 完成且 PT_LOAD 最终权限设置后，按顺序执行 `DT_INIT` 和 `DT_INIT_ARRAY`。
- 限制 init array 最多执行 4096 项；每次远程调用后恢复 tracer 寄存器；构造函数异常时停止后续初始化并保留 loader 清理流程。
- 移植 Vex 的 raw syscall 错误码检测：远程 mmap 对 `-errno`（-1 到 -4095）统一判错，避免只识别 `MAP_FAILED` 而漏掉 `-ENOMEM` 等错误。
- 移植远程映射失败清理：在 PT_LOAD 映射、BSS 清零、动态信息解析、依赖表分配、relocation 和入口符号解析失败时，关闭远程 fd 并回收整段预留映射。
- PT_LOAD 数量超过固定权限表容量时明确失败，不再静默跳过权限收尾，避免段保持 RW。
- ARM64-only loader：使用 `__NR_mmap` 字节偏移和 ELF64/RELA relocation；已移除 `mmap2`、ELF32 及 ARM32/x86 relocation 分支。

CI 已通过 KSU/APatch flavor 的 NDK 构建和 ZIP 布局检查；设备侧仍需验证 constructor 执行和异常恢复。

## 未移植及原因

### P1 Denylist namespace

VexZygisk 的 revert-only 路径在被隐藏进程自己的 mount namespace 中执行，并以缓存 clean namespace 作为回退；其调用时机与 specialize/hook 生命周期紧密耦合。Vrezygisk 当前通过 `save_mns_fd()` 预建 clean/mounted namespace，并由现有协议传递 namespace fd。当前分支只改解析器和 mount 选择，不改变该时序，避免把 Vex 的 unshare/revert 时机直接套入旧调用链。

### P1 KernelSU ioctl 与 manager 三态

不替换 `kernelsu.c` 的探测和 root/umount 查询路径。Vrezygisk 同时保留旧 `prctl` ksuctl、Waydroid 特殊回退、版本检测及 KernelSU Next variant 识别；VexZygisk 版本以 ioctl 接口为主，直接覆盖会缩小旧版本兼容范围。

已移植 Vex 的 manager 查询三态（YES/NO/UNKNOWN），并扩展到 KSU、APatch、Magisk：
- KSU ioctl/prctl 查询失败、内核尚未注册 manager 或 manager 包无法解析时返回 UNKNOWN。
- APatch/Magisk manager UID 查询失败时返回 UNKNOWN。
- daemon 仅对 YES 设置 manager 标志，仅对 NO 查询 root/denylist；UNKNOWN 不进入 denylist 分支，避免误触发 namespace 回滚。
- KSU 原有 ioctl + prctl 双路径、Waydroid 回退和 KSU Next 检测保持不变。

### P2 Monitor

不迁移 monitor_ctrl/status。VexZygisk 的拆分与其 daemon 控制协议、late-load、目标 respawn 和状态文件相互依赖；Vrezygisk 已有 stale zygote respawn 和自己的 monitor/socket 生命周期。当前没有足够证据证明单独抽取其中某段可在不改变协议的前提下提高稳定性。

### Companion 生命周期（函数级移植）

移植 Vex 的 per-request failure isolation：
- SIGPIPE 在初始 handshake 前就忽略，避免对端断开时信号直接终止 companion。
- 单次请求的参数分配、响应写入或线程创建失败只关闭该 client fd 并继续服务后续请求。
- 主控制 socket 断开仍退出 companion；没有改变 companion 协议和模块 entry 生命周期。

## 验证状态

- `tests/host/run.sh` 已纳入 CI；Host memory regression tests：PASS。
- GitHub Actions run `48531840219`，commit `a1fe0e7`：KSU / APatch 均 PASS。
- NDK 30.0.16248370 flavor build、ZIP layout、Release / Debug artifact upload：PASS。
- 当前 CI ZIP 布局目标为 arm64-v8a；没有据此宣称 armeabi-v7a 设备兼容性。
- 尚未做真机 mount namespace、SELinux denial、远程 constructor 故障注入和 boot-loop 回滚验证。

## License

新增的 VexZygisk 代码按 AGPL-3.0-only 保留，附带 `LICENSES/AGPL-3.0.txt` 与 `NOTICE.vexzygisk`。合并前需要确认整体派生作品的 AGPL-3.0 义务；本分支没有擅自替换仓库根目录现有 LICENSE。
