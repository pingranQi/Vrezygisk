# ZN API v4 与 HyperOS Runtime v1 精简适配说明

本轮改动遵循**不修改任何外部子模块**（`loader/src/external/plti`、`loader/src/external/csoloader` 保持原样）的原则，参考 NyaZygisk、ZNNext 与 YukiZygisk 的公开接口规范，以最小代码体积完成 C18 原生适配与宿主单元测试覆盖。

## 已完成改动

1. **标准 ZN API v4 与 HyperOS Runtime API v1 头文件**
   - 新增 `loader/src/include/zygisk_next_api.h`
   - 对齐 `ZYGISK_NEXT_API_VERSION = 4`、`ZYGISK_NEXT_HYOS_API_VERSION = 1`、`ZN_SUCCESS` / `ZN_FAILED`。
   - 定义 `ZygiskNextAPI`、`ZygiskNextModule`、`ZygiskNextCompanionModule`、`ZygiskNextRuntime`、`ZygiskNextHyosModule`、`ZnHyosAppSpecializeArgs` 与 `ZN_RUNTIME_HYOS`。

2. **有界、零堆分配的 `zn_modules.txt` 解析与 HyperOS 运行时注册表**
   - 新增 `loader/src/include/zn_runtime.h` 与 `loader/src/common/zn_runtime.c`
   - 接入 `loader/Makefile` 的 `COMMON_SRCS`，开启 `-ffunction-sections -fdata-sections -Wl,--gc-sections` 时保持极致体积控制（兼容 128 KiB release ZIP 预算）。
   - `zn_modules.txt` 解析器：支持 `path=`（绝对路径）与 `name=`（进程名或 basename 回退），忽略空行与 `#` 注释，严格拒绝嵌入 NUL、超过 16 KiB、超过 64 条、路径穿越（`..`）、绝对库路径、多余字段和非法前缀。
   - HyperOS Runtime v1 注册与分发：实现 `ZN_RUNTIME_HYOS` 运行时查询；`registerModule` 在返回前拷贝模块结构体，校验 API 版本与非空回调，支持幂等去重；`onAppSpecialized` 校验所有必选字段非空并按注册顺序分发。
   - `zn_api_init`：对未提供的后端能力（例如未接入 inline hook 引擎时）采取 fail-closed 回退，安全返回 `ZN_FAILED` / `NULL` / `-1`。

3. **目标进程策略扩展（HyperOS `hyos_spawner`）**
   - 更新 `loader/src/ptracer/zygote_targets.h`
   - 新增 `VREZYGISK_HYOS_SPAWNER_HOST`（`/system_ext/bin/hyos_spawner`）、`enum zygote_runtime_kind`、`zygote_program_is_hyos_spawner()`、`zygote_program_runtime_kind()` 和 `zygote_program_is_monitored()`。

4. **宿主单元测试覆盖**
   - 扩展 `tests/host/test_zygote_targets.c` 覆盖 `hyos_spawner` 精确匹配与运行时分类。
   - 新增 `tests/host/test_zn_runtime.c` 并接入 `tests/host/run.sh`，覆盖解析边界、文件描述符读取、HyperOS 拷贝/幂等/分发以及 ZN API fail-closed 行为。

## 后续真机/NDK 集成步骤

- 在具备 Android NDK r30 LTS 的环境中构建 `ROOT_IMPL=ksu` 与 `ROOT_IMPL=apatch` 的 debug/release 包并运行 `tools/ci_size_budget.py`。
- 如需完整的 inline hook / 多后端 PLT 引擎（Dobby / YukiPLT），建议作为可选构建开关引入，避免破坏现有 128 KiB 精简体积预算。
- 真机上结合 HyperOS 设备的 `/system_ext/bin/hyos_spawner` 验证 monitor 拦截、companion 鉴权与 `onAppSpecialized` 回调时序。
