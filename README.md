# 边缘网关 · Wasm 插件检疫、瘦身与规则包派生发布台

Node.js 服务 + 单页发布台，用于在把 `.wasm` 插件下发到边缘节点之前做结构检疫、剔除调试节（瘦身）、以快照方式切换发布槽位，以及**把本地规则包外科式写入插件线性内存并派生可下载的新 Wasm**（无需重编插件）。

## 快速开始

```bash
docker compose up --build -d
# 打开 http://localhost:8080/publisher/
```

本地开发：

```bash
npm ci
npm start            # 默认 :8080，GATEWAY_DATA_DIR 默认为系统临时目录
npm test             # 47 个单元 + 集成测试，含 32 MiB 内存上限与规则包派生用例
```

配置（环境变量）：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | HTTP 端口 |
| `GATEWAY_DATA_DIR` | 临时目录 | 槽位快照、暂存与会话目录 |
| `GATEWAY_IDLE_MS` | `900000`（15 分钟） | 无引用快照的回收 TTL；`0` 表示关闭回收 |
| `GATEWAY_DERIVED_TTL_MS` | `1800000`（30 分钟） | 派生包快照无引用后的回收 TTL；`0` 表示下载结束即删 |

## 界面

- **左侧输入**：上传 `.wasm`（≤ 64 MiB），或点选内置样本；可填写「必选导出函数」「保留自定义节名」。
- **检疫报告**：
  - 「节与导出」列出每个节的 id、名称、字节偏移、大小与发布处置（标准 / 保留 / 剔除），以及导出项（名称、类型、索引）。
  - 「校验结果」展示判定、失败字节偏移与原因；出错时进程保持存活、槽位不变。
- **发布**：`试发布` 只做校验与瘦身预演；`瘦身并发布` 通过后立即切换槽位。
- **槽位与下载**：当前 generation、SHA-256、在途下载数；快照列表与回收日志；「下载当前槽位 Wasm」。
- **规则包派生**（「规则包派生」页签）：基座来源可选**在槽快照**、**上传模块**或**内置样本**（含合法 / 畸形 / 截断样本）；填写两个**不同名**的地址与长度全局导出、**非负偏移**并选择规则包载荷；报告展示**页数（初页 → 派生初页）、两个绑定全局的值与 5 字节 LEB、全部数据段**；成功后给出带引用锁的派生快照与流式下载链接。违规 / 截断返回字节偏移与原因，且**不发送附件**。

HTTP API 与页面同源：

- `GET /api/samples`、`POST /api/quarantine/:sample`、`POST /api/bench`（原始上传）
- `POST /api/publish/:sample`、`POST /api/publish`、`?dryRun=1`
- `GET /api/slots`、`GET /api/slots/current.wasm`、`GET /api/slots/current/download`
- `GET /api/state`、`POST /api/admin/reap`、`GET /api/health`
- 发布专用入口：`POST /publish/api/publish`（或 `/publish/api/publish/:sample`）

规则包派生 API（同时挂在 `/api/*` 与 `/publish/api/*`，路径别名 `/derive`、`/inject`、`/derive-package`、`/rule-package`、`/rules/inject`、`/patch-rule` 均可）：

- `POST /api/derive/payload`：原始请求体即规则包载荷（流式落盘，≤ 64 MiB），返回 `{ payloadId, size, sha256 }`。
- `POST /api/derive`：生成派生包。参数（query / JSON 字段 / multipart 字段均可）：
  - 基座来源三选一：`source=slot`（在槽快照）、`sample=<id>`（内置样本，也可用 `sampleId`）、`session=<id>`（`/api/bench` 会话）；否则原始请求体为上传基座（`content-type: application/wasm`），载荷用 `payloadId` 引用，或直接使用 `multipart/form-data` 的 `base`/`payload` 文件部件，或 JSON 的 `payloadBase64`/`payloadHex`。
  - `addrName`（别名 `addressName`/`addrExport`）与 `lenName`（别名 `lengthName`/`lenExport`）：两个不同名的类型 3 全局导出，且不得与既有导出名重复。
  - `offset`（默认 `0`，十进制或 `0x` 十六进制，非负且 ≤ `0x7fffffff`）：新数据段在内存中的起始偏移。
  - `dryRun=1` 只返回报告不留快照；`download=1` 在构建校验通过后直接以附件流式返回派生 Wasm（失败仍是 422 JSON、无附件头）。
  - 默认返回 JSON 报告：`pages{before,after,addedPages,declaredMax,hardMax}`、`binds[]`（导出名、全局索引、`i32 const` 值与 5 字节 LEB）、`segments[]`（原段 + 新段的内存/偏移/长度/结束）、`dataSection`、`sha256`、`size` 与 `derived.downloadUrl`。
- `GET /api/derived/:id`：派生快照元数据；`GET /api/derived/:id/download`：附件流式下载（带引用计数与背压）；`GET /api/derived/:id/raw`：内联 `application/wasm`。
- 便捷入口 `POST /api/slots/current/derive`：强制 `source=slot`，原始请求体为载荷。

## 检疫规则（严格 Wasm 1.0 结构）

只做结构解码，从不编译或实例化模块：

- 魔数 `00 61 73 6d`，版本 `01 00 00 00`。
- 标准节只接受 1～11，且**严格递增、不重复**；自定义节（0）可任意穿插、任意数量。
- 节长度、自定义节名、导出名等所有长度均为 u32 LEB128：**最多 5 字节**，第 5 字节不得有延续位且只能携带 4 个有效位（不溢出）。
- 自定义节名、导出名必须是**不越界**的合法 UTF-8。
- 导出节（7）必须被**刚好读尽**：不允许尾随字节；导出项类型 ∈ 0～3；导出名唯一。
- 所有长度都要落在所属节/模块边界内，越界即「截断」。
- 任何失败都返回 `{ offset, reason }`，进程存活。

尺寸上限：单个节由 256 KiB 提升到 **32 MiB**；上传请求体硬上限 64 MiB。整条链路流式处理：

- 上传按块直接落盘，超限部分计入后丢弃，不整体缓冲；
- 解码使用 64 KiB 滑动窗口（`FileSource` + `Reader`）；
- 瘦身复制使用 64 KiB 拷贝缓冲；
- 下载从快照文件流式输出并尊重背压。

因此 32 MiB 单节的校验、发布、下载实测 RSS 峰值增量 < 8 MiB（`test/pipeline.test.js` 中断言）。

## 发布语义

1. 校验通过后才开始瘦身；导出不符（缺失或类型非 0）直接拒绝，**原槽位与在途下载不受影响**。
2. 输出 = 魔数版本 + 标准节 1～11（原序、原字节）+ 命中的保留自定义节（原序、原字节）；其余自定义节全部剔除。
3. 输出写到暂存目录，重新严格校验一遍，`fsync` 后 rename 到槽位目录，随后原子切换快照指针。
4. 槽位切换不等待下载：旧快照立即退休，但在途请求各自持有引用，收齐后文件才删除。
5. 无引用的退休快照按 TTL 回收；被引用的快照无论多闲置都不会被回收。

## 规则包派生语义（往线性内存写本地规则包）

目标：站点把本地规则包（任意字节）直接嵌入插件线性内存，避免重编。派生器 `lib/inject.js` 只做外科式补丁，绝不编译既有插件（派生结果由测试用 `WebAssembly.instantiate` 独立验证读回）。

**基座契约**（在原有严格结构解码之上额外校验，任一不满足都返回 `{ offset, reason }`）：

- 魔数/版本与节顺序、LEB、UTF-8、节边界等仍由 `lib/wasm.js` 严格解码；
- 必须存在导入节 **2**，且导入中**不得有内存（kind 2）**；
- 必须存在唯一的内存节 **5**：恰好一个 32 位内存（limits flags `0x00/0x01`），记录初页 `min` 与可选上限 `max`；
- 必须存在全局节 **6** 与导出节 **7**；
- 必须存在数据节 **11**，段全部面向内存 **0**；活动段偏移表达式必须是 `i32.const … end`，偏移**非负**，且 `offset + length ≤ 初页 × 64 KiB`；
- 节 2/5/6/11 都必须被**刚好读尽**，不允许尾随字节。

**补丁内容**（其余节与所有原字节逐字节保留）：

1. 节 5：把初页按 **64 KiB** 向上取整扩到容纳 `offset + payloadLength` 所需页数；不得超过声明 `max`、Wasm 硬顶 **65536 页**，派生数据节体不得超过 **32 MiB**（与单节上限一致）。
2. 节 6：在原全局后追加两个 **不可变 i32.const** 全局——地址值 = `offset`，长度值 = 载荷字节数；两个立即数都编码为**固定 5 字节有符号 s32 LEB128**（不溢出 s32，例如 `0 → 80 80 80 80 00`、`64 → c0 80 80 80 00`）。
3. 节 7：追加用户命名的两个导出，类型 **3（全局）**，索引指向上述两个新全局（计入导入全局偏移）；两个名字互不相同且不与既有导出重名。
4. 节 11：把规则包作为一个新的活动段（flags 0、内存 0、5 字节 `i32.const` 偏移、数据长度 LEB + 载荷）**追加**到段向量末尾（实现采用追加；「按序补入」同样合法）。原有数据段内容与顺序不变。
5. **非空段禁重叠**：新段半开区间 `[offset, offset+len)` 不得与任何既有活动非空段 `[seg.offset, seg.offset+seg.length)` 相交；空段不参与重叠判定。
6. 产物写入暂存文件后再用同一严格解码器复校；缓冲路径另过 `WebAssembly.validate`。

**派生快照与隔离**：每个成功派生在 `dataDir/derived/` 落不可变文件并由 `lib/derived.js` 的 `DerivedStore` 登记；下载按引用计数锁定，慢速客户端持有引用期间文件不删、字节不变。派生存储与主槽 `SlotStore` 完全独立：派生下载/生成**不持有槽位锁、不切换槽指针**，因此不阻塞切槽与旧快照回收；失败只清理本次暂存，不产生附件、不动原槽与原接口。

**流式与内存**：文件流水线用一个 64 KiB 拷贝窗口复制基座区间与载荷，遍历大段时只跳过不分配；32 MiB 单节（如内置 `legal-huge-debug`）的派生校验/构建实测 RSS 增量 < 8 MiB（`test/inject.test.js` 断言）。

## 内置样本

| id | 类型 | 说明 |
| --- | --- | --- |
| `legal-bench` | 合法 | 含全部标准节 1～11 与多个穿插自定义节 |
| `legal-debug-256k` / `legal-large-debug` | 合法 | 256 KiB / 4 MiB 调试自定义节 |
| `legal-huge-debug` | 合法 | 单节 32 MiB 上限样本 |
| `legal-custom-only` / `empty-module` | 合法但无导出 | 用于验证导出不符时槽位不变 |
| `bad-magic` / `bad-version` | 畸形 | 魔数 / 版本错误 |
| `section-order` / `section-dup` / `section-id` / `section-too-large` | 畸形 | 顺序、重复、非法节 id、单节超 32 MiB |
| `leb6` / `leb-overflow` | 畸形 | LEB128 超 5 字节 / 溢出 |
| `export-kind` / `export-duplicate` / `export-trailing` | 畸形 | 导出节约束 |
| `custom-name-utf8` / `custom-name-overrun` / `export-name-overrun` | 畸形 | 名称 UTF-8 非法或越过所属节边界 |
| `required-wrong-kind` / `required-missing` | 导出不符 | 必选导出类型错误 / 缺失 |
| `trunc-magic` / `trunc-version` / `trunc-section` / `trunc-leb` | 截断 | 各阶段截断 |
| `rule-base` | 合法（注入基座） | 满足派生契约：节 2 空导入、节 5 单内存 1 页、节 6 不可变 i32 全局、节 7 导出 `run`+`memory`、节 11 一个非空原段 |
| `rule-base-max1` | 合法（注入基座） | 内存 `min=max=1` 页，用于验证扩页不得超过声明上限 |
| `rule-base-two-segments` | 合法（注入基座） | 两个原数据段（`[0,10)`、`[256,274)`），用于重叠校验 |
| `rule-base-mem-import` | 结构合法但契约拒绝 | 节 2 导入 `env.mem`（内存导入），派生时在导入 kind 字节报错 |

## 目录结构

```
server.js            HTTP API 与发布/派生流水线
lib/wasm.js          严格结构解码、导出校验、瘦身写出、s32/u32 LEB
lib/inject.js        规则包派生：基座契约、校验、外科式补丁（缓冲 + 流式文件）
lib/derived.js       派生快照、引用锁、背压流式下载与 TTL 回收
lib/multipart.js     零依赖流式 multipart/form-data 解析
lib/samples.js       内置样本（大样本流式生成到磁盘）
lib/slotstore.js     快照、引用计数、闲置回收
lib/build.js         样本模块 / 规则包基座构造器
public/publisher.html 发布台页面（检疫、瘦身发布、规则包派生）
test/                单元 + 集成测试（wasm / pipeline / inject）
```

## 测试

```bash
npm test
```

覆盖：样本矩阵（合法/畸形/截断的判定与偏移）、字节级瘦身一致性、导入导出约束、发布拒绝不改变槽位、慢速下载持有旧快照且不阻塞切换、引用收齐后删盘、闲置回收不打断在途下载、32 MiB 样本 RSS 增幅 < 8 MiB、页面可达；以及规则包派生的字节补丁契约、5 字节 s32 LEB、两全局导出索引、实例化读回与原段不变、扩页/上限/重叠/命名/截断拒绝、HTTP 四种请求风格、派生锁下载不阻塞切槽回收、32 MiB 单节派生 RSS < 8 MiB、页面控件。
