# 权限审计组件交付与自检说明（UID 76692）

## 交付物

- 核心组件：`src/permission-audit/`
  - `index.js`：公开 API `auditExtensionPermissions` / `auditPermissions` / `PermissionAuditor`
  - `constants.js`：四类结论、问题码、能力标签、多语言用途画像、硬上限
  - `host-patterns.js`：match pattern 宽/窄判定（`<all_urls>`、`*://*/*` 为宽；`*://*.example.com/*` 为窄）
  - `manifest.js`：清单解析与形状扫描（非法 JSON、类型伪造、超长/超量、原型污染）
  - `code-scan.js`：有界代码扫描与去混淆（转义、字符串拼接、base64、fromCharCode、括号写法）
  - `policy.js`：用途匹配 + 能力标签 + 四类判定 + 拒绝理由
  - `state.js` / `shared-state.js`：条目数与字节双硬上限的有界状态
  - `safe.js` / `issues.js`：防御性读取与问题构造
- 稳定入口：`src/permission-audit.js`、`src/permission-auditor.js`、`src/audit/index.js`、`src/audit/permissions.js`
- 审核流程集成：`src/linter.js` 新增 `Linter#auditPermissions(options)`（可复用 `this.io` 读取包，也可显式传入 manifest/files）；`src/main.js` 导出组件 API
- 测试：`tests/unit/test.permission-audit.js`（19 个用例）、`tests/unit/helpers/permission-audit-fixtures.js`（6 个标准夹具）、`tests/unit/helpers/permission-audit-worker.js`（worker_threads 并发）
- 基准：`scripts/bench-permission-audit.js`，`package.json` 新增 `npm run bench:permission-audit`
- 文档：`docs/permission-audit.md`，`README.md` 新增 “Permission Audit Component” 小节

## 需求对照

| 要求                       | 落实与证据                                                                                                                                                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 单一用途准确结论           | 夹具 `single-purpose-color-picker` → `single_purpose/allow`（测试 2）                                                                                                                                                                                   |
| 多用途准确结论             | 夹具 `multi-purpose-productivity-hub`（便签待办 + 标签/会话管理两个用途簇）→ `multi_purpose/allow`（测试 3）                                                                                                                                            |
| 权限超集拦截               | 夹具 `permission-superset-calculator`（计算器申请 `<all_urls>`、`cookies`、`webRequest`、`scripting`、全站 content script）→ `permission_superset/reject`，`rejectionCodes` 含 `PERMISSION_SUPERSET/CRITICAL_CAPABILITY/BROAD_HOST_ACCESS`（测试 4、5） |
| 动态申请识别               | 夹具 `dynamic-web-clipper`（`optional_*` + `chrome.permissions.request` + 拼接字符串）→ `dynamic/review`；混淆括号/转义请求可恢复 `scripting/activeTab`（测试 6、7）                                                                                    |
| 篡改清单不崩溃且拒绝可观测 | 非法 JSON → `unknown/reject` + `MANIFEST_PARSE_ERROR`（测试 9）；错误类型/非字符串条目/`__proto__` 污染 → 结构化 issue 且无污染（测试 10）；`null/undefined/{}/''/42/true` 均不抛异常（测试 11）                                                        |
| 混淆代码 + 缺失字段        | `obfuscated-missing-fields`（十六进制转义键、括号链、`<all_urls>`+`cookies`、无 name/description）→ `permission_superset/reject`（测试 8）                                                                                                              |
| 审计状态硬上限             | `BoundedAuditState` 条目/字节双限并 clamp 到绝对天花板；超限 `capReached` + `AUDIT_STATE_CAP`；报告 `state`/`limits` 可观测（测试 12–15）                                                                                                               |
| 开销 ≤ 现有实现 1.1×       | 基准以现有 `ManifestJSONParser`（RJSON + AJV）为基线，1000 轮 × 6 夹具：`ratio=0.7216 ≤ 1.1`，`pass=true`（`benchmark.log`）；多次运行区间约 0.65–0.77                                                                                                  |
| 多线程无数据竞争           | 4 个 worker × 20 轮 × 6 夹具，所有 worker/轮结论完全一致（测试 18）；组件无模块级可变状态，目录常量冻结；主线程 `Promise.all` 共享 `SharedPermissionAuditState` 亦不越界（测试 14）                                                                     |

## 自检命令与结果（本目录日志）

- `npx jest tests/unit/test.permission-audit.js --runInBand` → `Tests: 19 passed, 19 total`（`targeted-tests.log`，退出码 0）
- `npm run build`（webpack）→ `compiled successfully`（`build.log`，退出码 0；`dist/addons-linter.js` 已含组件并可 `require` 到 `auditExtensionPermissions`）
- `npx eslint bin/* scripts/* src/*` → `0 errors, 10 warnings`，警告均为基线既有的 “File ignored …” 提示（`eslint-src.log`，退出码 0）
- `npx eslint --config tests/eslint.config.mjs tests/` → `0 errors, 3 warnings`，3 个 `jest/expect-expect` 警告来自既有大测试文件（`eslint-tests.log`，退出码 0）
- `npm run bench:permission-audit` → `{ "iterations": 1000, "fixtures": 6, "auditMs": 211.503, "legacyManifestParseMs": 293.107, "ratio": 0.7216, "limit": 1.1, "pass": true }`（`benchmark.log`，退出码 0）
- 全量 `npm run test-once`：`1753 passed, 3 failed, 1 skipped`；3 个失败全部位于 `tests/unit/scripts/test.dispensary.js`（联网下载/哈希流程在本沙箱 5s 默认超时），与本次改动无关；上一轮执行留下的 `dispensary-retry.log` 记录了同一环境问题（30s 超时下仍有网络/哈希不一致）。本次未修改 dispensary 及其夹具。

## 审核流程调用方式

```js
import { auditExtensionPermissions } from 'permission-audit';
const report = auditExtensionPermissions({ manifest, files });
if (report.decision === 'reject') {
  // 将 report.rejections / report.rejectionCodes 写入审核结论
}
```

或在既有 Linter 流程中：

```js
const linter = createInstance({ config: { _: [extensionDir] } });
const report = await linter.auditPermissions();
```

报告为纯 JSON 可序列化对象，字段契约见 `docs/permission-audit.md`。
