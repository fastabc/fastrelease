# FastRelease

[English](README.md) | 中文

**在指定 Git 提交上检查 Go 发版清单和依赖关系。**

FastRelease 是面向多模块 Go 与前端仓库的只读命令行工具。它从本地 Git
对象读取源码，按显式策略检查 SDK 和 CLI，并在分批或同提交发版时核验每个
模块的源码提交与依赖完整性。

## 核心能力

| 命令 | 用途 |
| --- | --- |
| `modules` | 列出 Go 模块、package.json 和 GitHub Actions 工作流。可按角色或 `--go-floor` 筛选 Go 模块，或每行输出一个目录。 |
| `plan` | 计算标签、依赖层次、按事件触发规则分组的推送批次和前置门禁（支持 `--version auto` 演练预览），列出排除的非发布模块。 |
| `check` | 检查完整开发依赖图、严格发布目标及其上游（含同仓 `go.sum` 完整性），或按本地标签回放并校验提交祖先关系。 |
| `doctor` | 诊断 Git、编译与本机 Go 版本、模块最低版本、策略来源与 blob、SSH 签名者文件和可选的 `gh` 命令。 |
| `prefetch` | 按冻结提交显式预热本地 Go 模块下载缓存（需 `--network`，支持 `--match-go` 与 `--base`），不拉取未发布的同仓模块。 |
| `candidate` | 在隔离缓存中验证冻结 SDK 候选，支持已提交的消费者样例、build-only 目标及可选的独立可信外部校验和证据。 |
| `prepare-checksums` | 只读预览未打标的同提交发布版本的规范 VCS 校验和及同仓 go.sum 新增项，不写入、不证明公开发布。 |
| `verify` | 独立验证公开 Go 模块、SumDB、直连 Git 来源和消费者检查（支持 `--tag` 与 `--match-go`）。 |
| `api-check` | 并发对比冻结 SDK API 并离线解析同仓依赖，拒绝破坏性变更和 patch 新增接口（支持 `--base latest`、`--version next-minor\|next-patch`、`--jobs` 与 `--skip-pin-only`）。 |
| `ci-evidence` | 核对指定 SHA、运行尝试、任务及必需步骤。 |
| `frontend` | 规划 npm 包，验证 tarball 和动态插件资源。 |
| `status` / `tag` / `push` / `publish` | 只读检查与发布预览（支持 `--tag`；`status` 亦支持 `--version auto`），不执行写入。 |
| `rehearse` | 在自动创建的临时 Git 仓中验证真实签名、推送和恢复。 |

检查结果分层：清单合规不等于消费者、CI、制品或平台验收通过。默认只读；
执行冻结样例需要显式信任选项，公开网络校验需显式授权。工具不会创建标签、
推送或发布；正式 `--apply` 尚不支持；`rehearse --apply-local-fixture`
仅创建并操作自带临时仓，不接受外部仓库或远端参数。各项目保留自身发布权限
和原生测试。

## 快速开始

### 安装方式

可从 GitHub Releases 下载对应平台的预编译归档并用 `SHA256SUMS` 核验
（覆盖 `darwin`、`linux`、`windows` 的 `amd64` 与 `arm64`），也可使用
Go 1.25.0+ 从源码安装：

```sh
GOWORK=off GOTOOLCHAIN=local go install github.com/fastabc/fastrelease/cmd/fastrelease@v0.1.5
```

**CI 固定版本安装（无需 Go 或 sudo）。** 通过 `get.sh` 或根目录复合 Action
安装指定版本，并传入从该版本 `SHA256SUMS` 独立审核得到的平台归档摘要。安装
目录及其父目录应由自己控制，不要使用他人可写的共享目录：

```sh
set -e
FASTRELEASE=$(sh ./get.sh --version v0.1.5 \
  --sha256 <LINUX_AMD64_ARCHIVE_SHA256> \
  --bin-dir "$HOME/.local/bin")
"$FASTRELEASE" version
```

将**对应运行器 OS/CPU 的归档 SHA-256** 审核后写入消费者仓库。安装器同时检查
发布清单及实际归档，运行版本自检成功后才原子替换可执行文件。成功时标准输出
只有绝对路径。Linux/macOS 需要 `sh`、`curl`、`tar` 和 `sha256sum` 或
`shasum`；Windows 需要 Git Bash 等 POSIX shell 和 Info-ZIP `unzip`。

GitHub Actions 使用以下配置，将 Action 引用固定到**该发布标签对应的已审核
完整提交 SHA**，并填写对应运行器平台的归档摘要。后续步骤通过 `FASTRELEASE`
或 `path` 输出获取路径，不改 PATH、不授予发布权限：

```yaml
- uses: fastabc/fastrelease@<FULL_COMMIT_SHA> # v0.1.5
  with:
    version: v0.1.5
    sha256: <LINUX_AMD64_ARCHIVE_SHA256> # Linux amd64
- run: '"$FASTRELEASE" version'
```

安装器源码和制品摘要应分别固定，不执行浮动分支上的脚本，也不要从同一次下载
中取得并信任摘要。`go install` 是源码安装方式，不能替代对发布归档的验证；
消费者自身的发版门禁照旧。

**平台支持声明：** 发布工作流在 Linux 上运行原生测试，本机原生验证使用
macOS `arm64`。安装器离线样例覆盖全部六个系统与架构的归档组合；Windows
及其他平台归档为交叉编译产物，这些样例测试不能替代原生平台验收。

### 从源码构建

在仓库根目录使用 Git 和 Go 1.25.0+ 构建。唯一的 Go 依赖为
`golang.org/x/mod`。默认读取当前仓库已提交的 `HEAD`，未提交文件不能补齐
源码。

本仓库不发布任何项目策略。已审核的策略可保留在被 Git 忽略的本机目录（例如
`examples/projects/`）并通过 `--policy` 传入，也可通过 `--policy-path`
（可选 `--policy-ref`）直接从目标仓库的冻结提交中读取；两者同时传入时，
内容必须逐字节一致。

```sh
export GOWORK=off GOTOOLCHAIN=local
REPO=../example-sdk
POLICY=examples/projects/go/example-sdk.json   # 仅本机，不入库

go build -mod=readonly -o ./fastrelease ./cmd/fastrelease
./fastrelease modules --repo "$REPO" --ref HEAD
./fastrelease modules --repo "$REPO" --policy "$POLICY" \
  --version v1.0.0 --role sdk --format dirs
./fastrelease doctor --repo "$REPO" --policy "$POLICY"
./fastrelease doctor --repo "$REPO" --policy-path tools/release-policy.json
```

默认输出 JSON。`requires` 只包含同仓精确匹配的模块依赖，其他依赖版本归入
`external_requires`。`unresolved` 标记根模块命名空间内找不到清单的引用。
前端包的 `private` 标记和同仓依赖只描述工作区关系。

### 回放分批发版

```sh
./fastrelease plan --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/v1.0.0 --version v1.0.0
./fastrelease check --repo "$REPO" --policy "$POLICY"
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/v1.0.0 --strict --version v1.0.0 \
  --target . --target wire
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --ref refs/tags/client/v1.0.0 --tag client/v1.0.0
./fastrelease check --repo "$REPO" --policy "$POLICY" \
  --published --version v1.0.0
```

在分批发版中，上游基础层（例如 `.` 和 `wire`）可以先在较早提交上通过严格
检查，此时下游模块仍保留本地替换；随后下游模块在后代提交上固定依赖并打标
签。

- `check` 检查全仓开发依赖，包含测试模块。本地替换只能指向对应 SDK 的准确目录（除非在 `development_external_replaces` 中显式声明）。同仓 `v0.0.0` 必须有对应替换。可发布模块禁止 `toolchain` 和 `exclude` 覆盖。
- `--strict --version` 额外检查所选目标及全部上游，拒绝本地替换、占位或演练版本、与目标版本不同的同仓依赖，以及缺失或不匹配的同仓 `go.sum` 条目（精确的上游 `/go.mod` 哈希及直接依赖的有效 `h1:` 归档哈希）。默认选择全部可发布目标。
- `--tag` 从标签名推导严格检查的目标和版本。`--ref` 单独指定被检查的提交。要核对该标签的源码，传入完整的 `refs/tags/...`。
- `--published --version` 先读本地根标签的清单，再按各自标签检查所选模块及其上游，不能与 `--ref` 或 `--tag` 同时使用；启用 `same_commit` 时先核验所有标签指向同一提交，分阶段模式下核验上下游标签之间的 Git 祖先关系。报告包含提交、`go.mod` SHA-256 和样例 blob ID。公开可下载性和消费者测试仍需单独验证。
- `doctor --allowed-signers FILE` 只在本次调用检查文件是否可读，默认从 Git 配置读取位置。可读性无法证明签名有效或身份可信。

## 项目策略

通过 `--policy` 传入本地文件、通过 `--policy-path` 指定冻结提交中的策略路
径，或同时传入两者。报告包含 `policy_sha256`（从 Git 读取时同时包含
`policy_blob`）。最小策略需声明根模块身份，并为每个模块目录指定角色。

```json
{
  "module": "example.org/lib",
  "roles": {
    ".": "sdk",
    "wire": "sdk",
    "client": "sdk",
    "cmd/tool": "cli",
    "internal/integration": "test"
  },
  "same_commit": true,
  "release_order": "sdk-first",
  "tag_event_patterns": ["cmd/tool/v*"],
  "partial_fixtures": true,
  "fixtures": {
    ".": "tools/testdata/root_test.go"
  },
  "build_only_targets": ["wire", "client"]
}
```

- `roles` 将每个发现的 Go 模块分类为 `sdk`、`cli`、`app`、`test`、`example` 或 `benchmark`。仅 `sdk` 与 `cli` 生成 Go 模块标签；`app` 仅做清单边界检查。
- `fixtures` 为 SDK 目录映射已提交的消费者测试文件。开启 `partial_fixtures` 时，无夹具的 SDK 可显式列入 `build_only_targets`，对模块归档内全部公开非 `main` 包执行空导入编译与 `go vet`；报告中 `tests_passed` 为 `0` 且 `scope` 明确标为 `build-only-no-fixture`，不会与真实夹具测试混淆。
- `root_requires` 限定根模块 `go.mod` 的完整依赖集合（含 `// indirect`），并要求其他模块引用相同依赖时版本一致。`exact_dependencies` 与 `forbid_dependencies` 按目录约束同仓直接和传递依赖。`forbid_requires` 禁止指定 `go.mod` 声明特定模块，包含间接依赖。
- `versions` 支持独立子模块版本，`release_order` 区分 `dependency`、`sdk-first` 和 `root-last`，`same_commit` 强制所有目标来自同一源码提交。
- `tag_event_patterns` 声明会触发 GitHub Actions 工作流的标签模式（支持 `*` 和 `**`）。触发工作流的标签每批最多 3 枚；不触发工作流的标签在同一阶段内合并为一次原子推送。省略该字段时保守地按每批最多 3 枚拆分。
- 未知字段和重复键会导致检查失败。

使用 `v1.2.3` 或 `v1.2.3-rc.1` 等规范版本。模块路径可带 `/v2` 后缀且
`go.mod` 保留在模块根目录。物理主版本子目录暂不支持。

## 独立消费者与其他产品

```sh
./fastrelease prefetch --repo "$REPO" --policy-path tools/release-policy.json \
  --match-go --network
./fastrelease candidate --repo "$REPO" --policy-path tools/release-policy.json \
  --version auto --match-go --trust-fixtures
./fastrelease verify --repo "$REPO" --policy-path tools/release-policy.json \
  --tag client/v1.0.0 --published --network --trust-fixtures
./fastrelease api-check --repo "$REPO" --policy-path tools/release-policy.json \
  --base latest --version next-minor --trust-source --tool-network
./fastrelease api-check --repo "$REPO" --policy-path tools/release-policy.json \
  --base latest --version next-minor --skip-pin-only --trust-source --tool-network
./fastrelease frontend plan --repo "$WEB_REPO" --policy "$FRONTEND_POLICY"
./fastrelease status --repo "$REPO" --policy-path tools/release-policy.json --version auto
./fastrelease rehearse --apply-local-fixture
```

候选源码和模块归档仅使用冻结 Git 对象，合成版本不当作已发布证据；对已固
定到目标版本的清单，候选校验还会将已提交的同仓 `go.sum` 哈希与实际归档及
`go.mod` 哈希逐一比对。只读预览与离线候选命令（`plan`、`status`、
`candidate`）支持 `--version auto`：当同仓模块统一固定到尚未打标的候选版
本且无本地替换时保留该精确版本（仍执行严格 `go.sum` 比对），在已发布标签
之后的开发提交上则自动推导不冲突的 `-candidate.N` 版本；`check --strict`
及 `tag`/`push`/`publish` 仍要求显式版本号或 `--tag`。`--match-go` 仅选
择最低 Go 版本与 `--go` 匹配的 SDK。`prefetch --network` 从冻结提交预热
本地外部依赖缓存（跳过未发布同仓模块；加 `--base latest` 可同时预热基线
已发布模块供离线 `api-check` 使用）。公开验证同时比较代理下载与独立 Git
来源，并与 `check` 对称支持 `--tag`。`--trust-fixtures` 表示信任所选源
码；隔离 Go 缓存并非执行沙箱。API 工具需要至少 Go 1.26，`--tool-network`
只允许获取固定版本的 `apidiff`（亦可用 `--apidiff` 指定预装二进制）；被检查
源码外部依赖走本地缓存，同仓依赖则从冻结源码树离线解析。`api-check` 默认并发
执行（可用 `--jobs N` 调整），在结果中标记 `status`（`checked`、`unchanged`、
`skipped_pin_only`、`new`），自动无损跳过相对基线零改动的模块，并兼容历史
基线 `go.sum` 及新版本新增的 SDK 模块。本地快速迭代时可加 `--skip-pin-only`
跳过仅升级同仓依赖版本号的子模块（前提是其上游依赖已在同次运行中受检，报告
`scope` 显式标为 `frozen-public-go-api-native+skip-pin-only`）。历史策略变化
时可用 `--base-policy` 指定已审核的独立基准策略。

### 候选证据与同提交校验和准备

SDK 的生产 `go.sum` 已完整时，独立消费者因 MVS 仍可能需要额外的公开模块
版本或仅 `/go.mod` 的依赖图记录。不要为了演练通过而污染生产校验和。
可信的联网步骤生成限定范围的证据文件，同一版本、提交、策略、目标及 Go
工具链下，后续候选验收仍离线运行：

```sh
# 私有临时目录，证据文件必须尚不存在。
EVIDENCE_DIR=$(mktemp -d)
./fastrelease prefetch --repo "$REPO" --policy-path tools/release-policy.json \
  --version v0.2.0-candidate.0 --network --match-go \
  --evidence-out "$EVIDENCE_DIR/graph.json" > "$EVIDENCE_DIR/report.json"
# 从可信的 prefetch 报告取得 evidence_sha256，两步骤 Go/目标参数一致。
./fastrelease candidate --repo "$REPO" --policy-path tools/release-policy.json \
  --version v0.2.0-candidate.0 --match-go --trust-fixtures \
  --evidence "$EVIDENCE_DIR/graph.json" --evidence-sha256 "$REVIEWED_EVIDENCE_SHA256"
```

证据仅补充与冻结验收输入绑定的公开模块校验和；联网获取步骤通过公开
Go Proxy/SumDB 认证额外模块身份。摘要需要由可信步骤独立提供，不能仅凭
证据文件自身得出的摘要建立信任。建议在同一 CI 私有任务传递文件及摘要，
跨任务传递时应额外认证制品。证据不会覆盖已跟踪校验和、放行私有依赖、
提供同仓校验和、放宽 tidy 完整性或证明发布。原候选不提供证据时仍保持原有严格行为。同提交版本真正发布后，可使用
`prefetch --ref refs/tags/v0.2.0 --version v0.2.0 ...` 获取绑定冻结根标签
的证据，再将同一证据及可信摘要选择性传给 `verify --published --network`。
真实标签、公开代理/SumDB 和独立 Git 来源验证仍必需；提交或依赖闭包不匹配
（包括不同提交分段发布的标签集合）时拒绝使用该证据。

对 `same_commit: true` 且所有模块已统一固定到尚未打标的明确版本的仓库：

```sh
./fastrelease prepare-checksums --repo "$REPO" \
  --policy-path tools/release-policy.json --version v0.2.0
```

只读报告按依赖顺序计算规范 VCS 模块归档的预期校验和，必要时考虑上游模块
建议新增的 go.sum 项。审核 `go_sum_additions` 及建议文件内容与摘要，仅在
源码项目应用审核通过的新增记录，提交后对新的冻结提交重复检查。
`ready: true` 仅表示不再需要新增记录，不代表测试、标签、SumDB 或发布已
验证。最终提交执行原有严格检查和精确版本候选；真正发布后才能以公开验证
确认来源。源码或策略变化后重新计算。存在本地目标标签时拒绝、不覆盖冲突
校验和。离线命令无法证明远端标签不存在，需单独检查发布渠道状态。


CI 证据可离线核对（参见[样例说明](internal/evidence/testdata/README.md)），
明确使用 `--github` 时进行只读远端核对。前端 tarball 与动态资源验证需提供
实际制品和本机审核过的包策略；只有清单或本地构建不能证明 npm 公开发布。

## 开发与验证

```sh
export GOWORK=off GOTOOLCHAIN=local
go mod tidy -diff
go mod verify
test -z "$(gofmt -l cmd internal)"
go vet -mod=readonly ./...
go test -race -mod=readonly -count=1 ./...
```

公开测试使用隔离的临时 Git 仓库和 `example.org` 合成策略。`examples/projects/`
下的本机策略与 `*_local_test.go` 中的真实仓回放被 Git 忽略，缺失时自动跳过；
本机验收时设置 `FASTRELEASE_REQUIRE_LOCAL_POLICIES=1` 与
`FASTRELEASE_REQUIRE_REPLAY=1`，可将缺失策略或缺少本地仓库转为直接失败。

[CI 工作流](.github/workflows/ci.yml)覆盖最低 Go 版本和项目日常工具链。
[发布工作流](.github/workflows/release.yml)在 `v*` 标签上执行测试、构建可复
现的多平台归档与 `SHA256SUMS` 并创建 GitHub Release。公开检出不包含本机回
放测试。

## 许可证

[MIT](LICENSE)
