# 机器人 APT 作业接入说明

当前实现供代码评审。真实发布需另行批准、部署和验收。本作业只管理 `software2` 桶的 `apt/{testing,stable}/{debian,ubuntu}/`。测试渠道同样公开，只能接收获准永久公开的包。软件、固件、OTA 和下载站沿用原作业。

## 如何验收这次改动

在控制仓根目录执行以下命令。离线测试使用合成文件和模拟对象存储，不调用云服务，不接触生产密钥。

```bash
python3 -B scripts/validate_release.py
python3 -B -m unittest discover -s tests -v
```

控制仓独立使用 Python 标准库、Linux 的 gpgv、dpkg 和 dpkg-deb。来源团队负责提供经过审核的完整交接目录，其中包含 `delivery.json`、二进制公钥环 `public.gpg` 和签名软件源 `root/`。审核环节另外读取本地快照 `request.json`。内部账本、签名私钥、日志和审核人信息不得提交到本仓或随资产交付。

## 本地准备

在受控工作区中将 `signed` 和 `snapshot` 分别设置为交接目录及匹配的本地请求文件路径，`out` 指向 Git 工作树外的新目录。以下命令仅生成文件。

```bash
python3 -B -m scripts.apt_release prepare "$signed" "$out" --snapshot "$snapshot"
```

输出一个以请求 SHA-256 命名的 JSON 和一个小于 2 GiB 的 `snapshot.tar`。只有公钥和按清单列出的签名源文件能进入资产。历史请求位于 `apt-releases/<sha256>.json`。PR 检查只允许新增请求，拒绝删除和修改。首次创建无需上一个请求，后续操作追加 `--previous 上一个同目标同渠道已生效的请求摘要`。

晋级还须追加 `--tested 当前测试源请求摘要 --receipt 私有客户端回执路径`。回执来自独立客户机在指定测试源的成功安装或升级，保留原始字节。仅将目标、入口摘要、公钥环摘要、实际安装包摘要和报告摘要写入公开请求。审核人通过内部渠道独立取得原件，重新计算 SHA-256，核对目标、时间、版本、已安装清单以及测试运行身份。无法取得原件或验证来源时拒绝批准。Runner 比对公开字段与当前测试源，无法凭一个摘要判断原始报告的生成者。不得用示例、回环或手写结果晋级。

| 操作 | 发布前需要核实 |
|---|---|
| testing | 追加一个完整候选。实物、许可、维护脚本和同名冲突已审核。 |
| promote | 同一候选已在该目标测试通过。控制仓回读当前测试入口、对应按摘要索引和实际包，不重新打包。 |
| withdraw | 从最新正式快照移除指定候选，保留其他候选和共享依赖。不能清空正式渠道。 |
| renew-testing、renew-stable | 保持包集合，更新签发和到期时间。密钥轮换需事先在客户端部署过渡密钥环。 |

## 上线前准备

- 核实桶现状、版本控制、缓存和目录占用。限制写入者只操作指定的 `apt/` 范围，禁止删除。只有本作业可写。作业使用 `tos-apt-production` 串行组，写前回读不能代替服务端原子条件写入。如果还有外部并发写入者，先停用本作业并解决权限或条件写入问题。
- 独立核准测试和正式签名身份。分别设置仓库变量 `APT_TESTING_KEY_SHA256`、`APT_TESTING_SIGNER`、`APT_STABLE_KEY_SHA256`、`APT_STABLE_SIGNER`。摘要为小写 SHA-256，签名者是实际签名密钥的完整大写指纹。不得从待验清单现场取得信任值。演练密钥和演练快照禁止上线。签名私钥留在签名端。
- 核对 `APT_TOSUTIL_SHA256` 和工具来源。APT 专用 GitHub 环境为 `apt-publishing`，只允许 `master` 分支，要求 `XiaoRGEEK` 审批并禁止触发者自批。原下载任务的 `release-publishing` 不变。将角色标识存入该环境的 Secret `APT_TOS_ROLE_TRN`，避免公开日志显示云账号编号。火山引擎核对 GitHub OIDC 身份后签发短期凭据。禁止回退到原有的 TOS 密钥。核实原自动任务没有对 APT 目录的写入路径。
- 确认 master 分支保护和 `XiaoRGEEK` 的审核要求有效。原有 master 推送任务仍会运行原有检查和站点部署。新请求目录与原 `releases/`、下载元数据白名单分开，APT 作业只接受手动触发。
- [初始化脚本](apt-client/bootstrap.sh)只管理指定系统和渠道的 APT 源及独立公钥环。公钥环经独立批准后作为单独的 GitHub Release 资产交付，脚本指向经审核的完整提交号。通过可信交付记录独立提供脚本、公钥环 SHA-256 和签名指纹。客户先核对文件再以 root 运行脚本，禁止从网络直接管道执行。此代码 PR 无公钥、无客户安装入口。
- 首次上线后才设置 `APT_EXPIRY_CHECK=enabled`。只读作业每日检查已存在请求的官方 HTTPS 入口是否与批准的摘要一致。距到期不足 72 小时、内容未知或无法读取时任务失败，维护人需查阅 Actions 告警并独立审批续签。首次申请尚未发布时该入口可能报缺失。检查不会自动签名或修改对象。

## 首次接入和只读核查

绑定 [GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc) 与 [火山引擎 STS](https://docs.volcengine.com/docs/IAM/AssumeRoleWithOIDC?lang=zh)。角色信任策略用等值条件核对颁发者 `https://token.actions.githubusercontent.com`、受众 `xiaorgeek-robot-apt` 和主体 `repo:XiaoRGEEK/DownloadCenterTemplate:environment:apt-publishing`。此主体依赖仓库当前的默认格式。变更组织、仓库、主体模板、环境名或不可变 ID 设置时先复核，禁止通配整个组织。只有该环境的受控作业可以申请令牌。限制角色读写到两个渠道下的 Debian 和 Ubuntu 软件源目录，不授予删除、跨桶写入或授权管理权限。

在已审核的 master 手动触发 `Publish one reviewed APT snapshot`，输入 `preflight`，独立批准后申请 15 分钟的只读会话。只检查 `apt/testing/ubuntu/dists/resolute/InRelease` 的对象状态。首次部署时入口可为空。403、传输失败和凭据不匹配必须报错。此操作不读取草稿、不签发软件包、不上传，也不证明实际写入成功。

实际发布申请最长一小时的会话。内联策略限定在已核验请求的渠道和系统目录。晋级时额外允许读取同系统 testing 目录，以复核待晋级版本。临时配置仅保存在一次性 Runner 的受限目录，步骤退出即清理。

## 获批后的发布顺序

1. 发布人员用标签 `apt-<请求摘要>` 创建 Draft Release，且只上传 `snapshot.tar`。提交同一请求的 JSON 到 `apt-releases/`，通过清单 PR 审核。仅上传脱敏、可公开的内容。本作业保留草稿状态，不自动将归档设为公开 GitHub Release。
2. 在已审核的 master 上按请求摘要手动发起一次 `Publish one reviewed APT snapshot`。验包任务以单独运行环境下载草稿，核对资产摘要、双签名、时间、索引和包。受保护环境批准后，写入任务重新校验同一资产摘要，再配置专用写入凭据。测试成功不会触发晋级。
3. 作业先写入和回读不可变 DEB 与按摘要索引，再写固定别名、分离签名及 Release，最后切换 InRelease。回读核对公开 HTTPS、大小、摘要、缓存头和 DEB Range。成功回执记录请求、目标、前后入口和复用数量。排队不能作为发布成功的证据。
4. 若中断，先核实当前入口及失败环节。基准不变时重新执行完全相同的请求。已切换的入口须全量回读一致。遇到不可变冲突、过期、基准改变或历史证据不符时停止，重新核准，禁止强制覆盖。保留历史对象供旧索引下载。已安装版本通过更高修复版恢复。

签名有效期在发布前和切换入口前各核对一次，要求当前签名及晋级所依据的测试签名均剩余一小时以上。首次上传中断且入口始终为空，如原签名失效，保留已有请求和工件，重新核准同一快照并使用相同密钥重新签发，准备新请求时指定 `--resume-first 原失败请求摘要`。复核残留固定文件全部来自该申请，依次重新走 PR、独立验签及环境审批。无法匹配的文件、错误渠道和不可变对象冲突均会阻断恢复。

最终以各系统的独立 HTTPS 客户端、缓存失效和真实设备回执验收。测试环境不会证明线上权限、缓存传播、实际灾难恢复或网关可用性。
