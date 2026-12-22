# 机器人 APT 作业接入说明

当前实现供离线评审。真实发布需另行批准、部署和验收。本作业只管理 `software2` 桶的 `apt/{testing,stable}/{debian,ubuntu}/`。测试渠道同样公开，只能接收获准永久公开的包。软件、固件、OTA 和下载站沿用原作业。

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

输出一个以请求 SHA-256 命名的 JSON 和一个小于 2 GiB 的 `snapshot.tar`。只有公钥和按清单列出的签名源文件能进入资产。已批准的历史请求位于 `apt-releases/<sha256>.json`，不要修改或删除。首次创建无需上一个请求，后续操作追加 `--previous 上一个同目标同渠道的请求摘要`。所有晋级还须追加 `--tested 当前测试源请求摘要`。

| 操作 | 发布前需要核实 |
|---|---|
| testing | 追加一个完整候选。实物、许可、维护脚本和同名冲突已审核。 |
| promote | 同一候选已在该目标测试通过。控制仓回读当前测试入口、对应按摘要索引和实际包，不重新打包。 |
| withdraw | 从最新正式快照移除指定候选，保留其他候选和共享依赖。不能清空正式渠道。 |
| renew-testing、renew-stable | 保持包集合，更新签发和到期时间。密钥轮换需事先在客户端部署过渡密钥环。 |

## 上线前准备

- 核实桶现状、版本控制、缓存和目录占用。限制写入者只操作指定的 `apt/` 范围，禁止删除。只有本作业可写。作业使用 `tos-apt-production` 串行组，写前回读不能代替服务端原子条件写入。如果还有外部并发写入者，先停用本作业并解决权限或条件写入问题。
- 独立核准测试和正式签名身份。分别设置仓库变量 `APT_TESTING_KEY_SHA256`、`APT_TESTING_SIGNER`、`APT_STABLE_KEY_SHA256`、`APT_STABLE_SIGNER`。摘要为小写 SHA-256，签名者是实际签名密钥的完整大写指纹。不得从待验清单现场取得信任值。演练密钥和演练快照禁止上线。签名私钥留在签名端。
- 核对 `APT_TOSUTIL_SHA256` 和工具来源，确认受保护环境 `release-publishing` 的审批人、分支限制与区域。沿用 `TOS_ENDPOINT` 和 `TOS_REGION`，写入使用范围受限的环境凭据 `APT_TOS_ACCESS_KEY_ID`、`APT_TOS_SECRET_ACCESS_KEY` 和可选 `APT_TOS_SECURITY_TOKEN`。检查原自动任务的权限无法绕过独立审批。
- 确认 master 分支保护和 `XiaoRGEEK` 的审核要求有效。原有 master 推送任务仍会运行原有检查和站点部署。新请求目录与原 `releases/`、下载元数据白名单分开，APT 作业只接受手动触发。

## 获批后的发布顺序

1. 发布人员用标签 `apt-<请求摘要>` 创建 Draft Release，且只上传 `snapshot.tar`。提交同一请求的 JSON 到 `apt-releases/`，通过清单 PR 审核。仅上传脱敏、可公开的内容。本作业保留草稿状态，不自动将归档设为公开 GitHub Release。
2. 在已审核的 master 上按请求摘要手动发起一次 `Publish one reviewed APT snapshot`。验包任务以单独运行环境下载草稿，核对资产摘要、双签名、时间、索引和包。受保护环境批准后，写入任务重新校验同一资产摘要，再配置专用写入凭据。测试成功不会触发晋级。
3. 作业先写入和回读不可变 DEB 与按摘要索引，再写固定别名、分离签名及 Release，最后切换 InRelease。回读核对公开 HTTPS、大小、摘要、缓存头和 DEB Range。成功回执记录请求、目标、前后入口和复用数量。排队不能作为发布成功的证据。
4. 若中断，先核实当前入口及失败环节。基准不变时重新执行完全相同的请求。已切换的入口须全量回读一致。遇到不可变冲突、过期、基准改变或历史证据不符时停止，重新核准，禁止强制覆盖。保留历史对象供旧索引下载。已安装版本通过更高修复版恢复。

最终以各系统的独立 HTTPS 客户端、缓存失效和真实设备回执验收。测试环境不会证明线上权限、缓存传播、实际灾难恢复或网关可用性。
