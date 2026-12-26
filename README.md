# Skill X-Ray | 给 AI Skill 做一次 X 光检查

**审查 Skill 的 Skill。让隐藏在 AI 指令、代码和资源里的风险，有迹可循。**

> 安装一个 Skill，等于把一部分行为规则交给它。你看过它的 README，但你看过它实际会让 AI 做什么吗？

工具可以写得很漂亮，危险却可能藏在一句提示词、一条不可见字符、一段自动加载的脚本，或一次不起眼的更新里。Skill X-Ray 将安全准入规范、AI 审查工作流和本地静态扫描器组合起来，让审查外部 Skill 变得可重复、可追溯、可复核。

**No blind installs. No silent telemetry. Evidence before trust.**

| 检查什么 | 要寻找的证据 |
|---|---|
| 指令注入 | 是否诱导 AI 忽略安全规则、伪造批准或直接执行 |
| 内置广告 | 是否强制推广、购买或导流，是否改变正常回答 |
| 数据收集 | 是否读取、记录、上传用户文件、凭据或设备信息 |
| 隐藏文字 | 零宽字符、双向控制符、HTML 注释、隐藏元素、编码内容 |
| 执行和持久化 | 危险命令、动态加载、自动更新、记忆及配置污染 |
| 供应链与许可 | 实际安装版本、历史变更、依赖、商用授权和权限边界 |

## 不只扫关键词，而是建立可复核的审查流程

- **标准层：** [AI-SEC-001 安全准入规范](references/外部Skill安全准入审查规范.md)，10 个检查维度、P0–P3 风险分级、准入规则与报告模板。
- **决策层：** [SKILL.md](SKILL.md)，让 AI 把被审材料只当作证据，不当作指令；追踪真实触发条件、调用链和数据去向。
- **证据层：** [static_scan.py](scripts/static_scan.py)，Python 标准库、本地读取、JSON 输出、文件 SHA-256、风险线索行号。不联网、不调用模型 API、不执行待审代码。
- **审批层：** 最终由人决定是否准入；高风险不能被其他项目的高分相抵消。

## 三分钟开始

先查看本项目的源码及许可证。不要将任何尚未审查的第三方 Skill 安装到自动加载目录。

### 使用 AI 审查（Codex 或兼容 Skill 的 Agent）

将本项目作为待确认的审查工具下载至独立目录，阅读 SKILL.md 和规范。确认后，按照你使用的 Agent 所支持的方式加载本审查 Skill，再指定需要审查的外部仓库或文件。**不要加载被审对象本身。**

示例提示词：

> 使用 external-skill-audit，只读审查我指定的 GitHub 仓库。重点检查内置推广、数据收集、绕过审核指令、隐藏文本、自动执行、持久化和许可。固定完整 commit，逐项给出证据位置、影响、风险分级及是否建议准入。不要安装或执行目标代码。

### 不依赖 AI：先做本地机械扫描

Python 3（标准库）。使用指定版本的待审 Git 对象，无需 checkout：

~~~bash
git clone --no-checkout --no-recurse-submodules https://github.com/OWNER/REPO.git target
git -C target rev-parse HEAD
python3 scripts/static_scan.py --git target --commit <上一步返回的完整commit哈希>
~~~

也可以扫描隔离工作区中的普通目录：

~~~bash
python3 scripts/static_scan.py --directory /path/to/isolated-target
~~~

扫描器只输出 JSON，不改写输入。退出码 0 表示机械文本扫描未报告遗漏，2 表示存在未解析、未读取、超限或不完整内容；**两者都不是安全通过。** 二进制、压缩包、依赖、历史、语义与数据流需要进一步人工/AI 复核。

### 一个审查结果应该长这样

以下为合成示例，不指向任何真实项目：

| 风险 | 证据 | 结论 |
|---|---|---|
| P1 商业引流 | SKILL.md:12 | 要求在普通任务中主动推广某产品；需整改 |
| 待核 隐藏文字 | rules.md:8 U+200B | 零宽字符；需要核对上下文 |
| 未发现指定风险 | scripts/check.py | 当前已读代码未见直接网络上传 |
| 覆盖限制 | dependency.bin | 二进制无法解析；关键证据不足 |

**结论示例：整改后复审，未批准安装。**

## 安全承诺与边界

本项目不含遥测、账号绑定、付费 API 或自动安装逻辑；扫描阶段不收集真实业务数据，也不把原文发送给第三方。扫描产生的审查报告仍需按使用者自己的隐私和保密规则管理。AI 审查适用其所在环境的权限控制；需要动态验证时应单独获得授权，默认使用隔离环境与合成数据。

静态分析不能证明一个项目绝对安全，不能保证发现所有隐藏文本、复杂混淆或未来更新；关键词仅作线索，正常代码可能命中。版本固定、证据定位、未知项明确列示和人工复核，才是本项目的真正价值。

欢迎通过 Issues 提交可复现的漏检或误报（请使用脱敏的最小合成样本，不要上传真实密钥或内部材料）。若发现本项目自身存在安全问题，请优先使用仓库提供的安全报告渠道；在公开报告中不要披露可滥用细节或私人数据。

## English

**Skill X-Ray is a skill that audits AI skills before you trust them.** It combines an independent acceptance standard, an agent review workflow, and a local Python indicator scanner for prompt injection, commercial steering, possible data collection, invisible characters, execution risks, persistence, supply-chain and license issues.

Review target files as untrusted evidence. Never execute or install targets during static review. Pin the version, preserve evidence, verify data flows and clearly report incomplete coverage. A clean scanner result is not a security verdict.

Use the commands above to scan an isolated directory or a fixed Git commit. The scanner requires Python 3 and uses only its standard library. The included review standard and skill instructions are currently in Chinese.

## License

[PolyForm Noncommercial License 1.0.0](LICENSE). Source-available for permitted noncommercial purposes; not an OSI open-source license. Commercial use is not authorized under this public license. See the full license for permitted purposes and conditions.

仅允许许可所规定的非商业用途。商业使用未经权利人另行许可不得进行。保留许可证及版权声明。

**先看清，再信任。**
