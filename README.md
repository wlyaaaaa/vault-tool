# vault-tool 本地文件加密

- **这是什么：** 把选定的文件加密成 `vault.enc`，以后在本机输入密码就能查看或取出。
- **我怎么用：** 在本目录运行 `python vault_tool.py`，按菜单选加密、查看或导出；原文件默认保留。
- **怎么知道正常：** 加密后，用原密码（和需要的密钥文件）在本机实际打开一次，核对里面的文件。
- **坏了怎么提醒我：** 没有自动提醒，出问题直接跟 AI 说。
- **让 AI 做什么：** 检查加密文件的信息和操作步骤。密码只在本机自己输入，不发给 AI。

私人 Key 仓库的密文备份和回读步骤见 [Key 仓库工作流](docs/key-repository-workflow.md)。密码或必需的密钥文件丢了，就无法找回。

**图片载体。** 用 `python vault_tool.py info --vault-file "图片路径"` 查看结构，或把 `info` 换成 `assess` 评估风险，都不用先提取密文。检查通过不代表密码可用。`decrypt --no-disk` 和 `passwd` 只读取脚本旁的 `vault.enc`，不接受 `--vault-file`。这个文件本身可以是图片载体；改密仅支持 VAULT03，保留原封面和另一槽的密文。

**VAULT03 编辑扩容。** 本地编辑程序可在槽位容量不足时调用 `expand_unlocked_slot`：确认只有一层时显式指定 `allow_single_layer=True`；要保留两层，须用另一层的密码验证并一起重建。命令行没有原地扩容选项；对普通密文库可用 `python vault_tool.py rebuild --out "新文件路径"` 生成经验证的副本，原库保留。

公开指标定义见 [docs/live.contract.json](docs/live.contract.json)。现役实况的完整接入单由 PCConfig 指向私有配套，另读本人份的外部元数据。按需生成公开指标：
`python vault_tool.py doctor --json --live-output docs/live.snapshot.json`。
如需本人份，另加 `--owner-live-output <私有位置的JSON> --vault-file <明确的密文文件>`。使用图片保存保险箱时，加 `--live-carrier <图片路径>`，实况主读数取该图片的大小和改动时间，另列独立文件的状态，旧日志仍取自独立文件目录。图片缺失时不拿独立文件替代。快照只查外部属性和旧日志动作前缀，不解密。
本人份放本机登记的私有运行目录，不能写进公开源码目录。本机沿既有每晚自检刷新外部元数据；源文件未变时静态快照保留原取数时刻。
相关验证：`python -m unittest discover -v`；`pwsh -NoProfile -File scripts/Test-Publish-KeyVaultToGitHub.ps1`（均使用虚构数据）。
