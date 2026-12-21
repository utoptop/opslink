# OpsLink 0.9.4

### Nexus AI 上游模型

在「模型设置 → Nexus AI」使用网关的 `/v1` 根地址。无需更换令牌，不要给混合服务统一追加 `/responses`。OpenAI 的上游服务同样使用 `https://api.openai.com/v1`。同一份配置可切换不同模型。

- GPT-6.3 Astra、GPT-6.2 Astra、GPT-6.2 Sol 及其 Nexus 别名在携带工具时优先使用 `/v1/responses`。同一工具循环中的后续调用沿用 Responses。加密的推理项目与对应的调用仅在本轮内存中使用，不写入工具事件和聊天历史。
- Gemini 使用 `/v1/chat/completions`，保留工具签名。原生 Gemini 服务不变。
- 对于其他兼容模型，Nexus AI 0.2.1 可用固定错误码说明推理与工具冲突。OpsLink 收到明确分类后可切换协议。未知 400 不会触发协议重试。已启用的独立路由组策略仍生效。
- 已经失败的历史任务不会自动执行。排查时可对照 Nexus AI 的「用量分析 → 调用记录」，请勿分享原始请求体或密钥。

[OpenAI 的工具调用说明](https://developers.openai.com/api/docs/guides/function-calling) 和 [无状态推理说明](https://developers.openai.com/api/docs/guides/reasoning) 介绍了如何保留工具结果与关联的推理项目。本次无需迁移数据库。
