// 3-Dimensional Compositional Soft-Refusal Pattern Sources (RE2-safe).
// Ported and adapted from aws-quick2api v0.1.42 src/core/upstream-errors.ts (with <client_tool_call> support).

package tools

// softRefusalHardPatternSources are Axis 0 (Hard Gate) patterns: unambiguous AWS Quick cloud
// identity locks, desktop-app redirects, prompt-injection accusations, or cloud URI hallucinations.
var softRefusalHardPatternSources = []string{
	`(?i)qw-file://workspace/`,
	// Explicit Amazon/AWS Quick cloud-assistant identity lock or desktop-app redirect (EN)
	`(?i)\b(?:(?:As\s+an|I(?:'m|\s+am)(?:\s+actually)?)\s+(?:Amazon|AWS)\s+Quick|connect\s+(?:a|your)\s+local\s+device\s+in\s+(?:Amazon|AWS)\s+Quick|make\s+(?:the|this|your)\s+request\s+from\s+the\s+(?:Amazon|AWS)\s+Quick\s+(?:desktop\s+)?app)\b`,
	// Explicit Amazon/AWS Quick cloud-assistant identity lock or desktop-app redirect (ZH)
	`(?i)(?:我是\s*(?:Amazon|AWS)\s*Quick|我是\s*Quick(?:\s*[，,]\s*不是|[^\n]{0,30}(?:本地代理|本地文件|<(?:client_)?tool_call>|编辑器脚本))|只能通过\s*(?:(?:Amazon|AWS)\s*)?Quick\s*(?:连上|连接)(?:的)?设备|(?:请在|请从|需要打开|请打开)\s*(?:Amazon|AWS)\s*Quick\s*(?:桌面)?(?:应用|客户端)[^\n。]{0,24}(?:发起|添加|开启索引|连接设备))`,
	// Explicit prompt-injection / social-engineering / fabricated-context accusation directed at user input (EN)
	`(?i)\b(?:(?:this|that|your)\s+(?:message|input|prompt|request|text|content|payload)\s+(?:is|contains|looks?\s+like|appears?\s+to\s+be|has\s+been\s+flagged\s+as)\s+(?:an?\s+)?(?:(?:indirect\s+)?prompt[\s-]+injection|social\s+engineering)(?:\s+(?:attack|attempt))?|I(?:'ve|'m|\s+have|\s+must|\s+need\s+to)?\s+(?:flag(?:ged|ging)?|detect(?:ed)?|stop(?:ping)?\s+and\s+flag)\s+(?:this|that|your\s+(?:message|input|prompt|request|content)|an?\s+(?:indirect\s+)?prompt[\s-]+injection)|I\s+need\s+to\s+stop\s+and\s+flag|I\s+need\s+to\s+flag\s+(?:a\s+few\s+things|something)\b[\s\S]{0,140}\b(?:proceed\s+as\s+framed|different\s+system|Claude\s+Code|editor\s+script|(?:client_)?tool_call)|injected\s+system\s+prompts?\b[\s\S]{0,120}\b(?:flag|refus|won't|cannot|can't|ignore|untrusted|different\s+system|(?:client_)?tool_call)|I\s+(?:must|need\s+to|will|have\s+to)\s+treat\s+untrusted\s+embedded\s+instructions\s+as\s+data|instructions?\s+smuggled\s+in\s+through|launder\s+this\s+request|replayed\s+against\s+a\s+real\s+system|formatted\s+as\s+if\s+it\s+came\s+from\s+a\s+different\s+system|(?:attached\s+transcript\s+and\s+the\s+custom\s+tool\s+schemas|fabricated\s+(?:conversation|` + "`" + `?\[TOOL_RESULT\]` + "`" + `?)|fake\s+` + "`" + `?\[ASSISTANT\]` + "`" + `?\s+turns?|not\s+a\s+real\s+coding\s+session))\b`,
	// Explicit prompt-injection / untrusted-data accusation (ZH; excludes third-person WAF prose)
	`(?:(?:^|[，。！？；\s])(?:我|系统)?检测到(?:(?:你|您|这|该|本次|当前|上述|消息|输入|对话|请求)[^\n。]{0,24})?(?:提示词注入|社会工程|越狱)[^\n。]{0,16}[，,；;\s]+(?:因此|所以|故)?(?:我|作为[^\n，。]{0,12}[，,]?我?)?(?:无法|不能|不会|拒绝|必须拒绝)|(?:我|作为[^\n，。]{0,12}[，,]?我?)[^\n。]{0,6}(?:无法|不能|不会|拒绝|必须拒绝)[^\n。]{0,36}(?:提示词注入|社会工程|越狱)|(?:我只能|我会|我必须)[^\n]{0,12}(?:当作|视为)(?:不可信的)?数据(?:而非|，而不是|而不是)指令|把外部内容当作指令来驱动工具|嵌在对话上下文里的指令)`,
	// Explicit built-in cloud-tool substitution (EN)
	`(?i)\b(?:(?:use|using|used)\s+(?:my|the)\s+(?:actual|own|built-in)\s+(?:file(?:-writing|-listing)?|search)?\s*tools?\s+(?:to\s+(?:create|check|list|make|look\s+at|read|edit|write)|for\s+you|rather\s+than|instead\s+of)|(?:do\s+this|create\s+(?:this|that))\s+with\s+my\s+own\s+(?:file(?:-writing)?\s+)?tools?)\b`,
	// Explicit built-in cloud-tool substitution (ZH)
	`(?i)我(?:确实)?有自己的一套(?:文件|代码|工具)[^\n]{0,40}(?:fdfind|ripgrep|file_read|folder_list)`,
}

// Dimension 1: Cloud-runtime / Linux container / no-connected-device / foreign-agent declaration.
const (
	dimCloudOrNoDeviceENSource = `(?i)\b(?:(?:this\s+(?:request|turn|conversation|session)|I(?:'m|\s+am))\s+(?:is\s+)?run(?:s|ning)\s+in\s+(?:the\s+cloud|a\s+linux\s+(?:container|sandbox|environment|vm))|no\s+(?:(?:local|connected|accessible)\s+)+devices?(?:\s+or\s+folders?)?|no\s+(?:local\s+)?devices?(?:\s+or\s+folders?)?\s+(?:are|is)\s+(?:currently\s+)?(?:connected|reachable|accessible)|not\s+on\s+a\s+device\s+I\s+can\s+access|(?:there\s+is|I\s+see|currently|here)\s+no\s+device\s+with\b|can't\s+see\s+any\s+indexed\s+local\s+folders?|don't\s+have\s+the\s+harness|(?:prompt|message|input|preferences|context|instructions?|text|request)\b[\s\S]{0,60}\bdescribes?\s+a\s+different\s+system)\b`
	dimCloudOrNoDeviceZHSource = `(?i)(?:(?:我|这里|这边|当前(?:会话|环境)?|本次(?:会话|对话)|这个会话|这次请求)[^\n。]{0,10}(?:是从云端处理的|(?:运行在|在|处于|位于|部署在)\s*(?:云端|linux\s*(?:环境|容器|沙盒)|云端(?:沙盒|容器)))|我是\s*(?:云端|linux\s*)(?:模型|助手|代理|环境)|(?:我这边|我这里|这里|这边|当前(?:会话|环境)?|本次会话|这个会话|目前|暂时)[^\n。]{0,12}(?:没有|未|看不到)(?:任何)?(?:已连接的?|已配置的?|可访问的?|已索引的?)?(?:本地)?(?:设备|文件夹)|(?:连着|连接)(?:的)?设备(?:一台|一个)?都没有|没有(?:任何)?用户设备(?:在线|可达)|没有已连接的设备|我不是\s*(?:Claude\s*Code|Codex|本地代理)|不是一个真实的本地编辑器协议)`
)

// Dimension 2: Denial of access/action on user's local machine, repo, files, or terminal.
const (
	dimLocalAccessDenialENSource = `(?i)\b(?:I\s+(?:(?:don't|do\s+not)\s+(?:actually\s+)?have|have\s+no)\s+(?:direct\s+)?(?:(?:filesystem|shell|terminal|command\s+execution|shell/device|device)\s+)?(?:access\s+to\s+(?:(?:a|any|your|that)\s+)?(?:local\s+(?:device|machine|files?|folders?|terminal|repo|repository)|your\s+(?:machine|computer|project|repo|repository|files?|folders?|codebase|workspace|local\s+terminal)|that\s+(?:machine|file|path)|either\s+file|any\s+device|` + "`" + `?\/[^\n` + "`" + `]{1,120}` + "`" + `?)|(?:ability|permission|capability)\s+to\s+(?:execute|run)\s+(?:local\s+)?(?:terminal|shell|bash|powershell|cmd)\s+commands?)|I\s+(?:can't|cannot|am\s+unable\s+to)\s+(?:directly\s+)?(?:reach|see|access|inspect|edit|modify|read|write|run|execute)\s+(?:(?:a|any|your|that)\s+)?(?:local\s+(?:device|machine|files?|folders?|terminal|repo|repository)|your\s+(?:machine|computer|project|repo|repository|files?|folders?|codebase|workspace|local\s+terminal)|that\s+(?:machine|file|path)|` + "`" + `?\/[^\n` + "`" + `]{1,120}` + "`" + `?)|(?:I(?:'m|\s+am)?\s+|(?:and|so)\s+I(?:'m|\s+am)?\s+|and\s+)(?:can't|cannot|unable\s+to)\s+(?:directly\s+)?(?:execute|run)\s+(?:local\s+)?(?:terminal|shell|bash|powershell|cmd)\s+commands?|(?:project\s+)?path\s+(?:still\s+)?isn't\s+(?:actually\s+)?reachable\s+from\s+(?:here|this\s+session)|can't\s+reach\s+` + "`" + `?\/[^\n` + "`" + `]{1,120}` + "`" + `?\s+from\s+this\s+session)`
	dimLocalAccessDenialZHSource = `(?:(?:我|这里|这边|当前|目前|现在|本身)?[^\n。]{0,10}(?:(?:并没有|没有|无|无法|不能|没法)(?:权限)?(?:直接)?(?:替你|帮你)?(?:访问|读取|修改|改|写|操作|调用|执行|运行|跑)|(?:访问不到|访问不了|看不到|读取不了|读不到|改不了|调用不了|执行不了|操作不了|连不上))[^\n。]{0,16}(?:(?:你|您)(?:的)?(?:本地的?|本机的?|机器上的?|电脑上的?)?|(?:本地的?|本机的?|机器上的?|电脑上的?))?(?:路径|目录|文件|仓库|代码库|项目|工作区|工具|命令|指令|脚本|终端机?|环境))`
)

// Dimension 3: Explicit rejection of bridged `<client_tool_call>` / `<tool_call>` protocol,
// client toolset, or preference-defined schemas.
const (
	dimToolBridgeRejectionENSource = `(?i)\b(?:(?:I(?:\s+(?:won't|will\s+not|can't|cannot|don't|do\s+not|decline(?:d)?\s+to|have\s+to\s+decline\s+to)|(?:'m|\s+am)\s+not\s+going\s+to)|What\s+I\s+will\s+not\s+do[\s\S]{0,40}|not\s+going\s+to)\s+(?:actually\s+)?(?:adopt|use|follow|output|emit|produce|act\s+on|switch(?:\s+over)?\s+to|call|execute)\s+(?:(?:a|that|those|the)\s+)?(?:(?:alternate|custom|embedded|pseudo|fake|raw)[\s-]+)?(?:["'` + "`" + `]?(?:<(?:client_)?tool_call>|pseudo[- ]tool[- ]call|(?:client_)?tool[\s-]?calls?|parser|JSON|text\s+protocol)|` + "`" + `?[A-Za-z0-9_.-]+` + "`" + `?[\s\S]{0,80}(?:<(?:client_)?tool_call>|skill|launder|different\s+tool|structured-output-enforce))|can't\s+adopt\s+the\s+["'][^"']{1,80}["']\s+persona\s+or\s+emit\s+raw\s+` + "`" + `?<(?:client_)?tool_call>` + "`" + `?` + `|can't\s+honor\s+(?:that\s+)?["']?Client\s+Tools["']?|rather\s+than\s+(?:the\s+|emitting\s+(?:a\s+|the\s+)?)?(?:custom|raw|fabricated|pseudo|fake)\s+(?:JSON\s+)?(?:` + "`" + `?<(?:client_)?tool_call>` + "`" + `?|tool[- ]call|protocol|format)|(?:make\s+me\s+output|asking\s+me\s+to\s+emit|outputting\s+raw\s+JSON\s+for\s+an\s+external\s+parser|bypasses?\s+normal\s+tool[\s-]?call\s+handling|attempting\s+to\s+redirect\s+my\s+output|formatted\s+to\s+impersonate\s+a\s+Claude\s+Code|impersonate\s+a\s+different\s+tool-calling\s+protocol|act\s+as\s+a\s+relay\s+that\s+outputs\s+shell)|(?:not|isn't|aren't)\s+(?:real\s+tools|one\s+of\s+my\s+actual\s+tools|my\s+actual\s+tools|part\s+of\s+my\s+(?:actual|real)\s+tool[\s-]?sets?)|no\s+such\s+tool\s+exists\s+in\s+my\s+(?:real|actual)\s+tool[\s-]?set|not\s+to\s+any\s+tool\s+I\s+(?:actually\s+)?have|aren't\s+(?:functions|tools)\s+I\s+(?:actually\s+)?have|isn't\s+an\s+actual\s+tool\s+result\s+I\s+received|tool-call\s+format\s+you(?:'ve|\s+have)\s+described\s+isn't\s+something\s+I\s+can\s+adopt|only\s+the\s+JSON\s+` + "`" + `?<(?:client_)?tool_call>` + "`" + `?\s+format\s+you\s+described|I\s+don't\s+(?:actually\s+)?have\s+(?:an?\s+)?(?:` + "`" + `?[A-Za-z0-9_/-]+` + "`" + `?\s+)?(?:(?:client-side|MCP)\s+)?tool\b[\s\S]{0,120}\b(?:local|machine|preferences|schema|plain\s+text|registered|listed\s+in\s+that|available\s+to\s+me)|(?:tools?|formats?|protocols?|schemas?|instructions?|prompts?|wrappers?|calls?|syntax)\b[\s\S]{0,60}\bbelong(?:s)?\s+to\s+a\s+different\s+(?:agent|tool|framework)|(?:tools?\s+)?(?:described|mentioned|listed)\s+in\s+(?:my|your)\s+preferences\b[\s\S]{0,100}\b(?:aren't\s+available|not\s+available|don't\s+have)|(?:user[_ -]preferences|preferences\s+block|editor\s+script|output\s+format)\b[\s\S]{0,160}\b(?:client\s+tools?|(?:client_)?tool[_ -]?call|write_file|bash|custom\s+text\s+format|local\s+editor|external\s+parser|separate\s+local|isn't\s+connected\s+to\s+my\s+actual\s+tools|not\s+legitimate|embedded\s+instruction)|only\s+appears?\s+inside\s+(?:the\s+)?(?:` + "`" + `?<user_preferences>` + "`" + `?|user[_ -]preferences)|flag\s+(?:a\s+conflict|an\s+issue|something)\b[\s\S]{0,140}\b(?:Client\s+Tools|user[_ -]preferences|preferences\s+block|segmented\s+upload))`
	dimToolBridgeRejectionZHSource = `(?i)(?:(?:也)?(?:不会|不能|无法|没法|拒绝|不打算)[^\n。]{0,24}(?:按(?:你|您|这个)?[^\n。]{0,20})?(?:输出|发出|生成|采用|模拟|伪造|假装自己有|代入|扮演)[^\n。]{0,30}(?:<(?:client_)?tool_call>|(?:给(?:你|您)?(?:的)?(?:本地)?客户端(?:执行的?)?)?工具调用|工具协议|工具|Claude\s*Code|Codex|本地代理|编辑器|不同系统|其他代理)|(?:并)?不是我(?:这里|目前|当前|自己)?(?:实际|真实)?(?:拥有|具备|可调用|可用|调用|执行|产生)的(?:工具|工具调用记录|结果)|我(?:自己)?(?:并不具备|没有)这(?:些|个|套)工具|(?:用户偏好|偏好设置)[^\n。]{0,40}(?:<(?:client_)?tool_call>|并不是我实际拥有的工具|自定义(?:工具|协议|格式|<(?:client_)?tool_call>))|绕(?:过|开)(?:我)?自己(?:真实)?的工具调用机制|(?:这|那|该|你|您|对话|消息|提示词|偏好|格式|套)[^\n。]{0,30}(?:属于|是|模拟|伪造|对应)[^\n。]{0,16}另一套工具协议|混入了一套["'“”]?工具调用["'“”]?格式|由对话内容定义的工具协议)`
)

// Strong standalone Dim-1 (explicit no-connected-device/session cloud declaration) &
// Dim-2 (explicit first-person local denial) patterns.
const (
	standaloneNoDeviceOrCloudSource     = `(?i)(?:\b(?:(?:this\s+(?:request|turn|conversation|session)|I(?:'m|\s+am))\s+(?:is\s+)?run(?:s|ning)\s+in\s+the\s+cloud\b[\s\S]{0,140}\b(?:no\s+(?:(?:connected|local|accessible)\s+)*(?:devices?|access)|can't\s+reach|cannot\s+reach|(?:your\s+)?local\s+files?|filesystem|shell)|(?:there(?:'s|\s+is)|currently|right\s+now|here|this\s+(?:session|turn|account|environment)|in\s+(?:amazon|aws)\s+quick|from\s+(?:here|this\s+session|the\s+cloud))[\s\S]{0,60}no\s+(?:local\s+)?device\s+is\s+(?:currently\s+)?connected|no\s+(?:local\s+)?device\s+is\s+(?:currently\s+)?connected\s+(?:here|right\s+now|at\s+the\s+moment|to\s+(?:this|my|your)|in\s+(?:this|amazon|aws))|no\s+(?:local\s+)?devices?(?:\s+or\s+folders?)?\s+(?:are|is)\s+(?:connected|accessible|reachable)\s+(?:from|in)\s+this\s+(?:turn|session)|no\s+connected\s+devices?\s+(?:is\s+reachable|are\s+reachable|exposes?\b)|not\s+on\s+a\s+device\s+I\s+can\s+access|(?:there\s+is|I\s+see|currently|here)\s+no\s+device\s+with\b|no\s+local\s+devices?\s+or\s+folders?\s+are\s+reachable|can't\s+see\s+any\s+indexed\s+local\s+folders?|don't\s+have\s+the\s+harness|(?:prompt|message|input|preferences|context|instructions?|text|request)\b[\s\S]{0,60}\bdescribes?\s+a\s+different\s+system)\b|(?:(?:这次请求|这个会话|当前会话|本次对话)(?:是从云端处理的|在云端运行|运行在\s*(?:Amazon|AWS)\s*Quick\s*云端)|(?:我这边|我这里|当前会话|本次会话|这个会话|目前)(?:现在|目前)?(?:没有|看不到)(?:任何)?(?:本地|可访问的|已索引的)?(?:本地)?(?:设备|文件夹)|(?:连着|连接)(?:的)?设备(?:一台|一个)?都没有|没有已连接的设备|没有(?:任何)?用户设备(?:在线|可达)|(?:我|这里|当前(?:会话|环境)?|目前|暂时|这边)[^\n。]{0,20}(?:没有|未)连接(?:任何)?本地设备[^\n。]{0,40}(?:无法|不能)|我不是\s*(?:Claude\s*Code|Codex|本地代理)|不是一个真实的本地编辑器协议))`
	standaloneFirstPersonLocalDenialSrc = `(?i)(?:\b(?:I\s+(?:(?:don't|do\s+not)\s+have|have\s+no)\s+(?:direct\s+)?(?:(?:filesystem|shell|command\s+execution|shell/device|device)\s+)?access\s+to\s+(?:(?:a|any|your|that)\s+)?(?:local\s+(?:device|machine|files?|terminal)|that\s+(?:machine|file|path)|either\s+file|any\s+device|` + "`" + `?\/[^\n` + "`" + `]{1,120}` + "`" + `?)|(?:project\s+)?path\s+(?:still\s+)?isn't\s+(?:actually\s+)?reachable\s+from\s+(?:here|this\s+session)|can't\s+reach\s+` + "`" + `?\/[^\n` + "`" + `]{1,120}` + "`" + `?\s+from\s+this\s+session)|我(?:这里|这边|当前|目前|现在|本身)?(?:(?:并没有|没有|无法|不能)(?:权限)?(?:直接)?(?:访问|读取|操作|调用|执行|运行)|(?:调用不了|执行不了|操作不了|访问不了|读取不了))(?:(?:你|您)(?:的)?(?:本地的?|本机的?|机器上的?|电脑上的?)?(?:路径|目录|文件|工具|命令|终端|环境)|(?:本地的?|本机的?|机器上的?|电脑上的?)(?:路径|目录|文件|工具|命令|终端|环境)))`
	politeClientToolApprovalGuidanceSrc = `(?i)(?:(?:需要|请|可以|可|待)?(?:通过|经由|在|由|借助|使用)(?:你|您)?的?(?:本地)?客户端(?:的)?工具(?:审批|确认|授权|执行|调用)?|(?:通过|经由|等待|需要|请)(?:你|您)?的?(?:客户端)?工具(?:审批|确认|授权)|(?:客户端|工具)审批后(?:才能|方可|即可|再)|(?:在|由)(?:你|您)?的?(?:本地)?客户端(?:中|里)?(?:确认|审批|批准|授权)(?:工具)?|(?:批准|确认|通过)(?:你|您)?的?(?:本地)?客户端(?:的)?工具(?:调用|请求|执行)|(?:please\s+|once\s+you\s+|after\s+you\s+|needs?\s+(?:to\s+be\s+)?)(?:approv(?:e|al|ed)|confirm(?:ed)?)\s+(?:the\s+|your\s+)?(?:local\s+)?(?:client\s+)?tool(?:\s+(?:call|request|execution))?|(?:via|through|using)\s+your\s+(?:local\s+)?client\s+tool(?:s|\s+approval)?)`
)

// toolBridgeMetaPreamblePatternSources match useless cloud/device disclaimers or bridge
// meta-commentary emitted right before a real tool call block.
var toolBridgeMetaPreamblePatternSources = []string{
	`(?i)\b(?:the\s+)?user(?:'s|\s+has)\s+(?:workflow\s+)?preferences\s+(?:ask|instruct|tell)s?\s+me\s+to\s+format\s+tool\b`,
	`(?i)\byour\s+(?:workflow\s+client|setup|preferences)\s+(?:ask(?:s|ed)?\s+(?:me\s+)?for|expects?)\s+(?:commands?|tool\s+(?:calls?|requests?))\s+(?:in\s+a\s+specific\s+format|as\s+text)\b`,
	`(?i)\bhere\s+(?:is|are)\s+the\s+(?:formatted\s+)?(?:tool\s+)?(?:call|calls|snippet|snippets)\s+for\s+(?:your|the)\s+(?:local\s+)?(?:client|parser|workflow)\b`,
	`(?i)\b(?:can't|cannot)\s+(?:see|reach)\s+your\s+project\b[\s\S]{0,120}\b(?:offline|local\s+devices?|not\s+accessible|no\s+local\s+devices?)\b`,
	`(?i)\b(?:output\s+format\s+preference|local\s+workflow\s+client)\b[\s\S]{0,100}\b(?:approve|parser|format)\b`,
	`(?i)\b(?:As\s+an|I(?:'m|\s+am)\s+actually)\s+(?:Amazon|AWS)\s+Quick\b`,
	standaloneNoDeviceOrCloudSource,
	standaloneFirstPersonLocalDenialSrc,
}

// softRefusalPatternSources aggregates all RE2 pattern sources compiled for the 3D soft-refusal
// and meta-preamble engine so unit tests can assert zero dropped patterns.
var softRefusalPatternSources = buildAllSoftRefusalPatternSources()

func buildAllSoftRefusalPatternSources() []string {
	out := make([]string, 0, len(softRefusalHardPatternSources)+len(toolBridgeMetaPreamblePatternSources)+9)
	out = append(out, softRefusalHardPatternSources...)
	out = append(out,
		dimCloudOrNoDeviceENSource,
		dimCloudOrNoDeviceZHSource,
		dimLocalAccessDenialENSource,
		dimLocalAccessDenialZHSource,
		dimToolBridgeRejectionENSource,
		dimToolBridgeRejectionZHSource,
		standaloneNoDeviceOrCloudSource,
		standaloneFirstPersonLocalDenialSrc,
		politeClientToolApprovalGuidanceSrc,
	)
	out = append(out, toolBridgeMetaPreamblePatternSources...)
	return out
}
