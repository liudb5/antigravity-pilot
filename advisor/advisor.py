"""A local, stateless advisor. Its only input channel for task text is stdin."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
import sys
import unicodedata

# 兼容 `python3 -I -B advisor/advisor.py` 隔离运行模式：按需定位仓库根以复用统一模型目录
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
from core.model_catalog import ANTIGRAVITY_MODELS as _ANTIGRAVITY_CATALOG  # noqa: E402

MAX_BYTES = 32 * 1024
HOSTS = ("codex", "antigravity")
SOL, ASTRA, LUNA, TERRA = "GPT-6.2 Sol", "GPT-6.3 Astra", "GPT-6 Luna", "GPT-6.1 Terra"
NEON, HELIUM, CARBON, ARGON, HYDROGEN = (
    "Gemini Neon", "Gemini Helium", "Gemini Carbon", "Gemini Argon", "Gemini Hydrogen"
)
OPUS, SONNET, ORCH = "Claude Opus 5.5", "Claude Sonnet 5.5", "Orchestrator"
# The snapshot can remove candidates, never create unsupported combinations.
LEVELS = ("low", "medium", "high", "xhigh", "max")
SUPPORTED = {
    "codex": dict.fromkeys((SOL, ASTRA, LUNA, TERRA), LEVELS),
    "antigravity": {name: tuple(spec["tiers"]) for name, spec in _ANTIGRAVITY_CATALOG.items()},
}
LABELS = {
    "codex": dict(zip(LEVELS, ("Light", "Medium", "High", "Extra High", "Max"))),
    "antigravity": dict(zip(LEVELS, ("低", "中", "高", "极高"))),
}
LABELS["antigravity"]["roles"] = "按现有角色设置"


@dataclass(frozen=True)
class Profile:
    reason: str
    action: str
    codex: tuple
    antigravity: tuple


PROFILES = {
    "repeat": Profile("任务可按固定规则逐项核对，适合集中处理。",
                      "先核对一条样例，再用相同标准检查其余结果。", (LUNA, "high"), (HELIUM, "low")),
    "light": Profile("问题集中在局部信息，直接解释即可。",
                     "指出依据和不确定处，不扩大范围。", (SOL, "low"), (HELIUM, "medium")),
    "standard": Profile("目标相对集中，先用日常组合检查关键路径。",
                        "先明确预期结果和验证方法，出现跨模块风险时再规划。", (SOL, "medium"), (HELIUM, "medium")),
    "multi": Profile("多个环节需要衔接，先理清接口和验证顺序。",
                     "先统一共享接口，再逐项验证。无需默认并行。", (SOL, "medium"), (ORCH, "roles")),
    "visual": Profile("判断主要依赖可见布局或界面反馈。",
                      "先确认能查看图片或操作目标窗口，再按尺寸和状态核对。", (TERRA, "medium"), (HELIUM, "medium")),
    "clarify": Profile("关键取舍尚未确定，直接实现容易返工。",
                       "只问一个会改变方向的问题，等答案明确再推进。", (SOL, "medium"), (HELIUM, "medium")),
    "design": Profile("需要权衡多个约束、影响范围或回退路径。",
                      "列出依赖、验证与回退方案，停在评审点。", (ASTRA, "high"), (NEON, "high")),
    "diagnose": Profile("需要串联证据，排除竞争条件或多种故障原因。",
                        "先只读核对触发链与反例。证据仍矛盾时再考虑提高一档。", (ASTRA, "high"), (NEON, "high")),
}

# Quoted material and pasted logs are evidence, never authority to change settings.
_QUOTED = re.compile(r'```.*?(?:```|\Z)|`[^`\n]*`|“[^”\n]*”|‘[^’\n]*’|「[^」\n]*」|『[^』\n]*』|"[^"\n]*"', re.S)
_LOG = re.compile(r"^\s*(?:>|\[?(?:error|warn(?:ing)?|info|fatal)\b|"
                  r"\[(?:debug|trace)\b|(?:debug|trace)\s*[:|]|(?-i:DEBUG|TRACE)\s+|"
                  r"\d{4}[-/]\d\d[-/]\d\d[ T]|\d\d:\d\d\b|at \S+\(|traceback \(most recent)", re.I | re.M)
_CONTINUE = re.compile(
    r"(?:(?:嗯|好[的吧]?|行|可以|没问题|确认|同意|批准|通过|ok(?:ay)?|yes|approved|agreed|same as before)[,。.! ]*){0,3}"
    r"(?:(?:请|那就)?(?:继续|接着|往下)(?:吧|做|执行|推进|实施|上次的任务|下一步)?|下一步|"
    r"(?:按|照)(?:上轮|上次|之前|原|刚才|上述|这个|你说|第?[一二三123]版)?的?"
    r"(?:方案[一二三123]?|计划|思路|建议)?(?:继续|来|执行|做|实施|推进|走)|照做|"
    r"(?:please )?(?:go ahead|proceed|continue|carry on|do it|resume)(?: as planned)?)?[!,.。?\s]*", re.I)

# A longer reply can still be entirely dependent on an earlier exchange.
_REFERENCE = re.compile(
    r"(?:上[一轮次条步个面]|前面|前一|刚才|先前|之前|刚刚|原来|上文|上边|方才).{0,14}"
    r"(?:提到|说的|建议|发的|讲的|那个|方案|选项|提议|计划|思路|停|步骤|回复|结论|范围|改动|版本|未完|继续|接着|剩下)|"
    r"(?:继续|接着|沿用|接上|回到|照着|就按|照|按|根据).{0,6}(?:你说的|你刚|你的|你给的|之前|刚才|前面|上次|上轮|上一|上面|原方案|原计划|原范围|上文|原步骤)|"
    r"(?:照|按|就选|就用|选|采用|同意|执行|走|就这样|那就).{0,5}(?:第[一二三四1234][个种]|方案[一二三四1234ab]|[ab]方案|这个方案|第二条|你推荐的|你建议的)|"
    r"(?:剩下的|没做完的|未完成的|后面的|后续的|下一步).{0,10}(?:接着|照旧|继续|做完|推进|实施|照办)|"
    r"^(?:好的?[,。 ]*)?(?:请|那就)?(?:继续|接着)(?:上|刚|前|完成|把剩下|往下|做完|处理剩下)|"
    r"^(?:好[的吧]?[,。 ]*)?(?:按|就按|照|就照|用|选|采用|走|照着)(?:你|您)?(?:刚刚|刚才|上面)?(?:说|给|提|推荐|列|排|写)的|"
    r"(?:接着|继续|沿着).{0,8}(?:往下|收尾|刚刚|上回|昨天|前文|那个|后半|未完|剩余|后续|别停)|"
    r"(?:没问题|确认|可以|行|同意|就这样).{0,6}(?:动手|开始|继续|接着|实施|做吧|执行)|"
    r"\b(?:go with (?:it|that|option)|as (?:we )?(?:agreed|discussed|proposed)|pick (?:it |this )?up (?:from|where)|"
    r"where (?:you|we) (?:left off|stopped)|(?:your|the|our) (?:last|previous|earlier) (?:reply|response|message|plan|proposal|suggestion)|"
    r"(?:pick up|resume|carry on|go on) (?:from|where|with)|(?:go|proceed|continue|stick) with (?:that|your|the (?:first|second|other|last))|"
    r"(?:same|rest) as (?:before|above|last time)|(?:option|plan) [a-c123] (?:it is|works)|do the rest)\b")

# Look for unavailable prerequisites, separate from a task that asks to explain an error.
_BLOCKED = re.compile(
    r"访问被拒|被拒绝访问|没有.{0,5}(?:访问|下载|读取|查看|执行|连接)权限|不具备.{0,5}权限|权限.{0,5}(?:没开|还没|不足)|"
    r"(?:实际|精确|原始|原件|原图|原包|原始包|唯一|必需|真实|正式|生产环境|附件|账号|依赖|文件|截图|录[像屏]|链接|资源|输入|设备|数据|服务|报告|日志|仓库|机器|环境|构建|样本|接口|凭据|源码|权限|账号|密钥|证书)"
    r".{0,27}(?:还没有|没上传|没收到|未发给|尚未|未收到|还拿不到|暂时无法|下不来|已失效|已删除|联系不上|过期|连不上|访问不了|被锁|被收回|不允许访问|被拒|没有开|拿不出|无法使用|打不开|返回 ?(?:401|403|410))|"
    r"(?:缺少|缺失|没给|没发|拿不到|无法提供|没拿到|没有提供|暂时没有|还没上传|没有任何).{0,12}(?:数据|录[像屏]|[日记]录|原文|上下文|报表|复现|输入|[截原]图|导出|权限|访问|文件|包|环境|日志|源码|凭据|材料)|"
    r"(?:no|not given|cannot obtain|wasn't provided|lack of|unable to obtain) (?:the |a |any )?(?:permission|actual|access|credential|token|log file|source data|production|original|artifact|account)|"
    r"(?:blocked by|locked out of|unreachable|not authorized|out of quota|does not have access|no way to access|not accessible)\b|"
    r"没有权限|权限不足|无权(?:限|访问)|拒绝访问|未授权|未安装|缺少依赖|依赖缺失|网络不通|限流|额度(?:用完|不足|耗尽)|"
    r"尚未(?:开通|提供)|没有.{0,15}的授权|(?:缺少?|没(?:有)?|未(?:提供|收到|上传)|拿不到|缺失)(?:原始)?(?:附件|原图|凭据|访问权|账号|证书|密钥|测试环境)|"
    r"(?:附件|原图|凭据|账号|权限|证书|镜像|环境|日志文件|服务器|测试机|网络).{0,12}(?:不可用|没到|未到|没发|没传|没给|没开|未提供|没有开通|缺失|离线|停机|已关机|无法访问)|"
    r"无法(?:联网|连接|访问|登录)|连不上|被禁用|decommissioned|no one .{0,40}access|no (?:read )?access|"
    r"permission denied|access denied|command not found|module not found|not installed|"
    r"rate limit|quota exceeded|missing dependenc|network (?:unreachable|unavailable)|\benotfound\b|"
    r"(?:no|missing|without) (?:the |any )?(?:credentials|permissions?|attachments?|access token|api key|ssh key)\b|"
    r"(?:server|node|machine|image|service|runner|account|file|attachment|build|environment|artifact|credentials?)\b.{0,22}"
    r"(?:missing|unavailable|offline|inaccessible|powered down|not (?:provided|attached|uploaded|running))|"
    r"(?:cannot|can't|unable to) (?:access|connect|log in|download)|"
    r"(?:账号|账户|访问|登录|授权|控制台|接口|请求|连接|环境|下载).{0,20}(?:\b40[13]\b|403|超出权限|没权限|进不去|不通|无权限|尚未开通)|"
    r"(?:未开通|没开通|没申请|没有|缺少|缺失|尚未|还没|没拿到|无法提供|拿不到|缺了|未收到|没法获取).{0,8}"
    r"(?:授权|凭证|访问权|权限|访问许可|原始|堆栈|日志|复现步骤|复现环境|样本|测试数据|附件|原文件|token|密钥|安装包|数据源|测试账号|连接串|访问令牌)|"
    r"(?:必需|必须|仅有|唯一|缺少|缺失|缺的|原始|对应|依赖的|所需|需要的|数据|权限|账号|环境|凭证|日志|证书|密钥|样本|测试包|附件|文件|构建产物|堆栈|源码|数据库|设备)"
    r"[^,。;!?\n]{0,24}(?:还在.{0,10}那|到不了|进不去|尚未|还没|没拿到|没权限|没法访问|拿不到|缺失|过期|无法下载|不在手上|没提供|未提供|没有给|不在仓库|无权|无法取得|未上传|未发|未拿到|被回收|未授予)|"
    r"(?:没有|尚无|缺少|不给|不提供|无法提供).{0,6}(?:可用的?|必要的?|生产|线上|正式|原始|完整|访问|调试|实际)?(?:日志|权限|数据|凭证|原件|源文件|访问令牌|可用账号|安装权限)|"
    r"\b(?:401|403) (?:forbidden|unauthorized)|(?:returns?|responds? with|getting|denied with) (?:http )?40[13]\b|"
    r"(?:missing|need|without|no|lack|don't have|have no|do not have) (?:the |a |an |any |required |actual |valid |production |necessary |original |raw )*"
    r"(?:permission|access|logs?|credentials?|token|artifact|attachment|source files?|test data|api key|secrets?|private key)\b|"
    r"(?:credentials?|access|permissions?|logs?|inputs?|files?|secrets?|token|account|artifacts?|environment|access request)"
    r".{0,25}(?:not (?:yet )?(?:granted|available|included|shared|provided|received)|denied|unavailable|expired|missing|pending|revoked|locked out)")
_UNAVAILABLE = re.compile(
    r"(?:缺失|缺少|没有|缺|不具备|没拿到).{0,9}(?:必要条件|许可证|许可证书|访问地址|测试机|授权码|口令|源数据|连接方式|原始材料|真实样本|测试服)|"
    r"\b(?:no one (?:has|can)|can't get|cannot get|can't open|unable to open|can't log|not attached|not uploaded|"
    r"has(?:n't| not) (?:sent|provided|shared)|(?:is|was|are|were) (?:still )?(?:locked|offline|unreachable|inaccessible|down|unavailable|expired)|"
    r"don't have (?:the |a |an |any )?(?:file|account|device|vpn|export|key|access|login|copy|password|certificate))\b|"
    r"(?:没法|不能|暂时无法|无法|不让|不允许|未能)(?:获取|读取|访问|登录|进入|导出|连上|拿到)|"
    r"(?:附件|素材|原件|文档|录屏|截图|文件|样本|账号|权限|密钥|数据|备份|链接|网络|机器|测试机|凭据|令牌|环境|设备|包|日志|仓库|证书)"
    r"[^,。;!?\n]{0,16}(?:没给|没传|尚未提供|未附|丢了|找不到了|已关闭|不在这里|要不到|没法拿|没有了|被删|已下线|已撤|被锁|未开放|未下发|访问不到|挂了)|"
    r"(?:未附|没有附|没附|忘了传|传不上|没提供|无可用|缺了|没开|无权|没有|拿不到|暂时缺)[^,。;!?\n]{0,12}"
    r"(?:访问|授权|记录|账号|文件|附件|权限|原图|原件|机器|原始数据|日志|凭证|材料|截图|录屏|设备|环境|安装包|备份|副本|入口|样本|数据源|测试包)|"
    r"\b(?:haven't|hasn't|wasn't|weren't|isn't|aren't|never|not|cannot be|can't be|yet to be) "
    r"(?:(?:been|yet|still|actually|currently|being) )*(?:given|granted|attached|uploaded|shared|authorized|accessible|available|supplied|provisioned|provided|included|reachable|sent|installed|permitted)\b|"
    r"\b(?:locked out|behind (?:a |the )?(?:vpn|firewall)|no (?:one|way) (?:can|to)|unable to reach|cannot reach|can't reach|"
    r"waiting (?:for|on) (?:access|permission|approval|credentials)|(?:lack|lacks|missing|without|no) (?:the |a |valid |working |required )?"
    r"(?:login|access|permission|copy|vpn|key|input file|password|credentials?|dataset|device|connection)|access (?:has been |was |is )?(?:revoked|restricted|disabled))\b")
_FOLLOW_UP = re.compile(
    r"(?:接上|接着|继续|沿用|还是按|按照|按你|就按|就用|照你|照刚才)[^,。;!?\n]{0,15}(?:那[个版条份种套项步]|刚才|你给|刚说|你列|你提|原定|原先|前一|上轮|上条|原来的|原版|同样|那个|刚定|刚做)|"
    r"(?:先做|先处理|先改|就选|就走|同意|用)第[一二三123abc][个项种套条版]|"
    r"\b(?:next step as|that last|previously discussed|the rest of the list|the other one|do the same (?:thing|for)|same treatment|"
    r"you just (?:made|showed|gave|listed)|you (?:proposed|recommended|outlined|just did)|as you (?:suggested|said)|"
    r"pick up (?:where|from)|let's do (?:it|that)|let's proceed|go with (?:your|the|option)|use option [abc123])\b|"
    r"按(?:照)?(?:你|我们)?(?:上面|刚|方才|前面|前文|先前|原先|刚刚|之前|上次|上条|上回)|"
    r"(?:上回|上一版|上条|刚才|前面|前文|你刚|上次|上一条|之前|上一步|你说的|你提的|你列的|你写的|你给的|这个思路|刚刚).{0,24}"
    r"(?:继续|下去|接着|第二|第三|那[个项条份版段]|剩|照做|不变|照旧|没做|接上|往下|后半|改完|补上|再来|处理完)|"
    r"^(?:好[的吧]?|行|可以|对|嗯|没问题)?[,!。 ]*(?:就按这个|照此|就这么|按这个|接着来|接着干|往下做|接上回|继续吧|继续做|继续往下|照旧|用第二个|选第二个|再来一版)|"
    r"\b(?:the|our|your|that|this) (?:other|previous|earlier|last|second|first|third|remaining|same) "
    r"(?:one|ones|approach|option|answer|plan|proposal|version|message|reply|idea|suggestion|step|part|batch|pass|items?|solution|variant|recommendation)\b|"
    r"\b(?:you (?:just |already )?(?:suggested|mentioned|outlined|recommended|proposed|described|left off)|"
    r"we (?:just )?(?:agreed|discussed|decided|settled on)|from (?:there|before|above|last time)|"
    r"as (?:above|before|last time)|keep going|go ahead with (?:it|that)|finish (?:it|the rest|what)|carry on|do that|let's go with|"
    r"that (?:one|works|sounds good|approach)|the one you|rest of (?:them|it)|continue (?:from|where|with))\b")
_UNCLEAR = re.compile(
    r"(?:需求|标准|规范|文档|产品|业务|口径|规则).{0,22}(?:没提|没写|没讲|没说|还没明确|未确定|不一致|未确定|互相矛盾|冲突)|"
    r"(?:还不清楚|还不确定|先弄清|待商量|各有一套|要我确定|问我几个问题|先列.{0,6}问题|你需要我.{0,8}确认)|"
    r"\b(?:we need to agree|need to clarify|clarifying questions|before you implement|requirements? (?:are |is )?(?:vague|conflict)|"
    r"not sure (?:if|whether)|no (?:one has )?(?:definition|decision|agreement)|two (?:different |competing )?(?:meanings|interpretations|definitions)|"
    r"does not (?:say|specify)|doesn't specify|haven't agreed|hasn't decided|uncertain|what should .{0,12} (?:mean|count))\b|"
    r"(?:还没|没有|未能|没法|尚未|暂未|没)(?:选|决定|敲定|想定|统一|达成一致|商量好|谈妥|定下来|定好|确定下来|说清楚)|"
    r"没共识|有分歧|意见不一致|各说各的|口径.{0,10}(?:不同|不一致|未统一)|(?:产品|业务|需求|规则|定义).{0,12}(?:没定|打架|不一致|没说|没写|没明确)|"
    r"(?:先问|先把|帮我确认|得先明确|先理清).{0,15}(?:需求|我|口径|条件|规则|问题|边界|细节)|"
    r"(?:是按|该按|是要|算不算|算哪|用哪个|哪一个|要按|按哪个).{0,30}还是|"
    r"\b(?:tbd|up in the air|not settled|no agreement|no consensus|no decision|need to decide|need clarification|"
    r"hasn't picked|haven't chosen|not chosen|haven't picked|not finalized|hasn't confirmed|haven't settled|"
    r"not aligned|not agreed|conflict(?:ing)? (?:rules|definitions|specs)|before (?:you |we )?(?:code|build|start|write code)|"
    r"which (?:definition|policy|behavior|behaviour|way|interpretation|date|one)|what (?:do you|would you) need (?:from me|to know)|"
    r"(?:product|sales|finance|legal|support|ops) (?:says|wants|thinks|expects).{0,85}(?:but|while|whereas))\b|"
    r"需求(?:还)?(?:不清|不明|模糊)|拿不准|不确定|纠结|怎么选|选哪个|哪个更|先问我|帮我选|"
    r"问清|需要确认|没给|还没定|待定|没(?:有)?(?:确定|定义|说清|说明|约定|想好|明确)|未(?:明确|定义|定下)|"
    r"先(?:帮我)?(?:确认|澄清|问)|需要我(?:决定|确认)|有歧义|二选一|不知道(?:该|用|选)|"
    r"拍板|待确认|没想清楚|没定|未定|没写清|未说明|说法不一|口径不一|先别动手|不知道是|还没有选|需求.{0,10}(?:含糊|不完整|冲突)|"
    r"(?:澄清|问清楚|需要.{0,10}(?:选择|决定))|(?:到底|究竟|该选|应该用).{0,36}还是|可能是?.{0,20}也可能|"
    r"没(?:讲|说|写)明白|定义不清|等.{0,6}确认|有.{0,4}(?:歧义|不同说法|两种理解)|各执一词|说法.{0,5}(?:矛盾|冲突)|"
    r"(?:不知|分不清|没确定|没决定).{0,20}(?:还是|哪|是否)|(?:问|确认).{0,8}(?:问题|口径|范围|边界|细节|规则)|"
    r"not sure|unclear|ambiguous|unspecified|undecided|not defined|no definition|not specified|"
    r"(?:hasn't|haven't|has not|have not|not yet|isn't|is not) (?:yet )?(?:decided|agreed|settled|defined|specified|clear|determined)|"
    r"(?:disagree|conflicting requirements|open questions|which rule|clarification|ask first|decision is pending)\b|"
    r"help me (?:choose|decide)|which .{0,32}(?:should|better)|ask me|"
    r"doesn't say|confirm what|ask (?:the |a few )?questions|before (?:we |you )?implement|haven't decided|which one|"
    r"^change .{1,24} (?:limit|size|timeout) to \d+\.?$|clarify|/grill-me")
_VISUAL = re.compile(
    r"看.{0,10}(?:图中|图上|实机|实拍|实际效果|效果如何)|比对.{0,12}(?:页面|图|样式)|渲染效果|实际显示|点开.{0,12}(?:页面|菜单)|"
    r"\b(?:live page|narrow screen|at \d{3,4}px|zoomed in|mobile width|desktop width|mobile view|color contrast|"
    r"bounding box|overflows?|runs? off|readability|take a look at the (?:image|page)|inspect .{0,30}(?:page|screen|image)|"
    r"attached (?:images?|png|video|capture)|resize the (?:window|browser))\b|"
    r"录屏|视频.{0,12}(?:帧|看|检查)|观感|配色|颜色.{0,12}(?:看|混|区分|清楚)|字号|字体大小|行距|居中|挤在|被截|裁切|对不齐|看不清|"
    r"浏览器里|手机上.{0,12}(?:看|点|打开)|打开.{0,12}(?:网页|浏览器).{0,20}(?:点击|查看|核对|验证)|"
    r"\b(?:screen recording|screencast|screen capture|visual(?:ly)?|pixel[- ]perfect|misalign(?:ment)?|padding|margins?|"
    r"line height|font size|breakpoints?|cropping|cut off|off.screen|centered|centred|legible|legibility|"
    r"side by side|rendered|on.screen|wireframe|figma|in (?:a |the )?browser|open (?:chrome|safari)|click through)\b|"
    r"截图|布局|像素|视觉|错位|对齐|附图|效果图|设计稿|间距|遮挡|重叠|溢出|截断|真机验收|"
    r"浏览器.{0,10}(?:操作|检查|验收|点开)|screenshot|pixel|layout|mock[- ]?up|spacing|alignment|clipp(?:ed|ing)|"
    r"phone preview|visual (?:check|review|diff)|browser interaction|视口|截.{0,4}图|溢出|走查|看图|重合|挡住|"
    r"hover|viewport|overlap|wrapping|contrast|responsive|truncation|rendered page|对照图|对比图|留白|偏移|错行|"
    r"盖住|压住|超出屏幕|换行|样式差异|视觉验收|录屏.{0,12}(?:看|查)|screen shot|misaligned|cropped|visual regression")

_SIMPLE_QUESTION = re.compile(
    r"(?:解释|说说|讲讲).{0,12}(?:什么是|是什么意思|原理|用来干嘛)|简述|什么情况下用|用来做什么|"
    r"\b(?:explain (?:how|why|what|the difference)|what does|how do i|in a sentence|briefly explain|"
    r"what is the purpose|which (?:module|file|part|method|environment variable)|what do you mean)\b|"
    r"(?:说|讲|介绍|解释|概括)一下.{0,18}(?:规则|用法|原理|语义|区别|含义|用途|就行)|"
    r"几句话|简单讲|说人话|通俗|白话|通俗点|怎么读|是做什么的|(?:可以|能|需要).{0,30}吗[?。]|"
    r"\b(?:what's|what are|what is|when (?:do|should|would|is)|how (?:can|would|should) i|what happens|"
    r"what (?:does|would|will|did)|where (?:are|do|does|can|is)|which (?:file|command|flag|function)|"
    r"in (?:one|two|a few) sentences?|in simple terms|quick explanation|in a nutshell|what do .{0,30} mean)\b|"
    r"什么(?:意思|区别|含义|作用|用途)|有[啥何]区别|有[哪什].{0,4}差别|区别(?:是什么|在哪)|有什么不同|简单说|"
    r"(?:只|帮我|简要|简短)(?:解释|说一下|讲讲|介绍|解释一下)|[一两]句话.{0,8}(?:讲|说|解释)|"
    r"有啥用|干啥|怎么理解|啥意思|怎么用|有何不同|简单介绍|讲一下|一句话概括|帮我看懂|"
    r"^什么是|^what (?:is|are|does)\b|^how (?:does|do|is)\b|difference between|in plain (?:english|language)")
_FORENSIC = re.compile(
    r"追根|追溯.{0,10}(?:源头|原因|链路)|找出.{0,15}(?:哪|为什么|为啥)|查.{0,12}(?:为何|怎么会)|突然.{0,20}(?:掉|变慢|卡住|崩)|"
    r"\b(?:hanging|freezing|leaking|leaks? memory|hang on|find (?:the )?(?:cause|trigger|source|reason|culprit)|"
    r"work out (?:why|what)|determine (?:why|what|where)|trace (?:this|why|it|back)|reproduce (?:the |this )?(?:issue|bug|failure|crash)|"
    r"causing (?:this|the)|what went wrong|what changed|fails? (?:randomly|after|during|in production))\b|"
    r"(?:查|找|弄清|搞清|分析|追|梳理|查下|查查|查一查|想知道).{0,26}(?:为什么|为啥|原因|根源|是哪|哪一步|哪里出了|从哪|为何|怎么回事|问题出在|瓶颈)|"
    r"只有.{0,30}(?:才|会|复现)|重试就|重启就|刷新就|有时候|复现率|复现条件|定位一下|定位问题|查明|排查一下|追查|"
    r"\b(?:diagnose|debug|investigate|troubleshoot|pinpoint|track down|narrow down|isolate (?:the |where)|"
    r"dig into|figure out (?:why|what|where)|get to the bottom|what(?:'s| is) causing|why (?:is|are|do|does|did) .{0,48}(?:fail|stop|crash|slow|drop|disappear)|"
    r"randomly|inconsistently|inconsistent (?:state|results|data)|sporadically|once in a while|every now and then|under load|after (?:a |the )?restart|"
    r"only (?:on|after|when|during|if|once)|hard to reproduce|reproduc(?:es|ible) only)\b|"
    r"时不时|有时.{0,12}有时|偶然|间歇|随机.{0,8}(?:失败|挂掉|崩溃|卡住)|仅在.{0,15}(?:出现|失败|触发)|"
    r"时而|难复现|只在.{0,30}(?:失败|发生|出现|才|卡住)|漏(?:掉|发|单)|数据不一致|乱序|竞争条件|"
    r"随机崩|卡死|挂死|不定期|时不时|复现不稳定|越跑越|无法复现|找.{0,10}(?:根因|触发条件)|"
    r"\b(?:stalls?|hangs?|hung|freeze[sd]?|races?|regression under load|timeouts? under load|flakiness)\b|"
    r"(?:定位|查清|查一下|调查|查出|排查|找出|追踪|看看).{0,28}(?:原因|瓶颈|触发|卡住|泄漏|脏读|丢失|错乱|重试|失败|变慢|不一致|没生效|消失|重复|为什么|为何|怎么回事|从哪)|"
    r"pin down|find (?:out )?(?:why|where)|trace .{0,50}(?:through|across|until)|diverg(?:e|ing)|"
    r"out.of.order|data loss|inconsistent state|non.deterministic|sometimes|only (?:in production|under load)")


def clean(text):
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"(用|锁定|指定|use |keep )`([a-z0-9. -]{1,45})`", r"\1\2", text, flags=re.I)
    body = _QUOTED.sub(" ", text)
    lines = []
    for line in body.splitlines():
        if _LOG.match(line):
            continue
        instruction, separator, rest = line.partition(":")
        if separator and _LOG.match(rest) and re.search(r"日志|报错|log|error", instruction, re.I):
            line = instruction
        line = line.lower()
        if re.search(r"解释|含义|什么意思|explain|what does", line):
            line = re.sub(r"(?<!^)\s*/(?:plan|grill-me|swarm|boost)\b", " 命令 ", line)
        lines.append(line.strip())
    return "\n".join(lines).strip()


def classify(text):
    """Return a task family. Authorization and difficulty are intentionally separate."""
    return _classify(clean(text))


def linked_components(body):
    """Look for integration across independently delivered layers, not the number of files."""
    layers = (
        r"服务端|服务|后端|后台|数据库|存储|持久化|数据表|表结构|查询层|数据层|建表|关联表|加一张|库表|"
        r"\b(?:persistence|back[- ]?end|database|db|server|storage|repository|schema|postgres(?:ql)?|table|sql|store|persist|column)\b",
        r"接口|(?<![a-z])api(?![a-z])|endpoint|protocol|请求体|请求格式|输入字段|响应字段|协议|serializer|graphql|\b(?:get|post|patch|put) /",
        r"客户端|前端|桌面端|移动端|共享类型|小程序|管理端|网页端|安卓|手机端|client|front[- ]?end|sdk\b|shared (?:type|response)|\b(?:web|ios|android|desktop|mobile|react)\b",
        r"组件|列表|表单|预览|界面|页面|详情页|复选框|下拉框|按钮|dashboard|\b(?:form|view|ui|panel|pane|page|screen|button|widget)\b",
        r"模板|template|导出|export",
        r"命令行|脚本入口|\bcli\b",
        r"共用库|公共库|共享库|公共模块|核心库|共享模块|\b(?:shared|common) (?:library|module|package)|\bcore\b",
        r"消息队列|消费端|异步任务|工作进程|\b(?:workers?|queue|consumer|webhook|scheduler|pipeline)\b",
    )
    hits = [bool(re.search(term, body)) for term in layers]
    if sum(hits) >= 3:
        return True
    # Two coupled writes across layers count. A local form calling an existing API does not.
    connected = re.search(
        r"两端|同步(?:改|更新|支持|新增|接入)|串起|串通|端到端|打通|共用|一起改|再(?:把|让|在|给)|分别(?:给|改|在)|"
        r"\b(?:across|both|end.to.end|wire .{0,35}(?:to|into)|propagate|expose .{0,45}(?:in|via|through|to)|"
        r"and (?:then )?(?:add|expose|render|show|support|display|wire|update|implement|teach|return|persist|surface|store)|"
        r"from .{0,30}(?:through|all the way to))\b", body)
    if connected and sum(hits) >= 2 and not (hits[2] and hits[3] and sum(hits) == 2):
        return True
    return bool(re.search(
        r"跨端|跨组件|多个仓库|不同模块|后端.{0,36}(?:移动端|客户端|网页端|页面)|服务端.{0,36}(?:移动端|小程序|web端)|"
        r"(?:web|ios|android|桌面端|网页端).{0,9}(?:移动端|小程序|安卓|ios|android|桌面端)|"
        r"\b(?:back[- ]?end|server).{0,45}(?:front[- ]?end|client|dashboard|mobile)|"
        r"\b(?:web|ios|android|desktop|mobile) (?:app )?(?:and|plus|&|,) (?:the )?(?:web|ios|android|desktop|mobile|cli)\b|"
        r"多(?:个)?(?:文件|模块)|跨模块|前后端|客户端.{0,12}服务端|联动|同时.{0,10}(?:修改|更新)|"
        r"服务端.{0,20}客户端|后端.{0,20}前端|前端.{0,20}后端|各端同步|打通.{0,14}(?:页面|导出|接口)|"
        r"(?:端到端|从.{0,8}(?:库表|数据库|后端|接口|服务端)).{0,18}(?:前端|客户端|页面|界面|展示)|"
        r"multi[- ](?:file|module)|across (?:files|modules)|frontend.{0,28}backend|backend.{0,28}frontend", body))


_TRANSFORM = re.compile(
    r"批量|逐条|每条一行|一行一个|按.{0,10}(?:排序|分组|映射)|按顺序|逐个.{0,12}(?:换|替|改)|"
    r"(?:转成|转为|转换成|换成|整理为|整理成|排成|格式化为|统一成|统一为|生成一份).{0,10}(?:格式|新版|表格|列表|清单|表|csv|markdown|json|yaml|tsv|数组)|"
    r"翻成|译为|转写|誊写|重排|照抄|抽出|筛出|删掉重复|去掉重复|列出所有.{0,10}(?:id|编号|路径)|"
    r"\b(?:convert|transform|format|sort|alphabetize|reorder|dedupe|normalize|rename (?:all|each|every)|"
    r"replace (?:every|all|each)|strip (?:out|all|the)|turn .{0,60} into|map each|remove duplicates|"
    r"pull (?:out|only|all|the)|one (?:item|row|entry|id) per|as (?:a )?(?:csv|json|yaml|markdown table))\b")
_STRATEGY = re.compile(
    r"先(?:给|写|做|列|出).{0,12}(?:计划|方案)|等我(?:评审|审批|审核)|"
    r"\b(?:(?:start|begin) with (?:a |the )?plan|plan before|plan .{0,28}before (?:we|you)|wait for (?:my )?(?:approval|review)|"
    r"propose (?:a |an )?(?:safe |new |high.level )?(?:way|model|structure|pattern)|design how|design .{0,38}(?:system|service|flow|protocol))\b|"
    r"架构设计|设计.{0,20}(?:流程|机制|格式|策略|体系|模型|链路|架构|同步|系统)|取舍|权衡|回滚|回退策略|"
    r"评审后|等我审|先出.{0,8}计划|只要.{0,10}(?:方案|计划)|落地计划|"
    r"\b(?:trade[- ]?offs?|pros and cons|architect(?:ure|ural)?|design (?:a|an|the|options|proposal|review)|"
    r"(?:migration|rollout|rollback|deployment|recovery|transition|implementation|cutover|phased|upgrade) (?:plan|strategy|approach)|"
    r"(?:propose|outline|sketch|draft|compare|evaluate|weigh|recommend).{0,65}(?:approach|strategy|design|options?|alternatives?|plan|solution|strategies)|"
    r"plan (?:for|how|a|the|only|first)|before (?:writing|touching) (?:any )?code|phased rollout|rollback|no code yet)\b")


def _classify(body):
    if not body or _CONTINUE.fullmatch(body):
        return "continue"
    investigate = re.search(r"排查|诊断|复现|查明|分析|定位|修复|调查|定因|查出|查清|debug|investigat|diagnos|trace the|fix\b", body)
    implement = re.search(r"实现|修复|新增|加上|增加|接入|改成|改为|补上|开发|完成|"
                          r"\b(?:implement|fix|wire|enable|add|integrate|build|update|change)\b", body)
    multi = linked_components(body)
    dependent = _REFERENCE.search(body) or _FOLLOW_UP.search(body)
    blocked = _BLOCKED.search(body) or _UNAVAILABLE.search(body)
    # Explaining a status code does not require access to the system that returned it.
    if not investigate and not implement and _SIMPLE_QUESTION.search(body) and not (
            _UNCLEAR.search(body) or _VISUAL.search(body) or dependent or _FORENSIC.search(body) or
            (blocked and not re.search(r"什么(?:意思|是)|含义|what does|what is", body))):
        return "light"
    if dependent:
        return "blocked" if blocked else "continue"
    if _UNAVAILABLE.search(body) or (blocked and not re.search(r"解释|什么意思|explain|what does", body)):
        return "blocked"
    if _TRANSFORM.search(body) and not (multi or investigate or _UNCLEAR.search(body) or
            re.search(r"实现|加个|增加|开发|支持|导出功能|新增|写个|写一个|\b(?:implement|add|build|fix|write|create|support|feature|script|function|helper)\b", body)):
        return "repeat"
    if not multi and not investigate and not _UNCLEAR.search(body) and re.search(
            r"翻译(?!键|组件|功能)|[翻译]成|改写|提取|抽取|只取|转(?:成|换为)\s*(?:csv|json|表格)|"
            r"整理.{0,15}(?:日志|字段|表格)|批量.{0,18}(?:文案|替换|格式|改名|版本号|重命名)|"
            r"逐行|去重|按原顺序|统一替换|每行.{0,10}(?:输出|保留|只留)|按字母|转为.{0,5}(?:表格|清单|csv|json)|"
            r"(?:批量|统一).{0,12}(?:改成|改为|更名|换成|改名)|(?:只|每行).{0,5}(?:抽出|取出|保留)|"
            r"\b(?:translate|extract|reformat|deduplicate|transcribe)\b|^sort\b|bump .{0,12}versions?|"
            r"(?:return|print|output|keep) only .{0,60}(?:value|field|column|per line)|one per line|bulk rename", body):
        return "repeat"
    if re.search(r"解释.{0,14}(?:含义|命令|报错|错误码|术语|日志)|什么意思|含义是什么|"
                 r"what does .{0,70} mean|explain (?:this |the )?(?:error|log|command|term)|"
                 r"^explain .{0,60}(?:in plain|in simple)|只解释|只说明", body):
        return "light"
    if blocked:
        return "blocked"
    risky = re.search(r"架构|跨仓|迁移|权限(?:改造|模型|边界)|事务|幂等|跨服务|数据一致性|并发|分布式|兼容性|"
                      r"容灾|灰度|回滚策略|双写|architectur|migrat|cross.service|idempoten|transaction|distributed|data consistency|"
                      r"failover|rollback strategy|zero.downtime", body)
    if _UNCLEAR.search(body) and not re.search(r"取舍|权衡|trade.offs|architecture|/plan\b|设计.{0,18}方案", body):
        return "clarify"
    if not investigate and (_STRATEGY.search(body) or re.search(
            r"(?:比较|评估|权衡|设计).{0,55}(?:设计|演进|可行性|架构|切换|取舍|成本|方案|回滚|回退|边界)|"
            r"演进路线|给出.{0,16}(?:架构|迁移|回滚|落地步骤)|^design (?:a |an |the )|design options|trade.offs", body)):
        return "design"
    if _FORENSIC.search(body) or re.search(r"死锁|竞态|重复(?:发奖|到账|扣款|结算|入账)|丢(?:单|状态|数据)|偶[发现尔]|时好时坏|内存泄漏|根因|定因|"
                 r"难以复现|无法稳定复现|查明原因|重现不了|排查.{0,15}(?:超时|卡死|错乱|崩溃)|"
                 r"deadlock|race condition|intermittent|occasionally|sporadic|flaky|memory leak|double.charg|"
                 r"duplicate (?:payment|reward)|root cause|(?:fails?|breaks?|crashes?|happens?) only (?:when|if|after)", body) or (
                     risky and investigate and not re.search(r"方案|设计|规划|design|\bplan\b", body)):
        return "diagnose"
    if _UNCLEAR.search(body):
        return "clarify"
    if multi and not _STRATEGY.search(body) and not re.search(r"方案|规划|取舍|设计|/plan\b", body):
        return "multi"
    if risky or _STRATEGY.search(body) or re.search(r"方案|先规划|设计.{0,12}(?:系统|流程|接口|模型|策略|机制|架构|服务|协议)|重构.{0,14}(?:模块|系统)|"
                          r"架构评审|取舍|分阶段|回退路径|/plan\b|implementation plan|^design (?:a |an |the )|"
                          r"design (?:a |the )?(?:system|api|schema)|trade.offs|rollout plan|compare .{0,60}rollback", body):
        return "design"
    if multi:
        return "multi"
    if not re.search(r"skip .{0,12}(?:layout|visual)|忽略.{0,6}(?:截图|视觉)", body) and _VISUAL.search(body):
        return "visual"
    if not implement and re.search(r"解释|说明|含义|什么是|是什么|在哪|列出|概括|读懂|为什么|讲清楚|有何区别|有什么区别|"
                 r"做什么|哪个文件|哪一行|哪条命令|默认值|默认是|查一下|什么用|看懂|告诉我|简短回答|怎么写|哪里定义|哪里配置|"
                 r"干什么|作用是|介绍一下|告诉我|简述|说说|几句话|一句话|"
                 r"\b(?:explain|describe|locate|summarize|point me to|tell me|walk me through|remind me|what's|look up|"
                 r"do i need|does .{0,38} mean|can i|which .{0,35} (?:is|does|handles|sets|controls|defines))\b|"
                 r"^list\b|what (?:is|does)|why does|where is|how does", body):
        return "light"
    return "standard"


def load_catalog(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(65537)
        data = json.loads(raw.decode("utf-8")) if len(raw) <= 65536 else None
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def available(catalog, host):
    if not isinstance(catalog, dict) or not isinstance(catalog.get(host), dict):
        return {}, "目录不可用"
    try:
        stamp = date.fromisoformat(catalog["as_of"]).isoformat()
    except (KeyError, TypeError, ValueError):
        return {}, "目录日期缺失"
    choices = {}
    for model, valid in SUPPORTED[host].items():
        levels = catalog[host].get(model)
        if isinstance(levels, list):
            choices[model] = tuple(level for level in valid if level in levels)
    return choices, stamp + " 候选目录 · 当前选择未知"


_MODEL = re.compile(r"(?:只用|沿用|锁定|指定|切到|请用|使用|用|\buse|\bkeep|\bstick to)\s*"
                    r"((?:gpt[- ]?[\d.]*[- ]?|gemini |claude )?(?:astra|sol|terra|luna|neon|helium|"
                    r"carbon|argon|hydrogen|opus(?: 5\.5)?|sonnet(?: 5\.5)?|orchestrator)|gpt[- .\w]{1,24})\b", re.ASCII)
_EFFORT = re.compile(r"(?<![a-z])(extra high|xhigh|extra|high|medium|light|low|max|ultra|persistent|极高|[高中低]档)(?![a-z])")


def constraints(body):
    matches = set()
    for hit in _MODEL.finditer(body):
        raw = hit.group(1).strip().replace("-", " ")
        candidates = [name for models in SUPPORTED.values() for name in models
                      if name.lower().replace("-", " ") == raw or name.lower().endswith(" " + raw)
                      or (raw in ("opus", "sonnet") and raw in name.lower())]
        matches.add(candidates[0] if len(candidates) == 1 else "?")
    effort_text = re.sub(r"(?:强度|力度|调到|设为)\s*(?:为)?([高中低])(?!档)", r" \1档", body)
    if not matches and not re.search("推理|思考力度|reasoning|effort|档位", body):
        effort_text = ""
    values = {"light": "low", "extra high": "xhigh", "extra": "xhigh",
              "极高": "xhigh", "高档": "high", "中档": "medium", "低档": "low"}
    efforts = {values.get(s, s) for s in _EFFORT.findall(effort_text)}
    return (next(iter(matches)) if len(matches) == 1 else ("?" if matches else None),
            next(iter(efforts)) if len(efforts) == 1 else ("?" if efforts else None))


def workflow(body, family):
    readonly = bool(re.search(r"只读|只看|只(?:做)?(?:分析|诊断|排查|评审)|先不改|不改代码|不要(?:改|动|写)|别改|禁止(?:写|修改)|不修改|"
                              r"read[- ]only|no (?:edits|changes|implementation)|do not (?:edit|modify)|don't (?:edit|change)", body))
    no_plan = bool(re.search(r"(?:不要|无需|跳过|不用|别|no |skip )\s*/?(?:计划|规划|plan)", body))
    no_agents = bool(re.search(r"禁(?:止)?(?:委派|并行|用子)|(?:不|别|无需|禁止).{0,8}(?:并行|子\s*agent|委派)|"
                               r"(?:no |without |do not |don't ).{0,10}(?:delegat|parallel|sub[- ]?agent)|仅主会话", body))
    plan = bool(re.search(r"先.{0,6}(?:计划|方案|规划)|只(?:要|给).{0,5}方案|等我(?:审核|确认)|"
                          r"\bplan first|plan only|/plan\b", body))
    if family == "blocked":
        mode = "先解除阻塞"
    elif not no_plan and (plan or family == "design"):
        mode = "/plan · 先规划"
    elif family == "diagnose":
        mode = "只读诊断"
    elif family == "clarify":
        mode = "先澄清"
    else:
        mode = "普通会话"
    if readonly and "只读" not in mode:
        mode += " · 只读"
    if no_agents:
        mode += " · 不委派"
    return mode


def intent_family(body, signal):
    """Preserve incomplete-context holds even when a vector resembles a new task."""
    rule = _classify(body)
    if not signal or rule in ("blocked", "continue"):
        return rule
    strength, _, predicted = signal.partition(":")
    if strength not in ("strong", "weak") or predicted not in (*PROFILES, "blocked", "continue"):
        return rule
    if predicted in ("blocked", "continue"):
        return predicted
    if rule == "clarify" and _UNCLEAR.search(body) and not _STRATEGY.search(body):
        return rule
    if rule == "multi" and predicted == "standard":
        return rule
    if strength == "weak" and rule != "standard":
        return rule
    return predicted


def recommend(text, host, catalog, signal=None):
    """Return display-only fields, never the supplied draft or arbitrary catalog strings."""
    if host not in HOSTS:
        raise ValueError("未知平台")
    choices, source = available(catalog, host)
    result = dict(mode="保持当前", model="保持当前", effort="保持当前", reason="",
                  action="请在原会话确认，不自动切换。", alternative="", warning="", source=source)
    if not text.strip() or len(text.encode("utf-8")) > MAX_BYTES:
        return dict(result, reason="请输入有效任务，最多 32 KiB。")
    body = clean(text)
    family = intent_family(body, signal)
    result["family"] = family
    if family == "continue":
        return dict(result, reason="没有足够的独立任务信息，无法确认上轮上下文。")
    mode = workflow(body, family)
    result["mode"] = mode
    if family == "blocked":
        return dict(result, reason="缺少运行条件，提高推理强度无法补足。",
                    action="先核实访问条件、环境与依赖，保留原有授权边界。")
    if re.search(r"不要(?:换|切换)|(?:不|别|不要)(?:换|改|切)(?:模型|模式|档位|力度)|保持当前|沿用(?:当前|上次|之前|原有)|"
                 r"keep (?:the )?current|(?:don't|do not) (?:change|switch|alter) (?:the |my )?(?:model|mode|effort)|don't switch", body):
        return dict(result, mode="保持当前", reason="你要求沿用当前组合，请保留原有的执行限制。")
    profile = PROFILES[family]
    result.update(reason=profile.reason, action=profile.action)
    if family == "standard":
        result["warning"] = "这是日常默认建议。若在接续上轮，请保留原会话与限制。"
    if "/plan" in mode:
        result["action"] = "只给计划、风险与验证办法，等你审核后再实施。"
    elif "只读" in mode:
        result["action"] = "只读核对依据与反例，说明未验证项后停止，不改文件。"
    preferred, level = getattr(profile, host)
    locked, fixed = constraints(body)
    deep = family in ("diagnose", "design")
    if family == "diagnose" and re.search(
            r"(?:两个|两种|2个|2种)(?:不同)?假设.{0,10}(?:已排除|都不成立|都被推翻|均未解释|都未解释)|"
            r"(?:排除|证伪)了?(?:两个|两种|2个|2种)(?:不同)?假设|ruled out two (?:different )?hypotheses", body):
        level = "xhigh"
        result["reason"] = "已排除多个假设，建议加深对矛盾证据的核查。"
    if re.search(r"(?:禁用|禁止使用|不要使用|不用|不要用|别用|do not use|don't use|avoid\b)\s*"
                 r"(?:astra|luna|terra|sol\b|neon|helium|hydrogen|carbon|argon|orchestrator|claude|gemini|gpt|opus|sonnet)", body):
        return dict(result, warning="存在模型排除条件，请按原限制核对可用选项。")
    if host == "antigravity" and ("不委派" in mode or re.search(r"单模型|single model", body)):
        if locked == ORCH:
            return dict(result, warning="角色组合与限制可能冲突，请先核对执行方式。")
        if preferred == ORCH:
            preferred, level = HELIUM, "medium"
    if locked and locked not in choices:
        return dict(result, warning="指定模型存在冲突或目录未收录，请在目标端确认，不替换模型。")
    if fixed and fixed not in LEVELS:
        return dict(result, warning="指定档位不明确或涉及特殊执行模式，请核对授权与可用性。")
    if locked:
        preferred = locked
        if locked == ORCH:
            level = "roles"
        elif level == "roles":
            level = "medium"
    if fixed:
        level = fixed
    if locked and level not in choices.get(locked, ()):
        return dict(result, warning="指定模型与所需档位无法同时核实，请手动确认。")
    if deep and (level in ("low", "medium") or locked and locked not in (NEON, CARBON, ARGON, OPUS, ASTRA)):
        result["warning"] = "保留指定选项。任务风险较高，应另行复核关键假设。"
    if host == "codex":
        backups = () if deep or family == "visual" else ((SOL, "medium"), (ASTRA, "medium"))
    elif deep:
        backups = ((CARBON, "high"),)
    else:
        backups = ((HELIUM, "medium"), (HYDROGEN, "medium"))
    candidates = [(preferred, level)]
    if not locked:
        candidates.extend((name, fixed or effort) for name, effort in backups)
    valid = [(m, e) for m, e in dict.fromkeys(candidates) if e in choices.get(m, ())]
    if not valid:
        return dict(result, warning="没有可核实的匹配组合，请检查模型目录或在目标端手选。")
    model, effort = valid[0]
    if valid[0] != candidates[0]:
        result["warning"] = "首选组合缺失，仅列出候选目录中的替代方案。"
    result.update(model=model, effort=LABELS[host][effort])
    if model == ORCH:
        if "high" in choices.get(NEON, ()) and "medium" in choices.get(HELIUM, ()):
            result["action"] += " 建议规划用 Gemini Neon 高，执行用 Gemini Helium 中，分别核对。"
        else:
            result["action"] += " 规划与执行档位需分别确认。"
    if len(valid) > 1 and not locked and valid[1][0] != model and family not in ("repeat", "light", "standard"):
        other, alt_level = valid[1]
        result["alternative"] = other + " · " + LABELS[host][alt_level]
    return result


def presend(text, host, catalog, today=None, signal=None):
    """Produce a candidate for a new, plain draft. Only the host can verify current UI state."""
    result = recommend(text, host, catalog, signal=signal)
    result["candidate"] = False
    family = result.get("family")
    if host != "antigravity" or family not in ("standard", "light", "repeat", "diagnose", "visual"):
        return result
    if result["model"] not in (NEON, HELIUM) or "/plan" in result["mode"]:
        return result
    if result["warning"] and not result["warning"].startswith("这是日常默认建议"):
        return result
    choices, _ = available(catalog, host)
    if not choices or not 0 <= ((today or date.today()) - date.fromisoformat(catalog["as_of"])).days <= 30:
        return result
    body = clean(text)
    # The unsigned CLI's rules-only output is informational. The native process
    # supplies an explicit signal even when the local asset cannot be loaded.
    if signal is not None and (signal != "strong:" + family or _classify(body) != family):
        return result
    # A fresh editor can still contain pasted instructions to resume an existing task.
    if (_BLOCKED.search(body) or _UNAVAILABLE.search(body) or _REFERENCE.search(body)
            or _FOLLOW_UP.search(body) or _UNCLEAR.search(body)
            or constraints(body) != (None, None) or len(body) < 8
            or re.search(r"继续|之前|上轮|上次|接着|刚才|照旧|不变|原样执行|沿用|续上|剩下|保持|"
                         r"权限|凭证|阻塞|不允许|禁止切换|不要切|不切换|模型|推理强度|力度|档位|"
                         r"没(?:给|有|法|权限|拿到|提供|传)|无法|未(?:提供|上传|收到|开通|给)|缺少|"
                         r"\b(?:403|401|previous|again|same|resume|continue|proceed|earlier|missing|"
                         r"without|unavailable|blocked|permission|denied|model|effort|cannot|can't)\b|"
                         r"(?<!\w)/(?:plan|grill-me|swarm|boost|model|btw)\b", body)
            or re.search(r"(?m)^\s*[/@>]|[\x00-\x08\x0b-\x1f]|\x7f|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]|\x60{3}", text)):
        return result
    # Classification defaults alone are never a reason to move a selector.
    evidence = {
        "standard": r"新增|增加|修复|实现|补充.{0,6}测试|改为|改成|添加|\b(?:add|fix|implement|update|change)\b",
        "diagnose": r"排查|定位|定因|查明|分析|诊断|调查|查清|debug|diagnos|investigat|root cause|trace",
        "visual": r"检查|验收|对比|对照|核对|截图|比对|compare|inspect|check|verify",
        "repeat": r"提取|翻译|转成|批量|去重|抽取|统一替换|逐行|\b(?:translate|extract|deduplicate|sort)\b",
        "light": r"解释|是什么意思|什么是|区别|explain|what does|what is|how does",
    }
    if family == "standard" and (len(body) > 140 or multi_step(body)):
        return result
    result["candidate"] = bool(re.search(evidence[family], body))
    return result


def multi_step(body):
    """Unclassified compound requests need manual review, even if they start with Add."""
    return bool(re.search(r"同时|之后|另外|再把|然后|先问|还要|以及|待定|还是|不清楚|"
                          r"\b(?:and then|whether|however|legal says|product owner|disagree|several|across)\b", body))


def main():
    parser = argparse.ArgumentParser(description="从标准输入读取一条任务，给出本地选型建议。")
    parser.add_argument("--host", choices=HOSTS, required=True)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--presend", action="store_true", help="检查新草稿是否具备可核验的选型信号")
    parser.add_argument("--intent", help=argparse.SUPPRESS)
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        print("任务超过 32 KiB，请先精简。", file=sys.stderr)
        return 2
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        print("需要 UTF-8 纯文本。", file=sys.stderr)
        return 2
    if not text.strip() or "\x00" in text:
        print("请输入非空任务。", file=sys.stderr)
        return 2
    route = presend if args.presend else recommend
    result = route(text, args.host, load_catalog(Path(__file__).with_name("catalog.json")), signal=args.intent)
    if args.json:
        print(json.dumps(result, ensure_ascii=True))
    else:
        print(" · ".join((result["mode"], result["model"], result["effort"])))
        for key, label in (("reason", "依据"), ("action", "建议"), ("alternative", "备选"),
                           ("warning", "注意"), ("source", "来源")):
            if result[key]:
                print(label, result[key])
    return 0


if __name__ == "__main__":
    sys.exit(main())
