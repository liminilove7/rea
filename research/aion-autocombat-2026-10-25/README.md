# AION 自动战斗研究归档 · 2026-10-25

新增同轮坐标与动作只读采集：保留XYZ、原始字节、独立读取时间、本地对象身份和JSONL采样序号。自动攻击执行器尚未接入。

- [明日继续步骤](CONTINUE_NEXT_SESSION.txt)
- [下载及入口](DOWNLOADS.html)
- [最新实现报告](analysis/aion-action-20261025/motion-implementation/坐标与动作采集实现报告.html)
- [主分析报告](analysis/aion-autocombat-20261021/实体与技能调用链进展.html)
- [源码](source/modifier-imgui)

165项程序检查和10项实际ImGui离线检查通过；现场3秒只读日志验证通过。A/D固定视角的新一轮游戏验证尚未完成，启动时原游戏进程已退出。

完整ZIP包含今天的源码、独立runtime-motion Windows x64自包含工具、REA原始输出、现场JSONL、图文报告及上一版历史证据。Git目录主要保存文本；程序和图片见Release附件。商业IDA、数据库、认证凭据不在发布包中。

下载ZIP与SHA256SUMS.txt校验后解压。旧runtime-action为历史包，当前从runtime-motion启动。启动默认不锁速，无自动战斗输入或自启。
