"""Reconcile a normal-input experiment without contacting a target process."""
from pathlib import Path
from datetime import datetime
import hashlib, html, json, runpy, shutil

ROOT=Path(__file__).resolve().parent
helper=runpy.run_path(str(ROOT/'review_normal_action.py'))
summarize=helper['summarize'];read=helper['read'];sha=helper['sha']
normal=read(ROOT/'normal-action-review.json')
session=read(ROOT/'move-cancel-session-20261025-182725.json')
move=summarize(next((ROOT/'move-cancel-20261025-182725').glob('*.jsonl')))
posts=[]
for file in sorted(ROOT.glob('move-cancel-post-*.json')):
    raw=read(file);value=raw.get('Value')
    posts.append({'file':file.name,'sha256':sha(file),'snapshot':value,
        'sameTargetAsTrial':value.get('Binding')==session['targetBinding'] if value else None})
selected=[p for p in move['timeline'] if p['selectedBefore'] and p['selectedAfter']]
last=move['timeline'][-1]
feedback={
 'normalAttack':{'normalArrows':True,'targetDied':True,'targetDisappeared':True},
 'moveCancel':{'sawArrowWhileStrafing':False,'afterEscStoppedArrows':True,'afterEscTargetCleared':True},
 'reportedEventTimes':'Not captured; chat delivery/reaction timestamps are not input timestamps.',
 'laterExtraActions':'User confirmed later selecting a target or pressing 1 again; exact timing/count remain unknown. Later sequence 11 is not part of the controlled cancel trial.'}
feedback_file=ROOT/'user-feedback-20261025.json'
if feedback_file.exists():
    old=read(feedback_file)
    feedback.update({k:v for k,v in old.items() if k not in feedback})
feedback_file.write_text(json.dumps(feedback,ensure_ascii=False,indent=2),encoding='utf8')
review={'scope':'Existing REA-derived production observer, auxiliary read-only runtime capture; no new REA calls, writes or automatic inputs.',
 'trial':move,'sessionFile':'move-cancel-session-20261025-182725.json','userFeedback':feedback,'laterSnapshots':posts,
 'observed':[
   'During the bounded move/cancel window, candidate request sequence changed 9 to 10; goal values 0 and 1 were observed.',
   'Target life indication changed 100 to 92 before selection cleared; no death/zero-life stop occurred.',
   'The last snapshot observes target selection zero and local goal 0/phase 0. The observer latched stop on selection clearing.',
   'User reports no arrow while strafing, stopped arrows after Esc, and cleared target selection.',
   'Later point captures observe another selected target, local goal 0/phase 1, and sequence 11. They are not a continuous post-cancel confirmation.'
 ],
 'inferred':[
   'The disappearance of selection is associated with the user-reported Esc action, not target death in this trial.',
   'Neither a sequence increment nor a life change identifies the exact instant of a movement-constrained arrow launch.'
 ],
 'unknowns':[
   'A/D held duration and overlap with key 1 were not recorded. Direction, actual displacement and foreground input delivery are not measured.',
   'A launch delayed until after movement ended versus other damage sources cannot be distinguished from this dataset.',
   'No bound executable function call/queue-drain or engine execution thread was captured; no universal cancel function has been established.',
   'The health observer intentionally ends on selection clearing; it does not continuously record all subsequent role actions.',
   'Zero pending-transport bytes do not establish that all attack activity or server processing has completed.'
 ]}
assert move['allGameWritesZero'] and move['allAutomaticInputsZero']
assert last['selectedBefore']==0 and last['fields']['GoalKind']==0
assert move['finalStop']['StopRequired'] and selected[-1]['lifeIndicator']==92
assert all(not p['sameTargetAsTrial'] for p in posts)
(ROOT/'move-cancel-review.json').write_text(json.dumps(review,ensure_ascii=False,indent=2),encoding='utf8')

def chart(data):
    timeline=data['timeline'];duration=max(1,data['durationSeconds'])
    points=' '.join(f"{40+820*p['seconds']/duration:.1f},{185-1.3*p['lifeIndicator']:.1f}" for p in timeline if p['lifeIndicator'] is not None)
    states=' '.join(f"{40+820*p['seconds']/duration:.1f},{245-20*p['fields']['GoalKind']:.1f}" for p in timeline)
    return f'<svg viewBox="0 0 920 285" role="img" aria-label="生命指示与本地动作采样"><path d="M40 40V185H870 M40 200V255H870" stroke="#b1c2cc" fill="none"/><polyline points="{points}" stroke="#16877a" stroke-width="3" fill="none"/><polyline points="{states}" stroke="#4666bd" stroke-width="2" fill="none"/><g fill="#203948" font-size="14"><text x="45" y="30">绿：生命指示，非精确HP</text><text x="45" y="202">蓝：动作值，短暂状态可能漏采</text><text x="40" y="280">0秒</text><text x="780" y="280">{duration:.2f}秒</text></g></svg>'
document=f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>正常输入与停止条件对照 · 2026-10-25</title><style>body{{font:17px/1.8 system-ui,"Microsoft YaHei";max-width:1100px;margin:25px auto;padding:20px;color:#183344;background:#edf3f6}}section{{background:white;border:1px solid #d4e0e5;border-radius:14px;padding:23px;margin:20px 0}}table{{width:100%;border-collapse:collapse}}th,td{{padding:10px;border:1px solid #d4e0e5;text-align:left}}svg{{width:100%;height:auto}}code{{overflow-wrap:anywhere}}.note{{padding:16px;background:#fff3dc;border-left:5px solid #d89a36}}</style><header><h1>正常输入与停止条件对照</h1><p>2026-10-25 · 固定客户端 · 既有REA证据＋正式C#只读观察</p></header><section><h2>本轮有证据的范围</h2><table><tr><th>环节</th><th>原始记录</th><th>可以说什么</th></tr><tr><td>静止基线</td><td>{normal['idle']['uniqueCaptures']}个去重采样</td><td>同次进程和角色的空闲状态对照</td></tr><tr><td>正常攻击</td><td>{normal['normalAttack']['records']}条/{normal['normalAttack']['uniqueCaptures']}次，约{normal['normalAttack']['durationSeconds']:.2f}秒</td><td>用户确认出箭；生命100→0，序号候选0→9</td></tr><tr><td>横移、一次攻击、Esc</td><td>{move['records']}条/{move['uniqueCaptures']}次，约{move['durationSeconds']:.2f}秒</td><td>用户报告横移没出箭；日志生命100→92，目标清空后停止</td></tr></table><p class="note">自动攻击执行器仍未接入。本轮游戏写入0、自动输入0、新REA查询0；不把Win32只读捕获冒称新的REA反编译结果。</p></section><section><h2>正常攻击：归零不等于已更新死亡标志</h2>{chart(normal['normalAttack'])}<p>最后采样生命0、ClientDead为否、目标仍选中、角色动作1/阶段1。观察器靠生命归零停止。因此独立的归零条件必须保留，不能只等死亡标志或动作值变0。原始数据也短暂出现动作2，尚未命名。</p><p>取消指令记录晚于最后采样{normal['stopCueAfterLastCaptureSeconds']:.2f}秒；第一轮不算取消成功试验。用户随后报告尸体消失，但未连续采到归零之后的死亡标志/消失过程。</p></section><section><h2>横移与Esc：保留体感和读数的差别</h2>{chart(move)}<p>用户报告横移未见出箭、Esc后停止并清空目标。日志却有生命100→92和序号9→10，所以不能断言“完全未执行攻击”，也不能断言“移动中成功射击”。没有A/D和1的实际按键时间，无法排除移动结束后才完成攻击等情况。</p><p>最后目标句柄清空，动作值0/阶段0，观察器按目标清空条件锁存停止。之后两次回读已经是另一只目标、序号11；用户已确认后来又选怪或按1；这些额外活动不能用来证明原目标取消后绝无新攻击请求。所有采样的待发字节均为0，同样不能用来证明停手。</p></section><section><h2>下一步的验证边界</h2><ol><li>在IDA原数据库追明动作2、移动条件、普通攻击排队与取消消费者，保留函数/指令Evidence。</li><li>把“只横移”“静止按1”“横移按1后停步”“Esc取消”分段，避免多变量混在一轮；需要实际输入与角色状态的时间对应。</li><li>继续验证取消之后的本地状态与请求路径；当前生命观察器会在清空目标时结束，不能据此保证攻击执行器或服务器已经停止。</li><li>敌我、射程、障碍、玩家死亡/切图仍未闭合；自动选怪与路径保持未实现。</li></ol><p><a href="normal-action-review.json">正常攻击原始审阅</a> · <a href="move-cancel-review.json">横移与取消审阅</a> · <a href="user-feedback-20261025.json">用户反馈与未知项</a> · <a href="正常攻击动作对照.html">第一轮详细变化表</a></p></section></html>'''
(ROOT/'正常输入与停止条件对照.html').write_text(document,encoding='utf8')
main=ROOT.parent/'aion-autocombat-20261021/实体与技能调用链进展.html'
marker='<!-- NORMAL-INPUT-20261025 -->'
if marker not in main.read_text(encoding='utf8'):
    if not (ROOT/'main-report-before-normal-input.html').exists():
        shutil.copy2(main,ROOT/'main-report-before-normal-input.html')
    section=f'''{marker}<section id="normal-input-20261025"><h2>2026-10-25：正常输入与停止条件实测</h2><p>正常攻击95条/94次去重采样，生命100→0、请求序号候选0→9；用户确认出箭和目标死亡消失。归零时死亡判定仍为否，观察器靠独立归零条件停止。横移/Esc另76条/75次采样：用户横移未见出箭，日志生命100→92，随后目标清空/动作0并锁存停止；实际按键时序未采，不能断言移动中攻击成功或失败。后续回读已是另一个目标/序号11，不作原取消后的连续证明。</p><p><a href="../aion-action-20261025/正常输入与停止条件对照.html">两轮图文证据与下一步</a> · <a href="../aion-action-20261025/normal-action-review.json">正常攻击审阅</a> · <a href="../aion-action-20261025/move-cancel-review.json">横移与取消审阅</a></p><p>新REA查询0、游戏写入0、自动输入0；自动攻击执行器未启用。</p></section>'''
    source=main.read_text(encoding='utf8')
    anchor='<!-- ACTION-DISPATCH-BEGIN -->'
    if anchor not in source:raise RuntimeError('Main report layout changed; no overwrite.')
    main.write_text(source.replace(anchor,section+anchor,1),encoding='utf8')
print(json.dumps({'moveRecords':move['records'],'moveUniqueCaptures':move['uniqueCaptures'],'selectedLifeBeforeClear':selected[-1]['lifeIndicator'],'stopOnClear':move['finalStop']['StopRequired'],'postTargetDifferent':all(not p['sameTargetAsTrial'] for p in posts),'report':str(ROOT/'正常输入与停止条件对照.html')},ensure_ascii=False))
