"""Review preserved read-only samples; never opens a game process."""
from pathlib import Path
from datetime import datetime
from collections import Counter, defaultdict
import hashlib, html, json

ROOT=Path(__file__).resolve().parent
SESSION=ROOT/'normal-action-20261025-182205'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def summarize(p):
    records=[json.loads(line) for line in p.read_text(encoding='utf8').splitlines() if line.strip()]
    unique={}
    for row in records:
        value=row['observation'].get('Value')
        if value:unique.setdefault(value['Evidence']['CapturedAt'],row)
    samples=list(unique.values())
    first=datetime.fromisoformat(samples[0]['observation']['Value']['Evidence']['CapturedAt'])
    timeline=[];states=Counter();values=defaultdict(set);changes=[];last_signature=None
    for row in samples:
        value=row['observation']['Value'];action=value.get('LocalAction') or {};life=value.get('Life') or {}
        elapsed=(datetime.fromisoformat(value['Evidence']['CapturedAt'])-first).total_seconds()
        fields={f['Name']:f['First'] for f in action.get('Fields',[])}
        for key,val in fields.items():values[key].add(val)
        signature=(life.get('RawIndicator'),action.get('GoalKind'),action.get('GoalPhase'),action.get('AttackRequestCounter'))
        point={'seconds':round(elapsed,4),'capturedAt':value['Evidence']['CapturedAt'], 'lifeIndicator':life.get('RawIndicator'),'clientDead':life.get('ClientDead'),
            'selectedBefore':value['SelectedBefore'],'selectedAfter':value['SelectedAfter'],'identity':value.get('Binding'),
            'stable':value['Stable'],'actionStable':action.get('Stable'),'fields':fields}
        timeline.append(point);states[(action.get('GoalKind'),action.get('GoalPhase'))]+=1
        if signature!=last_signature:changes.append(point);last_signature=signature
    times=[point['seconds'] for point in timeline]
    return {'file':p.relative_to(ROOT).as_posix(),'sha256':sha(p),'records':len(records),'uniqueCaptures':len(samples),
        'durationSeconds':times[-1],'recordKinds':dict(Counter(r['kind'] for r in records)),
        'maxSamplingGapSeconds':max((b-a for a,b in zip(times,times[1:])),default=0),
        'goalPhaseSamples':[{'goal':g,'phase':s,'captures':n} for (g,s),n in sorted(states.items())],
        'fieldObservedValues':{k:sorted(v,key=lambda x:(x is None,x or 0)) for k,v in values.items()},
        'allIdentityAndLifeStable':all(p['stable'] for p in timeline),
        'allActionFieldsStable':all(p['actionStable'] for p in timeline),
        'allGameWritesZero':all(r['gameWrites']==0 for r in records),'allAutomaticInputsZero':all(r['automaticInputs']==0 for r in records),
        'finalStop':records[-1]['stop'],'timeline':timeline,'changes':changes}

attack=summarize(next(SESSION.glob('*.jsonl')))
idle=summarize(next((ROOT/'idle-baseline-20261025-182129').glob('*.jsonl')))
cue=read(ROOT/'normal-attack-stop-cue.json')
end=datetime.fromisoformat(attack['timeline'][-1]['capturedAt'])
cue_time=datetime.fromisoformat(cue['utc'])
post_file=ROOT/'after-death-20261025-182449.json';post=read(post_file)
post_value=post['Value'];original_identity=attack['timeline'][0]['identity']
conclusions={
 'observed':[
  'Idle baseline used the same bound process and target; original raw JSONL is preserved.',
  'During user-confirmed normal arrows, observed goal values include 1 and a brief 2; goal 2 is not semantically named by this review.',
  'The request-sequence candidate changed from 0 to 9. These are client field observations, not a hit count.',
  'The last captured life indicator is zero while the existing client-death predicate is false; the observer stopped on zero life.',
  'At that zero-life sample the target remained selected and GoalKind was 1, not an idle/finished sentinel.',
  'All sampled pending-transport byte values were zero, including normal attacks; this cannot prove no pending attack activity.'
 ],
 'userReports':['Normal arrows fired.','The target died and disappeared.'],
 'inferred':['Independent zero-life stopping remains necessary; waiting only for the current death predicate would not have stopped at the last observed sample.'],
 'unknowns':[
  'No function-entry hook or call trace was collected; keyboard 1 to exact function identity is not proven by this correlation.',
  'Exact input/reaction timestamps, physical movement during the first trial, and the meaning of brief goal 2 are unknown.',
  'The stop instruction was recorded after the observer ended; this is not a successful manual-cancel experiment.',
  'User reports disappearance but there is no continuous post-zero capture: time/order of death-flag update, deselection and despawn are unmeasured.',
  'The later full-health sample has a different target identity; do not pair it as the original target recovering.',
  'Server hit frequency, exact HP, queue drain, execution thread and attack-actuator stopping remain unverified.'
 ]}
result={'scope':'Auxiliary production Win32 read-only sampling based on previous REA evidence; no new REA queries or game function calls.',
 'idle':idle,'normalAttack':attack,'stopCue':cue,'stopCueAfterLastCaptureSeconds':(cue_time-end).total_seconds(),
 'laterSnapshot':{'file':post_file.name,'sha256':sha(post_file),'name':post_value['Name'],'binding':post_value['Binding'],
     'isSameTarget':post_value['Binding']==original_identity,'lifeIndicator':post_value['Life']['RawIndicator'],'localAction':post_value['LocalAction']},
 **conclusions}
(ROOT/'normal-action-review.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
assert attack['allGameWritesZero'] and attack['allAutomaticInputsZero']
assert attack['timeline'][-1]['lifeIndicator']==0 and attack['finalStop']['StopRequired']
assert not result['laterSnapshot']['isSameTarget']
assert result['stopCueAfterLastCaptureSeconds']>0

points=attack['timeline'];duration=max(1,attack['durationSeconds'])
life_poly=' '.join(f"{50+850*p['seconds']/duration:.2f},{235-1.7*p['lifeIndicator']:.2f}" for p in points)
goal_poly=' '.join(f"{50+850*p['seconds']/duration:.2f},{310-20*p['fields']['GoalKind']:.2f}" for p in points)
rows=''.join('<tr>'+''.join('<td>'+html.escape(str(x))+'</td>' for x in [p['seconds'],p['lifeIndicator'],p['clientDead'],p['fields']['GoalKind'],p['fields']['GoalPhase'],p['fields']['AttackRequestCounter']])+'</tr>' for p in attack['changes'])
document=f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>正常攻击动作对照 · 2026-10-25</title><style>body{{font:17px/1.8 system-ui,"Microsoft YaHei";max-width:1100px;margin:30px auto;padding:20px;background:#eef3f6;color:#183344}}section{{background:white;border-radius:14px;padding:22px;margin:20px 0}}svg{{width:100%;height:auto}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{border:1px solid #d6e0e5;padding:7px;text-align:left}}code{{overflow-wrap:anywhere}}.note{{border-left:5px solid #dc9f36;padding:15px;background:#fff2da}}</style><h1>正常攻击动作对照 · 2026-10-25</h1><p>此前REA证据＋本轮正式C#只读观察；新REA查询0，游戏写入0，自动输入0。</p><section><h2>这轮得到什么</h2><p>森林光蟲，{attack['records']}条日志、{attack['uniqueCaptures']}个去重采样，约{attack['durationSeconds']:.2f}秒。用户确认正常出箭，随后确认目标死亡消失。生命指示100→0，请求序号候选0→9；序号不能当命中数。</p><p class="note">最后一次：生命指示0、死亡判定仍为否、目标仍选中、角色动作值仍为1。观察器靠独立的归零条件停止。这没有证明游戏攻击已经完全停止，也没有测到死亡标志后来何时变化。</p></section><section><h2>生命与动作时间线</h2><svg viewBox="0 0 960 370" role="img" aria-label="生命指示逐步降至零，动作值由0进入1并短暂出现2"><path d="M50 50V235H910 M50 260V325H910" fill="none" stroke="#879eac"/><polyline points="{life_poly}" fill="none" stroke="#15887c" stroke-width="3"/><polyline points="{goal_poly}" fill="none" stroke="#4469ca" stroke-width="2"/><g font-size="15" fill="#183344"><text x="55" y="40">绿：目标生命指示（0—100，非精确HP）</text><text x="55" y="255">蓝：动作值（只报告观测值，短暂的2尚未命名）</text><text x="50" y="355">0秒</text><text x="800" y="355">{duration:.2f}秒</text></g></svg><p>最大采样间隔{attack['maxSamplingGapSeconds']:.3f}秒；短于采样间隔的状态可能遗漏，不推算精确命中或请求频率。</p></section><section><h2>不能算作取消试验</h2><p>停止指令记录比最后采样晚{result['stopCueAfterLastCaptureSeconds']:.2f}秒，观察已因生命归零结束；不能把它解释为Esc或松开1成功取消。稍后快照是另一只满血怪物，身份不同，不构成原目标恢复或复活。</p><p>所有采到的传输待发字节均为0，包括正常攻击期间，因此0值不能作为“攻击已停止”的证据。动作值1也不是可靠的存活/可攻击判定。</p></section><section><h2>关键变化（完整原始数据见JSON）</h2><table><tr><th>相对秒</th><th>生命指示</th><th>死亡判定</th><th>动作</th><th>阶段</th><th>序号候选</th></tr>{rows}</table></section><section><h2>下一轮</h2><p>保持新满血目标，先A/D横移约3秒，再横移时按1一次，随后按Esc取消。仅用户正常输入、工具只读记录。需要用户确认实际按键、是否出箭和是否清空目标；不要将聊天通知时间当作精确按键时间。</p><p><a href="normal-action-review.json">完整审阅与原始日志哈希</a> · <a href="{attack['file']}">本轮攻击JSONL</a> · <a href="{idle['file']}">静止基线JSONL</a> · <a href="../aion-autocombat-20261021/实体与技能调用链进展.html">主报告</a></p></section></html>'''
(ROOT/'正常攻击动作对照.html').write_text(document,encoding='utf8')
print(json.dumps({'records':attack['records'],'uniqueCaptures':attack['uniqueCaptures'],'seconds':attack['durationSeconds'],'normalAttackSequenceObserved':attack['fieldObservedValues']['AttackRequestCounter'],'zeroLifeClientDead':attack['timeline'][-1]['clientDead'],'stopCueAfterLastCaptureSeconds':result['stopCueAfterLastCaptureSeconds'],'laterTargetDifferent':not result['laterSnapshot']['isSameTarget']},ensure_ascii=False))
