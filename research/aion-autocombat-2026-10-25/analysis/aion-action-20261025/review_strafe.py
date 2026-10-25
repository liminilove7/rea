"""Review preserved A/turn-view captures; no process access or input injection."""
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
import hashlib
import html
import json
import math
import re
import shutil

ROOT = Path(__file__).resolve().parent
def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf8')

session_file = ROOT / 'strafe-only-session-20261025-192418.json'
session = read(session_file)
log = next((ROOT / 'strafe-only-20261025-192418').glob('*.jsonl'))
rows = [json.loads(line) for line in log.read_text(encoding='utf8').splitlines() if line.strip()]
unique = {}
for row in rows:
    value = row['observation'].get('Value')
    if value:
        unique.setdefault(value['Evidence']['CapturedAt'], value)
samples = list(unique.values())
before_file = ROOT / 'strafe-only-before-entities-20261025-192418.json'
after_file = ROOT / 'strafe-only-after-entities-20261025-192516.json'
before, after = read(before_file)['Value'], read(after_file)['Value']
local_before = [x for x in before['Candidates'] if x['Local']]
local_after = [x for x in after['Candidates'] if x['Local']]
assert len(local_before) == len(local_after) == 1
lb, la = local_before[0], local_after[0]
assert all(before[k] == after[k] for k in ('Pid', 'Birth', 'ModuleBase', 'LocalCharacter', 'LocalHandle'))
assert all(lb[k] == la[k] for k in ('Handle', 'EntityAddress', 'CharacterAddress', 'IdentifierCandidate'))
assert before['IdentityMatched'] and after['IdentityMatched'] and lb['BindingMatched'] and la['BindingMatched']
delta = {k: la['PositionCandidate'][k] - lb['PositionCandidate'][k] for k in ('X', 'Y', 'Z')}
horizontal = math.hypot(delta['X'], delta['Y'])
distance = math.sqrt(sum(x*x for x in delta.values()))
times = [datetime.fromisoformat(s['Evidence']['CapturedAt']) for s in samples]
goals = dict(Counter(str(s['LocalAction']['GoalKind']) for s in samples))
phases = dict(Counter(str(s['LocalAction']['GoalPhase']) for s in samples))
assert all(s['Binding'] == session['targetBinding'] and s['Stable'] and s['LocalAction']['Stable'] for s in samples)
assert all(row['gameWrites'] == 0 and row['automaticInputs'] == 0 for row in rows)
assert rows[-1]['stop']['StopRequired']
feedback = {
    'requested': session['requestedSequence'],
    'reported': ['松开A了', 'A是左移动  我鼠标右键旋转了视角'],
    'aMeansLeftMovementConfirmedByUser': True,
    'rightMouseViewRotationOccurred': True,
    'actualHoldDurationSeconds': None,
    'physicalInputTimestamps': None,
    'noOtherInputConfirmed': False,
    'note': 'Requested isolation was not fully met: right-mouse view rotation also occurred. No keyboard/mouse input trace was collected.'
}
sources = [session_file, log, before_file, after_file, ROOT/'strafe-only-20261025-192418.json', ROOT/'strafe-only-preflight-20261025-192418.json']
review = {
    'scope': 'REA-derived existing observer; auxiliary read-only runtime capture and offline file review. No new REA query.',
    'sourceFiles': [{'file': p.relative_to(ROOT).as_posix(), 'sha256': sha(p)} for p in sources],
    'userFeedback': feedback,
    'capture': {
        'rows': len(rows), 'uniqueCaptures': len(samples), 'first': times[0].isoformat(), 'last': times[-1].isoformat(),
        'durationSeconds': (times[-1]-times[0]).total_seconds(),
        'maxSamplingGapSeconds': max((b-a).total_seconds() for a,b in zip(times,times[1:])),
        'goalCounts': goals, 'phaseCounts': phases,
        'requestSequenceObserved': sorted({s['LocalAction']['AttackRequestCounter'] for s in samples}),
        'lifeIndicatorObserved': sorted({s['Life']['RawIndicator'] for s in samples}),
        'allTargetBindingsMatched': True, 'allLifeAndActionReadsStable': True, 'finalStop': rows[-1]['stop']
    },
    'position': {
        'sameProcessAndLocalIdentity': True,
        'beforeCapturedAt': before['Evidence']['CapturedAt'], 'afterCapturedAt': after['Evidence']['CapturedAt'],
        'before': lb['PositionCandidate'], 'after': la['PositionCandidate'], 'delta': delta,
        'horizontalNetDisplacementCoordinateUnits': horizontal, 'netDisplacement3DCoordinateUnits': distance,
        'speed': None, 'continuousTrajectoryCaptured': False
    },
    'observed': ['All captured GoalKind values were 0 and GoalPhase values were 1.',
                 'Local entity position changed between two identity-matched snapshots.',
                 'User confirms A left movement and additional right-mouse view rotation.',
                 'Target life indication stayed 100 and request-sequence candidate stayed 12.'],
    'inferred': ['GoalKind alone cannot reliably classify physical movement in this experiment.',
                 'Static 7/8 and 9/10 branches cannot yet be assigned to physical A/D input.'],
    'unknowns': ['No continuous position trajectory or actual input timestamps; no speed estimate.',
                 'The two snapshots do not prove when displacement occurred relative to each action sample.',
                 'Sub-sampling state changes may have been missed; counts do not prove a branch was never executed.',
                 'Additional view rotation prevents describing this as an exclusively A-key experiment.',
                 'Movement entry function, control thread, collision/range constraints and attack cancellation remain unverified.'],
    'next': ['Capture positions and action fields together in each read-only sample with explicit identity binding and read timestamps.',
             'Repeat A-only and right-mouse-only separately, then D-only; keep camera fixed in A/D trials.',
             'Use REA to trace the actual input/movement consumer; do not invoke an address before arguments/thread/cancellation are verified.'],
    'newReaQueries': 0, 'gameWrites': 0, 'automaticInputs': 0, 'gameFunctionCalls': 0
}
save(ROOT/'strafe-review.json', review)
save(ROOT/'strafe-user-feedback.json', feedback)
duration = review['capture']['durationSeconds']
doc = f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>A键移动与动作值对照</title>
<style>body{{font:17px/1.8 system-ui,"Microsoft YaHei";max-width:1080px;margin:24px auto;padding:20px;background:#edf3f6;color:#183344}}section{{background:white;padding:24px;margin:20px 0;border-radius:14px}}table{{width:100%;border-collapse:collapse}}th,td{{border:1px solid #cfdae2;padding:10px;text-align:left}}svg{{width:100%;height:auto}}.note{{border-left:5px solid #d89a36;background:#fff3dc;padding:16px}}</style>
<h1>A键移动与动作值对照 · 2026-10-25</h1><p>既有REA定位＋正式观察器只读采样＋用户操作反馈。</p>
<section><h2>需要修正的判断</h2><p class="note">角色有坐标变化，但{len(samples)}次采样动作值全部为0。因此不能把 GoalKind=0 当作“没有移动”，也不能把静态7/8或9/10分支直接命名为实际A/D横移入口。</p><p>用户确认A是左移，并补充本轮使用鼠标右键旋转视角。保留这项额外操作；本轮不能称为严格只按A。没有物理输入时刻、连续坐标或键盘钩子，短暂状态仍可能漏采。</p></section>
<section><h2>原始读数</h2><table><tr><th>项目</th><th>观察</th></tr><tr><td>日志</td><td>{len(rows)}条，{len(samples)}次去重采样，{duration:.3f}秒</td></tr><tr><td>动作／阶段</td><td>全部0／1</td></tr><tr><td>序号候选／目标生命指示</td><td>12不变／100不变；序号不是命中数</td></tr><tr><td>本地角色绑定</td><td>两份坐标快照进程、出生时间、模块、本地角色、实体和标识一致</td></tr><tr><td>坐标差</td><td>ΔX={delta['X']:.5f}，ΔY={delta['Y']:.5f}，ΔZ={delta['Z']:.5f}</td></tr><tr><td>水平净位移</td><td>{horizontal:.4f}坐标单位；不是路径长度或速度</td></tr><tr><td>停止</td><td>60秒到期，观察器正常结束；自动攻击执行器未接入</td></tr></table></section>
<section><h2>证据的对应关系</h2><svg viewBox="0 0 900 250" role="img" aria-label="用户操作、离散状态采样与前后坐标是三种不同证据"><g fill="#e5f3f1" stroke="#25867e"><rect x="20" y="25" width="260" height="80" rx="12"/><rect x="320" y="25" width="260" height="80" rx="12"/><rect x="620" y="25" width="260" height="80" rx="12"/></g><g font-size="19" text-anchor="middle" fill="#183344"><text x="150" y="58">用户反馈</text><text x="150" y="88">A左移＋右键转视角</text><text x="450" y="58">离散动作采样</text><text x="450" y="88">114次均为0／1</text><text x="750" y="58">前后坐标快照</text><text x="750" y="88">水平净位移{horizontal:.2f}</text><text x="450" y="160">缺少：同步输入时间与连续位置轨迹</text><text x="450" y="205">结论：动作值不能单独替代移动状态</text></g></svg><p>坐标仅前后两份，无法把具体位移与某次动作采样严格同步；不据此计算速度、不证明服务器认可，也不证明某静态分支从未执行。</p></section>
<section><h2>下一步</h2><ol><li>只读记录每轮同时采集坐标和动作字段，保存各自时间和身份校验，避免用前后两点替代连续轨迹。</li><li>固定视角分别做A、D和仅右键视角对照，操作开始与结束另行标记。</li><li>用REA继续追实际输入和位移消费者，再验证普通攻击、取消及停止边界。</li></ol><p>本轮新REA查询0、游戏写入0、自动输入0、游戏函数调用0。</p><p><a href="strafe-review.json">审阅数据与SHA256</a> · <a href="strafe-user-feedback.json">本轮用户反馈</a> · <a href="{html.escape(log.relative_to(ROOT).as_posix())}">原始JSONL</a> · <a href="移动与取消调用链REA分析.html">此前REA静态证据</a> · <a href="../aion-autocombat-20261021/实体与技能调用链进展.html">主报告</a></p></section></html>'''
(ROOT/'A键移动与动作值对照.html').write_text(doc, encoding='utf8')
main = ROOT.parent/'aion-autocombat-20261021/实体与技能调用链进展.html'
source = main.read_text(encoding='utf8')
begin, end = '<!-- STRAFE-20261025-BEGIN -->', '<!-- STRAFE-20261025-END -->'
section = f'''{begin}<section id="strafe-20261025"><h2>2026-10-25：A移动时动作值仍为0</h2><p>用户确认A左移，本轮另有鼠标右键转视角。115日志／114次去重采样59.913秒，GoalKind始终0、阶段1、序号候选12和生命指示100不变；同身份前后坐标水平净位移{horizontal:.4f}坐标单位。缺少同步输入时间与连续轨迹，不计算速度、不将静态7/8或9/10绑定为物理A/D入口。GoalKind不能单独判断实际移动；自动攻击执行器仍未接入。</p><p><a href="../aion-action-20261025/A键移动与动作值对照.html">图文对照与限制</a> · <a href="../aion-action-20261025/strafe-review.json">原始来源与审阅</a></p></section>{end}'''
if begin in source:
    source, count = re.subn(re.escape(begin)+'.*?'+re.escape(end), lambda _: section, source, count=1, flags=re.S)
    assert count == 1
else:
    anchor = '<!-- REA-CONTROL-20261025-BEGIN -->'
    if anchor not in source:
        anchor = '<!-- NORMAL-INPUT-20261025 -->'
    assert anchor in source
    backup = ROOT/'main-report-before-strafe.html'
    if not backup.exists(): shutil.copy2(main, backup)
    source = source.replace(anchor, section+anchor, 1)
main.write_text(source, encoding='utf8')
links=[]
for href in re.findall(r'href="([^"]+)"', doc):
    target = (ROOT / href.split('#')[0]).resolve()
    assert target.exists(), href
    links.append({'href':href, 'sha256':sha(target)})
backup = ROOT.parent/'aion-report-backup/aion-tw-20261019/strafe-20261025'
backup.mkdir(parents=True, exist_ok=True)
delivery = sources + [ROOT/'review_strafe.py', ROOT/'strafe-review.json', ROOT/'strafe-user-feedback.json', ROOT/'A键移动与动作值对照.html', ROOT/'main-report-before-strafe.html']
manifest=[]
for p in delivery + [main]:
    relative = p.relative_to(ROOT) if p.is_relative_to(ROOT) else Path('main-report')/p.name
    dest = backup/relative
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(p, dest)
    assert sha(p)==sha(dest)
    manifest.append({'file':relative.as_posix(),'sha256':sha(p),'bytes':p.stat().st_size})
save(ROOT/'strafe-delivery-verification.json', {'utc':datetime.now(timezone.utc).isoformat(),'links':links,'backup':str(backup),'manifest':manifest})
shutil.copy2(ROOT/'strafe-delivery-verification.json', backup/'strafe-delivery-verification.json')
print(json.dumps({'rows':len(rows),'samples':len(samples),'seconds':duration,'maxGap':review['capture']['maxSamplingGapSeconds'],'horizontalNetDisplacement':horizontal,'positionDelta':delta,'goals':goals,'phases':phases,'backupFiles':len(manifest),'links':len(links)}, ensure_ascii=False))
