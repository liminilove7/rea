"""Package metadata and reports from existing verification files; never contacts a game."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import html
import json
import re
import shutil

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT/'runtime-motion'
SOURCE = ROOT.parents[1]/'aion-imgui-lab-20261020/source/research/aion-tw-2026-10-20'
def read(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p, value): p.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf8')

checks=[]
for p in sorted((RUNTIME/'verification').glob('controller*.json')):
    data=read(p); assert data['allPassed']
    checks.append({'file':p.relative_to(RUNTIME).as_posix(),'checks':len(data['checks']),'sha256':sha(p)})
renders=[]
for p in sorted((RUNTIME/'verification').glob('*/render-verification.json')):
    data=read(p); assert data['allPassed']
    renders.append({'file':p.relative_to(RUNTIME).as_posix(),'checks':len(data['checks']),'sha256':sha(p)})
preflight=read(ROOT/'live-motion-preflight.json')['Value']
assert preflight['LocalMotion']['CoordinatesAvailable'] and preflight['LocalMotion']['BindingMatched']
log=next((ROOT/'live-journal').glob('*.jsonl'))
rows=[json.loads(line) for line in log.read_text(encoding='utf8').splitlines() if line.strip()]
unique={r['captureSequence']:r for r in rows}
for row in rows:
    assert row['schemaVersion']==2 and row['gameWrites']==row['automaticInputs']==0
    s=row['observation']['Value']; m=s['LocalMotion']; a=s['LocalAction']
    assert m['BindingMatched'] and m['CoordinatesAvailable'] and s['IdentityMatched']
    assert m['BeforeAction']['Window']['EndedTicks']<=a['Window']['StartedTicks']
    assert a['Window']['EndedTicks']<=m['AfterAction']['Window']['StartedTicks']
assert rows[-1]['kind']=='stop' and rows[-1]['stop']['StopRequired']
assert rows[-1]['captureSequence']==rows[-2]['captureSequence']
sources=[]
for folder in ('modifier-imgui','modifier'):
    for p in sorted((SOURCE/folder).iterdir()):
        if p.is_file() and p.suffix in ('.cs','.csproj','.json','.html','.txt','.ps1','.cmd'):
            dest=ROOT/'source'/folder/p.name; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,dest)
            sources.append({'file':dest.relative_to(ROOT).as_posix(),'sha256':sha(dest)})
# Supply documentation assets already present in the previous immutable runtime; keep fresh test outputs.
previous=ROOT.parents[1]/'aion-action-20261024/runtime-action'
for relative in ('action-analysis.html','screenshots/target-health.png','verification/capture-replay.json','evidence/live-target.json'):
    old=previous/relative; dest=RUNTIME/relative
    if old.exists() and not dest.exists():
        dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(old,dest)
result={
 'createdUtc':datetime.now(timezone.utc).isoformat(),
 'scope':'Auxiliary C# read-only observer based on saved REA field/layout evidence; no new REA query.',
 'programChecks':sum(x['checks'] for x in checks),'renderChecks':sum(x['checks'] for x in renders),
 'checks':checks,'renders':renders,'sourceFiles':sources,
 'assemblySHA256':sha(RUNTIME/'SpeedLab.dll'),'apphostSHA256':sha(RUNTIME/'SpeedLab.exe'),
 'live':{'preflight':'live-motion-preflight.json','preflightSHA256':sha(ROOT/'live-motion-preflight.json'),
         'journal':log.relative_to(ROOT).as_posix(),'journalSHA256':sha(log),'records':len(rows),
         'uniqueCaptures':len(unique),'localMotionWindowsMilliseconds':[r['observation']['Value']['LocalMotion']['Window']['DurationMilliseconds'] for r in unique.values()],
         'note':'Unscripted three-second read-only journal/preflight verification; user movement inputs were not requested or recorded. This is not a controlled A/D gameplay trial.',
         'allIdentityAndCoordinateReadingsAvailable':True,'observerStopped':True},
 'initialFailure':'A fixture caught a manually entered 31-byte getter-read length against a 32-byte signature. Fixed by deriving length from the signature; original failure kept in verification/initial-getter-width-failure.txt.',
 'limitations':['Sequential coordinate/action reads are bounded by timestamps, not atomic.',
               'No physical input capture; wall-clock timestamps are not keypress timestamps.',
               'Approximate 500ms polling can miss short states; no authoritative server speed/hit/stop claim.',
               'Target clearing still ends the health observer; continued post-clear tracking is not implemented.',
               'A/D and view-only controlled trials, movement entry and attack cancellation remain pending.'],
 'gameWrites':0,'automaticInputs':0,'gameFunctionCalls':0,'newReaQueries':0,
 'costs':'Per-read monotonic windows are recorded. Full task CPU, peak family memory and model tokens were not measured.'
}
save(ROOT/'implementation-verification.json',result)
report=f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>坐标与动作同轮采集实现</title><style>body{{font:17px/1.8 system-ui,"Microsoft YaHei";max-width:1080px;margin:24px auto;padding:20px;background:#edf3f6;color:#183344}}section{{padding:24px;background:white;margin:20px 0;border-radius:14px}}table{{width:100%;border-collapse:collapse}}td,th{{border:1px solid #d4e1e6;padding:10px;text-align:left}}code{{overflow-wrap:anywhere}}svg{{width:100%;height:auto}}.note{{background:#fff3dc;border-left:5px solid #d89a36;padding:16px}}</style>
<h1>坐标与动作同轮采集 · 2026-10-25</h1><p>可运行新版：<a href="runtime-motion/SpeedLab.exe">SpeedLab.exe</a> · <a href="runtime-motion/start.cmd">正常启动</a> · <a href="runtime-motion/architecture.html#motion-observation">工具图文说明</a></p>
<section><h2>实际改动</h2><p>A左移时动作值0的结果，说明动作状态不能单独代表移动。本增量在每次目标生命采样中加入本地坐标和身份读取，与动作字段处于同轮，分别记录读取起止时间。</p><svg viewBox="0 0 1000 180" role="img" aria-label="本地身份、坐标、动作、坐标、身份的读取顺序"><g fill="#e0f5ef" stroke="#85bcb9"><rect x="10" y="25" width="180" height="80" rx="10"/><rect x="210" y="25" width="180" height="80" rx="10"/><rect x="410" y="25" width="180" height="80" rx="10"/><rect x="610" y="25" width="180" height="80" rx="10"/><rect x="810" y="25" width="180" height="80" rx="10"/></g><g fill="#193347" font-size="21" text-anchor="middle"><text x="100" y="72">身份①</text><text x="300" y="72">坐标①</text><text x="500" y="72">动作两读</text><text x="700" y="72">坐标②</text><text x="900" y="72">身份②</text><text x="500" y="151">独立UTC窗口＋Stopwatch单调时钟，原始字节与错误都保留</text></g></svg>
<p class="note">坐标两次不同属于可用观察，不强制当作不稳定。坐标未知不会抹掉已知生命/动作；对象身份改变会停止。读数仍是顺序采样，不是原子快照；不把客户端坐标变化直接当作服务器认可速度。</p><table><tr><th>文件</th><th>职责</th></tr><tr><td>MotionObservation.cs</td><td>独立时间窗口、XYZ属性、原始字节、前后身份、布局验证</td></tr><tr><td>ActionObservation.cs</td><td>动作字段两读的实际起止时间</td></tr><tr><td>TargetHealth.cs</td><td>同轮组合、跨样本本地对象ID绑定、JSONL版本2与采样序号</td></tr><tr><td>Desktop.cs</td><td>新增“本地坐标 / 同轮动作时间”展开区；旧命令行继续可用</td></tr></table></section>
<section><h2>验证到哪里</h2><p>{result['programChecks']}项程序检查＋{result['renderChecks']}项实际ImGui离线渲染/交互检查通过，其中12项为本次新边界。包括动作0但坐标变化、非有限坐标、缺失字段、对象地址复用、跨样本ID改变、动作读取失败保留坐标，以及JSON坐标不被序列化为空对象。</p><p>打包后只读预检读取当前游戏角色ID638928480、坐标(941.20087,1697.1451,259.8464)、动作0，绑定一致。另完成3秒只读日志，{len(rows)}条／{len(unique)}次采样，坐标/动作时间顺序和原始字节均通过回读，观察器正常停止。</p><p>现场验证没有要求用户执行A/D，不能称为新的移动或攻击效果实测。原先32字节指令校验读取长度误填31，被首轮夹具检查发现并修正；失败记录保留，不隐去。</p><p><a href="implementation-verification.json">检查摘要、构建与源文件SHA256</a> · <a href="runtime-motion/verification/controller.json.motion.json">12项新检查</a> · <a href="live-motion-preflight.json">打包后现场只读预检</a> · <a href="{html.escape(log.relative_to(ROOT).as_posix())}">3秒原始JSONL</a></p></section>
<section><h2>下一轮怎么操作</h2><ol><li>原武器和装备不变，不开启速度锁定，手动选中普通怪物后先停止移动/攻击。</li><li>收到开始通知后固定视角，仅按住A约5秒，松开并站定；不按1或Esc、不转视角。</li><li>另起两段D-only和站定右键转视角；不要将三段混为同一轮。</li><li>分析连续坐标、动作状态和用户实际反馈后，再做普通攻击/移动攻击/Esc取消的分离对照。</li></ol><p>工具约500ms采样、最长60秒；目标清空/变化会结束本观察器。没有实现键盘监听或持续追踪清空后的角色，也没有接入自动攻击。</p><p>本轮新REA查询0，游戏写入0，自动输入0，游戏函数调用0。原runtime-action包未覆盖；本次尚未上传GitHub。</p></section></html>'''
(ROOT/'坐标与动作采集实现报告.html').write_text(report,encoding='utf8')
main=ROOT.parents[1]/'aion-autocombat-20261021/实体与技能调用链进展.html'
source=main.read_text(encoding='utf8'); begin='<!-- MOTION-IMPLEMENTATION-20261025-BEGIN -->'; end='<!-- MOTION-IMPLEMENTATION-20261025-END -->'
section=f'''{begin}<section id="motion-implementation-20261025"><h2>2026-10-25：坐标与动作同轮只读采集已实现</h2><p>每轮读取本地身份→坐标→动作两读→坐标→身份，并保存UTC窗口、单调时钟、XYZ和原始字节。坐标变化不当作失败；本地对象ID跨轮改变停止。JSONL版本2有采样序号，可识别stop重复快照。165程序检查＋10实际ImGui离线检查通过，12项新边界；打包后现场预检和3秒只读日志通过。现场未要求A/D输入，不能称新移动/攻击效果验证。</p><p><a href="../aion-action-20261025/motion-implementation/坐标与动作采集实现报告.html">实现图文报告</a> · <a href="../aion-action-20261025/motion-implementation/runtime-motion/SpeedLab.exe">独立新版工具</a> · <a href="../aion-action-20261025/motion-implementation/implementation-verification.json">验证与源文件身份</a></p><p>无新REA查询/游戏写入/自动输入/游戏调用；自动攻击执行器尚未接入。下一步固定视角做A、D、仅右键视角三段对照。</p></section>{end}'''
if begin in source:
    source,count=re.subn(re.escape(begin)+'.*?'+re.escape(end),lambda _:section,source,count=1,flags=re.S); assert count==1
else:
    anchor='<!-- STRAFE-20261025-BEGIN -->'; assert anchor in source
    backup=ROOT/'main-report-before-motion.html'
    if not backup.exists(): shutil.copy2(main,backup)
    source=source.replace(anchor,section+anchor,1)
main.write_text(source,encoding='utf8')
links=[]
for href in re.findall(r'href="([^"]+)"',report):
    p=(ROOT/href.split('#')[0]).resolve(); assert p.exists(),href
    links.append({'href':href,'sha256':sha(p)})
save(ROOT/'report-links.json',links)
# Add only the exact new executable path to the user's manual cleanup inventory.
inventory=ROOT.parents[1]/'close-tool-processes.json'; inv=read(inventory)
exe=str(RUNTIME/'SpeedLab.exe')
if exe.lower() not in {p.lower() for p in inv['executables']}:
    prior=ROOT/'close-tool-processes.before.json'
    if not prior.exists(): shutil.copy2(inventory,prior)
    inv['executables'].append(exe); inv['updated']=datetime.now(timezone.utc).isoformat(); save(inventory,inv)
backup=ROOT.parents[1]/'aion-report-backup/aion-tw-20261019/motion-implementation-20261025'
files=[p for p in ROOT.rglob('*') if p.is_file()]
manifest=[]
for p in files+[main]:
    relative=p.relative_to(ROOT) if p.is_relative_to(ROOT) else Path('main-report')/p.name
    dest=backup/relative; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,dest)
    assert sha(p)==sha(dest)
    manifest.append({'file':relative.as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
save(ROOT/'backup-verification.json',{'backup':str(backup),'files':manifest,'totalBytes':sum(x['bytes'] for x in manifest)})
shutil.copy2(ROOT/'backup-verification.json',backup/'backup-verification.json')
print(json.dumps({'programChecks':result['programChecks'],'renderChecks':result['renderChecks'],'liveRows':len(rows),'liveCaptures':len(unique),'assemblySHA256':result['assemblySHA256'],'links':len(links),'backupFiles':len(manifest)},ensure_ascii=False))
