"""Index REA evidence and independently audit selected original PE instructions."""
from pathlib import Path
import hashlib, html, importlib.util, json, shutil, struct

ROOT=Path(__file__).resolve().parent
LOCAL=ROOT.parent
spec=importlib.util.spec_from_file_location('pe_audit',LOCAL/'aion-autocombat-20261021/audit_evidence.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
pe=audit.PE(LOCAL/'aion-tw-20261019/samples/Game.dll')
digest=hashlib.sha256(pe.data).hexdigest()
assert digest=='b3043f0eaf225b3dc7ba320ac7671cc5b28cefbd637135943dc9e67c114ccae7'
checks=[]
def check(kind,rva,got,expected):
    checks.append({'kind':kind,'rva':hex(rva),'observed':got,'expected':expected,'passed':got==expected})
for rva,opcode,dest in [(0x165728,0xe8,0x148af0),(0x120f25,0xe8,0x8e1980),(0x120f31,0xe8,0x139b80),
        (0x120f4e,0xe9,0x15ce80),(0x121123,0xe8,0xb36000),(0x1211ac,0xe8,0x8898f0),
        (0x6ce37f,0xe8,0x8e0980),(0x6ce393,0xe9,0x13ba90),(0x148da7,0xe9,0x15ce80),
        (0x148dc7,0xe9,0x15ce80)]:
    raw=pe.at(rva,5)
    check('direct call / tail branch',rva,[raw[0],hex(rva+5+struct.unpack_from('<i',raw,1)[0])],[opcode,hex(dest)])
for rva,code in [(0x120f1f,'8b9190160000'),(0x120f60,'8b8f94160000'),
        (0x148b84,'8b8794160000'),(0x148ba7,'8b873c170000'),(0x148bb1,'898740170000'),
        (0x148bcf,'c7879416000006000000'),(0x1499c6,'c7879416000002000000'),
        (0x149c54,'c7879416000002000000'),(0x121105,'898794160000'),
        (0x121244,'c7879416000001000000'),(0x6ce389,'8bd3'),(0x6ce38b,'488bc8'),
        (0x12110b,'f30f1087e8160000')]:
    check('original object-field / argument instruction',rva,pe.at(rva,len(code)//2).hex(),code)
for rva in [0xecea20,0xedaa10]:
    check('input-table callback pointer',rva,hex(struct.unpack('<Q',pe.at(rva,8))[0]),'0x1806ce360')
for rva,value in [(0xecea28,0),(0xedaa18,1)]:
    check('input-table adjacent scalar (consumer interpretation unknown)',rva,struct.unpack('<Q',pe.at(rva,8))[0],value)
for rva,text in [(0xc406d0,'cancel'),(0xcad928,'cancel_command'),(0xc40e78,'SKILL_CANCEL'),(0xc68680,'turnleft')]:
    check('raw literal',rva,pe.at(rva,len(text)+1).decode('ascii'),text+'\0')
check('mode 9/10 state-test mask',0x8e1b33,pe.at(0x8e1b33,5).hex(),'a9fbffffff')

failed=[c for c in checks if not c['passed']]
if failed:
    (ROOT/'control-initial-byte-audit-failure.json').write_text(json.dumps(failed,indent=2),encoding='utf8')
    raise AssertionError(failed)

evidence=[];failures=[];raw_batches=[]
for folder in sorted(ROOT.glob('rea-action-*')):
    for file in sorted(folder.glob('*.evidence.json')):
        wrapper=json.loads(file.read_text(encoding='utf8'));data=wrapper['data']
        assert wrapper['ok'] and data['subject']['digest']['sha256']==digest
        evidence.append({'file':file.relative_to(ROOT).as_posix(),'sha256':hashlib.sha256(file.read_bytes()).hexdigest(),
            'id':data['evidence_id'],'operation':data['operation'],'parameters':data['parameters']})
    for file in sorted(folder.glob('batch-*.json')):
        batch=json.loads(file.read_text(encoding='utf8'));raw_batches.append(file.relative_to(ROOT).as_posix())
        for row in batch['results']:
            if row.get('isError') or row.get('error'):failures.append({'folder':folder.name,**row})

# Verify only the mask expression; it is not the complete actor or attack eligibility policy.
state_samples=list(range(256))+[0x7fffffff,0x80000000,0xfffffffa,0xfffffffe,0xffffffff]
assert all(((((s-1)&0xffffffff)&0xfffffffb)==0)==(s in {1,5}) for s in state_samples)
resources=[]
import xml.etree.ElementTree as ET
for relative in ['data/pc/pc/client_default_key.xml','data/skills/skills/client_skills.xml']:
    file=LOCAL/'aion-tw-20261019/resources'/relative;tree=ET.parse(file);selected=[]
    for item in tree.getroot():
        record={c.tag:c.text for c in item}
        if relative.endswith('client_default_key.xml') and record.get('class','').lower()=='ranger' and record.get('key_value')=='1':selected.append(record)
        if relative.endswith('client_skills.xml') and record.get('name','').lower()=='actionkey_execute':selected.append(record)
    resources.append({'path':str(file),'sha256':hashlib.sha256(file.read_bytes()).hexdigest(),'records':selected,
        'scope':'Auxiliary same-client resource evidence; default shortcut-slot data is not proof of current physical key binding.'})

results={'gameSha256':digest,'newSuccessfulReaQueries':len(evidence),'failedReaQueries':len(failures),
 'evidence':evidence,'failures':failures,'rawBatches':raw_batches,'originalPeChecks':checks,
 'orchestrationFailure':json.loads((ROOT/'driver-validation-failure.json').read_text(encoding='utf8')),
 'derivedMask':{'expression':'(((uint32)s - 1) & 0xFFFFFFFB) == 0','equivalentValues':[1,5],'checkedRepresentativeStates':len(state_samples),
     'limitation':'8E1980 includes additional action-dependent logic. State code names, complete attack eligibility and key mapping are unknown.'},
 'resources':resources,
 'observations':[
  '1652A0 case 2 dispatches to 148AF0. It reads phase C+1694 and separate action parameters; the transient runtime value 2 is not another name for the mode-1 attack branch.',
  '6CE360 obtains the local component and tail-branches to 13BA90; its scalar is forwarded in EDX and the 64-bit actor pointer in RCX. Decompiler casts are not a validated callable ABI.',
  '13BA90 can map mode 1 to mode 9 or 10; some mode 9/10 transitions return to 1 and set phase 6. It also has guards and other paths.',
  'Two raw table slots reference 6CE360 with adjacent scalars 0 and 1. Physical key names and the table consumer/argument meaning are not proven.',
  '120F10 checks 8E1980 and can tail-branch to 15CE80; its phase 1/4 updates, float-input vector path and shared movement consumer are observed.',
  'The 8E1980 mode 9/10 branch first restricts a client state field to 1 or 5; these numeric states are not given invented locomotion names.',
  'cancel_command resolves to 3C0A20 UI-command handling; plain cancel at 51E830 belongs to a UI callback. These strings do not establish a gameplay Esc cancel function.',
  'resolve_containing_procedure and procedure_info are not declared by this installed IDA provider; raw capability errors are preserved. Supported decompilation of interior addresses resolved containing starts instead.'
 ],
 'unknowns':[
  'Exact current A/D mapping and key 1 slot configuration, actual key timing, displacement and the origin of the brief goal 2.',
  'Gameplay Esc target-clearing handler, full action restoration and request cancellation semantics.',
  'Confirmed game execution thread, a supported task-scheduling point and safe function invocation ABI/lifetime.',
  'Authoritative server hits and HP; pending-transport zero and a request-sequence candidate cannot prove cessation.'
 ],
 'authority':{'gameWrites':0,'automaticInputs':0,'gameFunctionCalls':0,'databaseSaved':False,'databaseClosed':False,'autorunAdded':False}}
(ROOT/'control-rea-findings.json').write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding='utf8')

flow='''<svg viewBox="0 0 1050 260" role="img" aria-label="本地角色包装、动作转换、更新分派与移动条件"><g fill="#e0f2ee" stroke="#85bdb3"><rect x="15" y="25" width="300" height="90" rx="12"/><rect x="375" y="25" width="300" height="90" rx="12"/><rect x="735" y="25" width="300" height="90" rx="12"/><rect x="15" y="160" width="480" height="80" rx="12"/><rect x="555" y="160" width="480" height="80" rx="12"/></g><g fill="#1a3845" font-size="19" text-anchor="middle"><text x="165" y="60">6CE360：取得本地角色</text><text x="165" y="92">参数映射的物理键名未证实</text><text x="525" y="60">13BA90：动作转换</text><text x="525" y="92">1 ↔ 9 / 10，含条件与恢复</text><text x="885" y="60">1652A0：更新分派</text><text x="885" y="92">不是快捷键直接调用攻击</text><text x="255" y="192">120F10：资格检查、阶段、运动向量</text><text x="255" y="222">失败路径可转15CE80；不等于无条件取消</text><text x="795" y="192">动作仍为9/10时才进入144F10</text><text x="795" y="222">144F10 → 16D600，实际执行线程未知</text><text x="345" y="78">→</text><text x="705" y="78">→</text><text x="525" y="210">→</text></g></svg>'''
document=f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>移动与取消调用链 · REA证据</title><style>body{{font:17px/1.85 system-ui,"Microsoft YaHei";max-width:1120px;margin:30px auto;padding:20px;background:#edf3f6;color:#193544}}section{{padding:23px;border-radius:14px;background:#fff;margin:22px 0}}svg{{max-width:100%;height:auto}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d6e2e7;padding:10px;text-align:left}}code{{overflow-wrap:anywhere}}.note{{background:#fff1d9;border-left:5px solid #d69c39;padding:16px}}</style><h1>移动、动作2与取消路径：REA证据续查</h1><p>2026-10-25 · REA CLI/MCP → IDA 8.3 · Python 3.11.7 · 固定版本离线数据库</p><section><h2>新获得的代码证据</h2><p>{len(evidence)}项新REA查询成功；{len(failures)}项不支持操作保留原始错误。{len(checks)}项原始PE字节、相对跳转和静态数据核对通过；另保存一次作业文件名校验失败与修正。不是整个函数族已审计完毕。</p>{flow}<p class="note">两次实测分别支持正常攻击活动和Esc后的目标清空/观察停止；没有证明可从任意线程直接调用上述函数。自动攻击执行器仍未接入。</p></section><section><h2>动作值不是一个“正在攻击”开关</h2><table><tr><th>观察/路径</th><th>证据</th><th>限制</th></tr><tr><td>短暂动作2</td><td>1652A0 case2 →148AF0，独立消费1694阶段与其他参数</td><td>不直接命名为普攻、射箭或某个技能</td></tr><tr><td>动作1与9/10</td><td>13BA90可转换；1652A0经120F10后有条件进入144F10</td><td>物理A/D键到此路径尚未闭合；实测未采到9/10</td></tr><tr><td>动作0</td><td>Esc试验清空目标时观察到0；后续另选目标也可处于0</td><td>不能单独证明所有请求已经取消或服务器停手</td></tr></table></section><section><h2>移动路径及原型边界</h2><p>6CE360的指令把32位输入标量送入EDX，把角色64位指针送入RCX，再尾跳13BA90。不能把反编译中的<code>(_DWORD)this</code>直接抄作可调用函数签名。两个原始表项引用这个包装函数，邻接标量为0与1；仍待追表消费者与物理键名。</p><p>120F10内部调用B36000时，指令先从C+16E8读取浮点数、乘以系数，再经XMM0传入；反编译伪代码漏掉了B36000的这一浮点输入，因此不能直接照抄该辅助函数的伪代码原型。8E1980的9/10分支先检查状态码1或5；这个有限数字集合不等于已证明“允许移动射击”。</p></section><section><h2>取消字符串的排除结果</h2><p><code>cancel_command</code>落在3C0A20界面命令处理，普通<code>cancel</code>在51E830是界面回调；<code>escape</code>搜索命中的是字符串解析器转义错误。这些命中没有建立游戏Esc清空目标的处理函数，不能拿一个叫cancel的地址就作为通用停手入口。</p><p>已确认15CE80存在动作恢复路径；这次又看到移动资格失败可尾跳到它，仍不能把它视作无条件取消或排队清空保证。</p></section><section><h2>资源是对照证据</h2><p>同客户端解码资源中，弓星默认快捷栏1配置为ACTIONKEY_EXECUTE，对应技能资源50006。它只说明默认快捷栏数据，不证明当前自定义物理按键，也不证明直接对应某个游戏函数。</p></section><section><h2>后续实验与尚未完成的部分</h2><p>下一轮先只A/D横移、不按1，明确是否出现动作7/8及位置变化；之后再分别测静止一次攻击、横移一次攻击、停止移动和Esc，记录实际输入与状态的时间关系。当前500ms生命观察可能漏掉短暂状态，且目标清空后会结束，需保留这些测量限制。</p><p>还缺完整的Esc取消消费者、排队/恢复语义、游戏执行线程和实际停手验证。不会因找到包装地址就宣称自动打怪可用。</p><p><a href="control-rea-findings.json">完整REA来源、原始字节核对、失败与未知项</a> · <a href="正常输入与停止条件对照.html">两轮实测图文报告</a> · <a href="../aion-autocombat-20261021/实体与技能调用链进展.html">主报告</a></p></section></html>'''
(ROOT/'移动与取消调用链REA分析.html').write_text(document,encoding='utf8')
main=LOCAL/'aion-autocombat-20261021/实体与技能调用链进展.html';source=main.read_text(encoding='utf8')
begin='<!-- REA-CONTROL-20261025-BEGIN -->';end='<!-- REA-CONTROL-20261025-END -->'
section=f'''{begin}<section id="rea-control-20261025"><h2>2026-10-25：REA移动与取消路径续查</h2><p>本轮{len(evidence)}份新REA Evidence、{len(checks)}项原始PE核对；另{len(failures)}项不支持操作和一次文件名校验错误保留。已追到本地角色包装6CE360→13BA90转换1/9/10、更新分派1652A0→120F10与条件普攻；动作2独立进入148AF0。物理A/D、Esc处理、执行线程仍未闭合，不将界面cancel字符串当作停手入口。</p><p><a href="../aion-action-20261025/移动与取消调用链REA分析.html">图文分析</a> · <a href="../aion-action-20261025/control-rea-findings.json">Evidence、原PE核对及未知项</a></p><p>用户补确认取消后又选怪或按1，后续序号11属于额外活动；本轮没有游戏写入、自动输入或函数调用。</p></section>{end}'''
if begin in source:
    a=source.index(begin);b=source.index(end,a)+len(end);source=source[:a]+section+source[b:]
else:
    marker='<!-- NORMAL-INPUT-20261025 -->'
    if marker not in source:raise RuntimeError('Main report marker missing; preserving file.')
    shutil.copy2(main,ROOT/'main-report-before-rea-control.html');source=source.replace(marker,section+marker,1)
main.write_text(source,encoding='utf8')
print(json.dumps({'successfulReaQueries':len(evidence),'failedReaQueries':len(failures),'originalPeChecks':len(checks),'representativeMaskChecks':len(state_samples),'newReport':str(ROOT/'移动与取消调用链REA分析.html')},ensure_ascii=False))
