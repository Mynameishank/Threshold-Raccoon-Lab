"""Local research GUI for the user's Threshold Raccoon V9/V10 lab.
Copy to ~/AdvancedCrypto/gui/threshold_raccoon_lab.py.
"""
from pathlib import Path
from datetime import datetime
import os
import re
import subprocess
import tempfile
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT / 'ec24-thrc'
XTEST = REPO / 'xtest'
SAMEKEY = REPO / 'lab' / 'xtest_samekey'
ANALYSIS = ROOT / 'analysis'
RESULTS = ROOT / 'results' / 'gui'

STAGES = ('combine', 'pre', 'decode', 'post')
STAGE_NAMES = {'combine':'Combine 合併', 'pre':'編碼前驗章', 'decode':'簽章解碼', 'post':'解碼後驗章'}
NEG_NAMES = {'message':'修改訊息', 'signature':'修改簽章', 'truncated':'截斷簽章', 'short':'過短簽章'}
TIMINGS = {'thrc_keygen':'KeyGen', 'thrc_sign_1':'Round 1', 'thrc_sign_2':'Round 2', 'thrc_sign_3':'Round 3', 'thrc_combine':'Combine', 'thrc_verify':'Verify'}


def clean_log(text):
    return '\n'.join(line for line in text.splitlines() if not re.match(r'^\s*seed\s*=', line, re.I))


def execute(binary, args, env_extra=None, label='test'):
    if not binary.is_file():
        return {'code':None, 'text':f'找不到執行檔：{binary}', 'path':None}
    env = {k:v for k,v in os.environ.items() if not k.startswith('THRC_LAB_')}
    env.update(env_extra or {})
    try:
        p = subprocess.run([str(binary), *map(str,args)], cwd=REPO,
                           env=env, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=180)
        text = clean_log(p.stdout + '\n' + p.stderr)
        code = p.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        text = f'執行失敗或逾時：{type(exc).__name__}'
        code = None
    RESULTS.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=RESULTS,
                                     prefix=label+'_', suffix='.txt', delete=False) as f:
        f.write(text + f'\nEXIT code={code}\n')
        path = f.name
    return {'code':code, 'text':text, 'path':path}


def parse_sign(r):
    text = r['text']
    lines = set(text.splitlines())
    diag = {}
    for stage in STAGES:
        m = re.search(rf'^DIAG {stage}=(PASS|FAIL|SKIP)$', text, re.M)
        diag[stage] = m.group(1) if m else 'MISSING'
    neg = {}
    for name in NEG_NAMES:
        m = re.search(rf'^NEG {name}=(PASS|FAIL)$', text, re.M)
        neg[name] = m.group(1) if m else 'MISSING'
    ok = (r['code'] == 0 and 'Verify OK.' in lines and
          all(v == 'PASS' for v in diag.values()) and
          not any(line.startswith('FAIL:') for line in lines))
    times = []
    for name, divisor, ms, cycles in re.findall(
        r'^\[CLK\]\s+(\w+)\((\d+)\)\s+([\d.]+)\s+ms\s+([\d.]+)\s+Mcyc',text,re.M):
        if name in TIMINGS:
            times.append({'階段':TIMINGS[name], '程式回報 ms':float(ms), 'Mcyc':float(cycles), '計時除數':int(divisor)})
    sizes = {}
    for label in ('vk','sk','sig'):
        m = re.search(rf'^\[SIZ\]\s+\|{label}\|\s*=\s*(\d+)', text, re.M)
        if m: sizes[label] = int(m.group(1))
    m = re.search(r'^\[SIZ\]\s+\|ctrb\|/T\s*=\s*\d+\s*\+\s*\d+\s*\+\s*\d+\s*=\s*(\d+)',text,re.M)
    if m: sizes['comm'] = int(m.group(1))
    return ok,diag,neg,times,sizes


def show_log(r):
    if r['path']:
        st.caption('本機紀錄：' + r['path'])
    st.caption(f"程式退出碼：{r['code']}")
    with st.expander('查看實際終端機輸出（已移除測試亂數種子）'):
        st.code(r['text'], language='text')


def show_sign(r):
    ok, diag, neg, times, sizes = parse_sign(r)
    st.caption(f"本次輸入：{r.get('signers','—')}；訊息長度 {r.get('message_bytes','—')} bytes")
    if ok:
        st.success('完整簽章流程與驗章成功（實際 C 程式輸出）')
    else:
        st.error('完整流程未通過，請檢查各階段與終端機紀錄。')
    if ok and any(v != 'PASS' for v in neg.values()):
        st.warning('正常簽章成功，但至少一項負向測試失敗或缺少紀錄。')
    a,b,c = st.columns(3)
    a.metric('公鑰大小', f"{sizes['vk']:,} B" if 'vk' in sizes else '—')
    b.metric('有效簽章大小', f"{sizes['sig']:,} B" if ok and 'sig' in sizes else '—')
    c.metric('每位簽章者貢獻量', f"{sizes['comm']:,} B" if 'comm' in sizes else '—')
    st.table(pd.DataFrame([{'檢查點':STAGE_NAMES[k], '結果':v} for k,v in diag.items()]))
    if times:
        st.dataframe(pd.DataFrame(times), hide_index=True)
        st.caption('沿用原測試程式的計時及除數，含診斷版本的額外負擔；不是實際網路端到端延遲。')
    st.table(pd.DataFrame([{'負向測試':NEG_NAMES[k], '結果（PASS 表示正確拒絕）':v} for k,v in neg.items()]))
    show_log(r)


def samekey_summary(r):
    text = r['text']
    groups = re.findall(r'^GROUP (A\+B\+C|A\+B|A\+C|B\+C): (\d+)/10 PASS$',text,re.M)
    total = re.search(r'^Total tests: (\d+)$', text,re.M)
    passed = re.search(r'^PASS: (\d+)$',text,re.M)
    failed = re.search(r'^FAIL: (\d+)$',text,re.M)
    key = re.search(r'^Public key fingerprint: ([0-9a-fA-F]+)$',text,re.M)
    one = 'Main signing keys generated: 1' in text.splitlines()
    neg_rows = re.findall(r'^NEG message=(PASS|FAIL) signature=(PASS|FAIL) wrong_key=(PASS|FAIL)$',text,re.M)
    ok = (r['code']==0 and one and total is not None and passed is not None and failed is not None and
          (total.group(1),passed.group(1),failed.group(1)) == ('40','40','0') and
          sorted(groups)==sorted([(g,'10') for g in ('A+B','A+C','B+C','A+B+C')]) and
          len(neg_rows)==40 and all(row==('PASS','PASS','PASS') for row in neg_rows))
    return ok,groups,key,neg_rows


def main():
    st.set_page_config(page_title='Threshold Raccoon Lab', layout='wide')
    st.title('Threshold Raccoon Lab')
    st.caption('後量子門檻簽章研究原型 · 本機實驗 · 2-of-3 · 128-bit 目標參數')
    st.sidebar.header('本機執行環境')
    st.sidebar.write('V9：' + ('已找到 xtest' if XTEST.is_file() else '找不到 xtest'))
    st.sidebar.write('V10：' + ('已找到 xtest_samekey' if SAMEKEY.is_file() else '找不到 xtest_samekey'))
    st.sidebar.write('實驗圖表：' + ('已找到 analysis' if ANALYSIS.is_dir() else '找不到 analysis'))
    st.sidebar.caption('此介面不是正式錢包。不得輸入真實私鑰或交易資料。')
    tabs = st.tabs(['研究成果','門檻簽章','正確性與負向測試','效能圖表'])
    with tabs[0]:
        st.subheader('研究架構')
        st.write('可信 Dealer 生成一把公鑰與三份秘密分片。合法參與者依序執行承諾、揭露與認證、遮罩回應、合併及驗章。')
        st.code('KeyGen → Round 1 → Round 2 → Round 3 → Combine → Verify',language='text')
        st.subheader('既有實驗資料')
        f=ANALYSIS/'success_rates.csv'
        if f.is_file():
            rates=pd.read_csv(f)
            if {'version','tests','passed'}.issubset(rates.columns):
                totals=rates.groupby('version')[['tests','passed']].sum()
                cols=st.columns(2)
                for col,(version,row) in zip(cols,totals.iterrows()):
                    n=int(row['tests']); p=int(row['passed'])
                    col.metric(str(version),f'{100*p/n:.2f}%' if n else '—',f'{p}/{n} 次')
            st.dataframe(rates,hide_index=True)
        else:
            st.info('尚未找到成功率 CSV。')
        st.subheader('個人技術改善')
        st.write('1. 解碼器位元組邊界修正。\n\n2. Round 3 模數正規化。\n\n3. Combine Fail-fast 與自動化配對、負向測試。')
        st.caption('各批樣本的功能測試不能取代密碼學安全性證明。')
    with tabs[1]:
        st.subheader('自訂參與者與訊息')
        selected=st.multiselect('選擇參與者（至少兩位）',['A','B','C'],default=['A','B'])
        msg=st.text_area('待簽署的測試訊息','Threshold Raccoon demo transaction',max_chars=2000)
        if len(selected)<2:
            st.warning('未達 2-of-3 門檻；此頁不會啟動簽章。可到負向測試頁驗證底層 CLI 的輸入拒絕。')
        if st.button('執行實際門檻簽章',disabled=len(selected)<2 or not msg or not XTEST.is_file() or '\x00' in msg):
            ids=sorted('ABC'.index(x)+1 for x in selected)
            with st.spinner('執行 C 簽章程式…'):
                result=execute(XTEST,[len(ids),2,3],{'THRC_LAB_ACT':','.join(map(str,ids)),'THRC_LAB_MSG':msg},'sign')
            result['signers']='+'.join('ABC'[i-1] for i in ids)
            result['message_bytes']=len(msg.encode('utf-8'))
            st.session_state['sign_result']=result
        st.caption('V9 每次執行都重新生成測試金鑰；若要驗證同一組金鑰的多次簽章，請使用下一頁。')
        if 'sign_result' in st.session_state:
            show_sign(st.session_state['sign_result'])
    with tabs[2]:
        st.subheader('同一組金鑰的多次簽章（V10）')
        st.write('以同一把公鑰測試 A+B、A+C、B+C、A+B+C，各 10 次。額外生成另一組測試金鑰用於錯誤公鑰驗章。')
        if st.button('執行 40 次同金鑰測試',disabled=not SAMEKEY.is_file()):
            with st.spinner('執行 V10 與三種負向驗章測試…'):
                st.session_state['samekey_result']=execute(SAMEKEY,['Threshold Raccoon same-key demo'],label='samekey')
        if 'samekey_result' in st.session_state:
            r=st.session_state['samekey_result']; ok,groups,key,neg_rows=samekey_summary(r)
            if ok: st.success('40 次簽章與 120 次負向驗章測試全部通過。')
            else: st.error('測試未完全通過或輸出不完整。')
            if key: st.code('公鑰指紋：'+key.group(1),language='text')
            if groups: st.table(pd.DataFrame([{'參與者':g,'成功次數':n+'/10'} for g,n in groups]))
            st.write('已記錄負向測試：',len(neg_rows)*3,'次；正確拒絕：',sum(v=='PASS' for row in neg_rows for v in row),'次')
            show_log(r)
        st.divider()
        st.subheader('不合法的簽章者組合（CLI 輸入檢查）')
        if st.button('執行三項門檻及輸入檢查',disabled=not XTEST.is_file()):
            rows=[]; logs=[]
            for name,ids,n in [('只有 A','1',1),('重複 A','1,1',2),('不存在的 D','1,4',2)]:
                r=execute(XTEST,[n,2,3],{'THRC_LAB_ACT':ids,'THRC_LAB_MSG':'Input validation demo'},'invalid')
                rejected=(r['code'] in (1,2) and 'Verify OK.' not in r['text'].splitlines() and
                          (bool(re.search(r'LAB invalid signer list|usage:|invalid|threshold',r['text'],re.I)) or
                           (n==1 and 'DIAG combine=PASS' not in r['text'].splitlines())))
                rows.append({'案例':name,'退出碼':r['code'],'結果':'已拒絕' if rejected else '未確認／異常'})
                logs.append(r)
            st.session_state['invalid_results']=(rows,logs)
        if 'invalid_results' in st.session_state:
            rows,logs=st.session_state['invalid_results']; st.table(pd.DataFrame(rows))
            for r in logs: show_log(r)
        st.caption('CLI 的門檻檢查不等同於對偽造簽章能力的安全性證明。')
    with tabs[3]:
        st.subheader('已產出的實測圖表')
        charts=[('01_success_rate.png','完整流程成功率'),('02_round_performance.png','各輪簽章耗時'),('03_round_distribution.png','各輪耗時分布'),('04_combine_verify.png','合併與驗章'),('05_signature_size.png','簽章大小分布'),('06_communication.png','每位簽章者貢獻量')]
        st.caption('讀取 V11 既有的實驗資料；診斷版本計時僅作初步分析，不視為純運算效能基準。')
        for i in range(0,len(charts),2):
            cols=st.columns(2)
            for col,(name,label) in zip(cols,charts[i:i+2]):
                with col:
                    st.markdown('**'+label+'**')
                    p=ANALYSIS/name
                    if p.is_file(): st.image(str(p))
                    else: st.info('缺少 '+name)
        for name in ('all_results.csv','performance_summary.csv','success_rates.csv'):
            p=ANALYSIS/name
            if p.is_file(): st.download_button('下載 '+name,data=p.read_bytes(),file_name=name,mime='text/csv')
    st.caption('研究用途：單一主機內模擬多方，不提供真正的網路節點隔離、資產管理或生產環境安全保證。')

if __name__=='__main__':
    main()
