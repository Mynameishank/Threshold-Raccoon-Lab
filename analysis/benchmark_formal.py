#!/usr/bin/env python3
"""Build two isolated Threshold Raccoon benchmark variants and record results.
Run from WSL Ubuntu with Python 3. No external Python packages required.
The original test harness is used for both variants, solely for benchmarking.
"""
import csv
import hashlib
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT / 'ec24-thrc'
BACKUP = ROOT / 'backup' / 'v8_final'
CONFIGS = [(2,2,3), (3,2,3), (4,4,4), (16,16,16), (64,64,64)]
VARIANTS = ('Original', 'Fixed')
RUNS = 30
WARMUP = 3
STAGES = {'thrc_keygen':'KeyGen', 'thrc_sign_1':'Round1', 'thrc_sign_2':'Round2',
          'thrc_sign_3':'Round3', 'thrc_combine':'Combine', 'thrc_verify':'Verify'}
CLK = re.compile(r'^\[CLK\]\s+(\w+)\((\d+)\)\s+([\d.]+)\s+ms\s+([\d.]+)\s+Mcyc\s*$', re.M)
SIZE = re.compile(r'^\[SIZ\]\s+\|(vk|sk|sig)\|\s*=\s*(\d+)\s*$', re.M)
CTR = re.compile(r'^\[SIZ\]\s+\|ctrb\|/T\s*=\s*(\d+)\s*\+\s*(\d+)\s*\+\s*(\d+)\s*=\s*(\d+)\s*$', re.M)
DECODE = re.compile(r'^thrc_decode_sig:\s*(\d+)\s*\((\d+)\)\s*$', re.M)
ENV = {k:v for k,v in os.environ.items() if not k.startswith('THRC_LAB_')}
ENV['LC_ALL'] = 'C'


def parse(text, rc):
    lines = text.splitlines()
    result = {'exit_code':rc, 'verify_reported':int('Verify OK.' in lines),
              'combine_failed':int('FAIL: thrc_combine()' in lines)}
    for fn, divisor, ms, mcyc in CLK.findall(text):
        if fn in STAGES:
            stage = STAGES[fn]
            result.update({stage+'_ms':float(ms), stage+'_Mcyc':float(mcyc),
                           stage+'_divisor':int(divisor)})
    for label, n in SIZE.findall(text):
        result[{'vk':'public_key_bytes','sk':'secret_total_bytes','sig':'signature_bytes'}[label]] = int(n)
    ctr = CTR.search(text)
    if ctr:
        result.update(dict(zip(('r1_bytes_per_signer','r2_bytes_per_signer','r3_bytes_per_signer','contribution_bytes_per_signer'),map(int,ctr.groups()))))
    dec = DECODE.search(text)
    result['decode_ok'] = int(bool(dec and int(dec[1]) == int(dec[2]) and int(dec[1]) > 0))
    result['success'] = int(rc == 0 and result['verify_reported'] and result['decode_ok'] and
                            not any(x.startswith('FAIL:') for x in lines))
    result['timing_complete'] = int(all(stage+'_ms' in result for stage in STAGES.values()))
    return result


def write_csv(path, rows, fields):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        w.writeheader(); w.writerows(rows)


def main():
    for name in ('thrc_core.c','thrc_serial.c'):
        if not (BACKUP/name).is_file():
            raise SystemExit(f'Missing V8 backup: {BACKUP/name}; do not substitute another version silently.')
    assert 'LAB: canonical R3 response' in (BACKUP/'thrc_core.c').read_text(), 'V8 core patch missing'
    assert 'LAB: lazy byte loading' in (BACKUP/'thrc_serial.c').read_text(), 'V8 decoder patch missing'
    commit = subprocess.check_output(['git','rev-parse','HEAD'], cwd=REPO, text=True).strip()
    # HEAD is expected to still be the original checked-out commit, not a new commit of local edits.
    expected = '8ef114a100e35feec69ca1121f168eef1dba0aca'
    if commit != expected:
        # Use the exact original commit if it remains available locally.
        subprocess.run(['git','cat-file','-e',expected+'^{commit}'],cwd=REPO,check=True)
        commit = expected
    parent = ROOT/'results'; parent.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='formal_',dir=parent))
    print('Output directory:',out,flush=True)
    builds = out/'build'; builds.mkdir()
    logs = out/'logs'; logs.mkdir()
    archive = out/'upstream.tar'
    with archive.open('wb') as f:
        subprocess.run(['git','archive','--format=tar',commit],cwd=REPO,stdout=f,check=True)
    paths = {}
    meta = [f'Upstream commit: {commit}',f'Measured runs: {RUNS} per variant/config; warmup: {WARMUP} each',
            'Both variants use the original test_thrc.c. Fixed uses V8 core and serializer only.',
            'THRC_LAB_* environment variables removed. Extra diagnostic tests not invoked.',
            'No CPU pinning; WSL reported times; no network latency included.',
            'Fixed retains inactive diagnostic hooks; success-only timings may have selection bias.']
    for variant in VARIANTS:
        dest = builds/variant; dest.mkdir()
        subprocess.run(['tar','-xf',str(archive),'-C',str(dest)],check=True)
        if variant == 'Fixed':
            for name in ('thrc_core.c','thrc_serial.c'):
                shutil.copy2(BACKUP/name,dest/name)
        print('Building',variant,flush=True)
        with (out/f'build_{variant}.txt').open('w') as f:
            subprocess.run(['make','-B'],cwd=dest,env=ENV,stdout=f,stderr=subprocess.STDOUT,check=True)
        exe = dest/'xtest'
        if not exe.is_file(): raise SystemExit(f'Build did not produce {exe}')
        paths[variant] = exe
        for name in ('test_thrc.c','thrc_core.c','thrc_serial.c','xtest'):
            meta.append(f'{variant} sha256 {name}: {hashlib.sha256((dest/name).read_bytes()).hexdigest()}')
    archive.unlink()
    for cmd in (['uname','-a'],['lscpu'],['gcc','--version'],['make','--version'],['cat','/etc/os-release']):
        r = subprocess.run(cmd,env=ENV,capture_output=True,text=True)
        meta.append('\n$ '+' '.join(cmd)+'\n'+r.stdout+r.stderr)
    (out/'benchmark_environment.txt').write_text('\n'.join(meta)+'\n')

    def run(variant, config, num, warmup=False):
        try:
            p = subprocess.run([str(paths[variant]),*map(str,config)],cwd=paths[variant].parent,
                               env=ENV,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                               text=True,errors='replace',timeout=120)
            text, rc = p.stdout,p.returncode
        except subprocess.TimeoutExpired:
            text,rc='TIMEOUT\n',124
        if warmup: return None
        cfg = '/'.join(map(str,config))
        # Strict log allowlist; do not record RNG seeds or signature/secret coefficient dumps.
        kept = [line for line in text.splitlines() if line.startswith(('[CLK]','[SIZ]','SER ','DES ','thrc_decode_sig:','FAIL:','Verify OK.','TIMEOUT'))]
        (logs/f'{variant}_{cfg.replace("/","_")}_run_{num:02d}.txt').write_text('\n'.join(kept)+f'\nEXIT code={rc}\n')
        row = {'version':variant,'config':cfg,'active':config[0],'threshold':config[1],'total':config[2],'run':num}
        row.update(parse(text,rc))
        return row

    rows=[]
    for config in CONFIGS:
        print('Config:',config,flush=True)
        for i in range(WARMUP):
            for variant in VARIANTS: run(variant,config,i,warmup=True)
        for i in range(1,RUNS+1):
            for variant in (VARIANTS if i%2 else VARIANTS[::-1]):
                rows.append(run(variant,config,i))
        for variant in VARIANTS:
            subset=[r for r in rows if r['config']=='/'.join(map(str,config)) and r['version']==variant]
            print(f'  {variant}: {sum(r["success"] for r in subset)}/{len(subset)} PASS',flush=True)

    metrics = [stage+unit for stage in STAGES.values() for unit in ('_ms','_Mcyc')] + ['public_key_bytes','secret_total_bytes','signature_bytes','r1_bytes_per_signer','r2_bytes_per_signer','r3_bytes_per_signer','contribution_bytes_per_signer']
    fields=['version','config','active','threshold','total','run','exit_code','success','verify_reported','decode_ok','combine_failed','timing_complete']+metrics+[s+'_divisor' for s in STAGES.values()]
    write_csv(out/'formal_all_results.csv',rows,fields)
    rate_rows=[]; stat_rows=[]
    for config in CONFIGS:
        cfg='/'.join(map(str,config))
        for variant in VARIANTS:
            rr=[r for r in rows if r['config']==cfg and r['version']==variant]; good=[r for r in rr if r['success']]
            rate_rows.append({'version':variant,'config':cfg,'tests':len(rr),'passed':len(good),'failed':len(rr)-len(good),
                              'success_percent':round(100*len(good)/len(rr),4),'missing_timing_successes':sum(not r['timing_complete'] for r in good)})
            for metric in metrics:
                vals=[r[metric] for r in good if metric in r]
                stat_rows.append({'version':variant,'config':cfg,'metric':metric,'count':len(vals),'mean':statistics.mean(vals) if vals else '',
                                  'median':statistics.median(vals) if vals else '', 'std':statistics.stdev(vals) if len(vals)>1 else '',
                                  'min':min(vals) if vals else '', 'max':max(vals) if vals else ''})
    write_csv(out/'formal_success_rates.csv',rate_rows,list(rate_rows[0]))
    write_csv(out/'formal_performance_summary.csv',stat_rows,list(stat_rows[0]))
    print('\n===== Formal Benchmark Summary =====')
    for variant in VARIANTS:
        rr=[r for r in rows if r['version']==variant]; good=[r for r in rr if r['success']]
        print(f'{variant}: {len(good)}/{len(rr)} PASS; incomplete successful timings: {sum(not r["timing_complete"] for r in good)}')
    print('Warmups excluded:',len(CONFIGS)*len(VARIANTS)*WARMUP)
    print('Measured attempts:',len(rows))
    print('Results:',out)
    print('Current GUI and project files unchanged.')
    # Package selected report evidence only, not build trees, raw diagnostic logs, or key material.
    zip_path=out/'report_evidence.zip'
    with zipfile.ZipFile(zip_path,'w',zipfile.ZIP_DEFLATED) as z:
        for f in out.glob('*.csv'): z.write(f,'formal/'+f.name)
        z.write(out/'benchmark_environment.txt','formal/benchmark_environment.txt')
        z.write(Path(__file__).resolve(),'formal/benchmark_formal.py')
        analysis=ROOT/'analysis'
        for pat in ('*.csv','0[1-6]_*.png','analyze.py'):
            for f in analysis.glob(pat): z.write(f,'analysis/'+f.name)
        for pattern in ('paired_*','r3_pair_*','v8_final_*','decoder_trial_*','decoder_fix_*','norm_*','range_*'):
            for folder in parent.glob(pattern):
                f=folder/'summary.txt'
                if f.is_file(): z.write(f,'prior_summaries/'+folder.name+'/summary.txt')
        for f in (parent/'environment.txt',parent/'samekey'/'results.txt'):
            if f.is_file(): z.write(f,'prior_results/'+str(f.relative_to(parent)))
    print('Report evidence ZIP:',zip_path)
    print('Review the ZIP before sharing; do not publish private data.')

if __name__ == '__main__': main()
