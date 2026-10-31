import sys,json,glob,os,collections
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,os.path.join(HERE,'..','..')); os.chdir(HERE)
from iamrules.scanner import parse_files,scan
from iamrules.comparator import compare_statements
T=json.load(open('bench/truth.json')); res={}
for name,t in T.items():
    path=f'bench/policies/{name}.json'
    st,notes=parse_files(path)
    req=json.load(open(f'bench/requirements/{t["workload"]}.json'))
    c=compare_statements(st,req)
    f,_,_=scan(path)
    items={x['item'].lower() for x in c['findings']}
    res[name]={'n_stmt':len(st),'compare_items':sorted(items),'compare_flag':bool(items),'rules':sorted({x.rule_id for x in f}),'rules_flag':bool(f),'notes':len(notes)}
json.dump(res,open('results.json','w'),indent=1)
def prf(tp,fp,fn): 
    P=tp/(tp+fp) if tp+fp else 0; R=tp/(tp+fn) if tp+fn else 0; return round(P,3),round(R,3),round(2*P*R/(P+R),3) if P+R else 0
def block(keys,label):
    out={}
    for tool in ('compare','rules','either'):
        tp=fp=fn=tn=0
        for k in keys:
            y=bool(T[k]['excess_items']); p=res[k]['compare_flag'] if tool=='compare' else res[k]['rules_flag'] if tool=='rules' else (res[k]['compare_flag'] or res[k]['rules_flag'])
            tp+=y&p; fp+=(not y)&p; fn+=y&(not p); tn+=(not y)&(not p)
        out[tool]=(tp,fp,fn,tn)+prf(tp,fp,fn)
    print(label,len(keys),out)
block(list(T),'ALL')
for c in ('aws','azure','gcp'): block([k for k in T if T[k]['cloud']==c],c)
print('parse problems',[k for k,v in res.items() if v['n_stmt']==0 or v['notes']])
# item-level for compare
tp=fp=fn=0
for k,t in T.items():
    ex=set(t['excess_items']); got=set(res[k]['compare_items'])
    # match wildcards/exact
    tp+=len(ex&got); fp+=len(got-ex); fn+=len(ex-got)
print('item-level compare',tp,fp,fn,prf(tp,fp,fn))
by=collections.defaultdict(lambda:[0,0])
for k,t in T.items():
    v=t['variant'].split('_')[0]; y=bool(t['excess_items']); p=res[k]['compare_flag']; q=res[k]['rules_flag']
    by[v][0]+= (p==y); by[v][1]+=(q==y)
print({v:(a,b) for v,(a,b) in sorted(by.items())})
