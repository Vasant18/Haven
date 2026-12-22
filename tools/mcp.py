import json,subprocess,sys,time,os,select
def session(cmd):
    p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    return p
def send(p,obj): p.stdin.write(json.dumps(obj)+"\n"); p.stdin.flush()
def recv(p,id,timeout=120):
    end=time.time()+timeout
    while time.time()<end:
        r,_,_=select.select([p.stdout],[],[],1)
        if r:
            line=p.stdout.readline()
            if not line: break
            try: m=json.loads(line)
            except: continue
            if m.get("id")==id: return m
    raise TimeoutError(id)
def init(p):
    send(p,{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cc","version":"1"}}})
    r=recv(p,1); send(p,{"jsonrpc":"2.0","method":"notifications/initialized"}); return r
if __name__=="__main__":
    cmd=sys.argv[1:]
    p=session(cmd); r=init(p); print(json.dumps(r)[:300])
    send(p,{"jsonrpc":"2.0","id":2,"method":"tools/list"}); t=recv(p,2)
    for x in t["result"]["tools"]: print(x["name"],"-",x.get("description","")[:200].replace("\n"," ")); print("   ",json.dumps(x["inputSchema"])[:400])
    p.terminate()
