import sys,time,asyncio,os,json
S=sys.argv[1]; sys.path.insert(0,S+"/dw/backend")
from app.services import david_bridge as b, david_tools as dt
from app.services.agent import bbot_recon
b._runs.clear(); T="t"*32
b._runs["s1"]=b.DavidRun(session_id="s1",organization_id=3,user_id=7,token=T)
# org allows it (stand in for the RoE DB read)
dt._password_checks_allowed=lambda org: True
async def main():
    r=await dt.run_tool("s1",T,"bbot_recon",{"targets":["127.0.0.1:2121"],"scope":["127.0.0.1"],
        "preset":"default-passwords","mode":"loud","rate_limit":5,"allow_writes":True,
        "allow_password_checks":True,"timeout":60})
    print("ok",r.get("ok"),"err",r.get("error"))
    res=r.get("result",{}); print("preset",res.get("preset"),"failed",res.get("failed_modules"))
    for e in res.get("events",[]):
        if e.get("type") in("FINDING","PROTOCOL"): print(e.get("type"),e.get("quoted") or e.get("host"))
    # the gate: without the flag it must refuse
    try:
        await dt.run_tool("s1",T,"bbot_recon",{"targets":["127.0.0.1:2121"],"scope":["127.0.0.1"],
            "preset":"default-passwords","mode":"loud","rate_limit":5,"allow_writes":True,"timeout":60})
        print("GATE FAIL: ran without flag")
    except Exception as ex: print("gate-no-flag:",str(ex)[:60])
asyncio.run(main())
