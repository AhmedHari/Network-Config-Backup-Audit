"""Offline authorized network config snapshots, integrity, drift and policy checks."""
import argparse,difflib,hashlib,json,os,re,tempfile
from datetime import datetime,timezone
from pathlib import Path
PATTERNS=[re.compile(p,re.I) for p in (
    r"^\s*username\s+.*\b(?:secret|password)\b",
    r"^\s*(?:enable\s+(?:secret|password)|password\b|secret\b|key-string\b|snmp-server\s+community\b|snmp-server\s+user\b|crypto\s+isakmp\s+key\b|pre-shared-key\b|(?:radius-server|tacacs-server)\s+key\b|key\s+\S+|authentication-key\b|neighbor\s+\S+\s+password\b|ip\s+ospf\s+message-digest-key\b)")]
def sanitize(text):
    lines=[];count=0
    for line in text.splitlines():
        if any(p.search(line) for p in PATTERNS):lines.append("! [REDACTED credential-bearing line]");count+=1
        else:lines.append(line.rstrip())
    return "\n".join(lines)+"\n",count
def digest(b):return hashlib.sha256(b).hexdigest()
def write_new(path,b):
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb") as f:f.write(b)
def snapshot(device,input_path,root):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",device):raise ValueError("Invalid device")
    root=Path(root);root.mkdir(parents=True,exist_ok=True,mode=0o700)
    if root.is_symlink():raise ValueError("Symlinked destination")
    text,count=sanitize(Path(input_path).read_text());data=text.encode()
    ts=datetime.now(timezone.utc);p=root/(device+"-"+ts.strftime("%Y%m%dT%H%M%S%fZ"));p.mkdir(mode=0o700)
    write_new(p/"sanitized.cfg",data)
    write_new(p/"metadata.json",(json.dumps({"device":device,"created_at":ts.isoformat(),"sha256":digest(data),"redacted_lines":count,"warning":"Sanitized snapshot, not a full restoration backup."},indent=2)+"\n").encode())
    return p
def verify(path):
    p=Path(path);meta=json.loads((p/"metadata.json").read_text());data=(p/"sanitized.cfg").read_bytes()
    if digest(data)!=meta["sha256"]:raise ValueError("Integrity mismatch")
    return meta,data.decode()
def vty_blocks(config):
    blocks=[];active=None
    for l in config.splitlines():
        if re.match(r"^line vty\s+\d+",l,re.I):active=[];blocks.append(active)
        elif l.startswith((" ","\t")):
            if active is not None:active.append(l.strip().lower())
        else:active=None
    return blocks
def compliance(config):
    lines={l.strip().lower() for l in config.splitlines()};blocks=vty_blocks(config)
    ssh=bool(blocks) and all("transport input ssh" in b and not any(x.startswith("transport input ") and x!="transport input ssh" for x in b) for b in blocks)
    return [("SSH version 2","PASS" if "ip ssh version 2" in lines else "REVIEW"),
            ("VTY blocks SSH only","PASS" if ssh else "FAIL"),
            ("VTY local login","PASS" if blocks and all("login local" in b for b in blocks) else "REVIEW"),
            ("Plain HTTP disabled","PASS" if "no ip http server" in lines and "ip http server" not in lines else "REVIEW"),
            ("Remote syslog destination","PASS" if any(re.match(r"logging (?:host )?\d+\.\d+\.\d+\.\d+",l) for l in lines) else "REVIEW"),
            ("Log timestamps","PASS" if any(l.startswith("service timestamps log datetime") for l in lines) else "REVIEW")]
def compare(a,b):
    ma,ca=verify(a);mb,cb=verify(b)
    if ma["device"]!=mb["device"]:raise ValueError("Different devices")
    return "".join(difflib.unified_diff(ca.splitlines(True),cb.splitlines(True),fromfile="baseline",tofile="current"))
def demo(out):
    data=json.loads(Path(__file__).with_name("fixtures.json").read_text())
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);(root/"before").write_text(data["baseline"]);(root/"after").write_text(data["changed"])
        a=snapshot(data["device"],root/"before",out);b=snapshot(data["device"],root/"after",out)
        print("SHA256",verify(a)[0]["sha256"],verify(b)[0]["sha256"]);print(compare(a,b))
        for rule,result in compliance(verify(b)[1]):print(result,rule)
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("snapshot");s.add_argument("device");s.add_argument("source");s.add_argument("--out",default="snapshots")
    v=sub.add_parser("verify");v.add_argument("snapshot")
    c=sub.add_parser("compare");c.add_argument("baseline");c.add_argument("current")
    a=sub.add_parser("audit");a.add_argument("snapshot")
    d=sub.add_parser("demo");d.add_argument("--out",default="snapshots")
    x=p.parse_args()
    if x.cmd=="snapshot":print(snapshot(x.device,x.source,x.out))
    elif x.cmd=="verify":print(verify(x.snapshot)[0])
    elif x.cmd=="compare":print(compare(x.baseline,x.current) or "No non-redacted changes")
    elif x.cmd=="audit":
        for rule,result in compliance(verify(x.snapshot)[1]):print(result,rule)
    else:demo(x.out)
if __name__=="__main__":main()
